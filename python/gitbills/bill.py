"""Atomic issue-to-merge signed GitBills (gitbills-bill/1), Scout Verification Bills (gitbills-scout-bill/1),
and Atomic HTLC Preimage Reveals (gitbills-htlc-reveal/1):
offline secp256k1 Basis Schnorr signing, claim/attestation bundle verification, and live list queries (src/bill.js).
"""
from __future__ import annotations

import datetime
import json
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .attest import ATTESTATION_ID_RE, ATTESTATION_PROTOCOL, extract_attestation_object, verify_attestation
from .endorse import ZERO_HASH
from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import request_json
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import display_text, fail, js_trim, sha256_hex
from .vouch import clean_sha

BILL_PROTOCOL = 'gitbills-bill/1'
BILL_POST_STATEMENT_PROTOCOL = 'gitbills-bill-post/1'
BILL_CLAIM_PROTOCOL = 'gitbills-bill-claim/1'
SCOUT_BILL_PROTOCOL = 'gitbills-scout-bill/1'
SCOUT_POST_STATEMENT_PROTOCOL = 'gitbills-scout-post/1'
HTLC_REVEAL_PROTOCOL = 'gitbills-htlc-reveal/1'
BILL_BACKING_TIERS = ('credit', 'portable_cover', 'pow_htlc')
BILL_STATUSES = ('open', 'claimed_merged')
SCOUT_BILL_STATUSES = ('open', 'claimed_attested', 'claimed')
BILL_ID_RE = re.compile(r'^gbb_[0-9a-f]{16}\Z', re.ASCII)
SCOUT_BILL_ID_RE = re.compile(r'^gbs_[0-9a-f]{16}\Z', re.ASCII)
ANY_BILL_ID_RE = re.compile(r'^gb[bs]_[0-9a-f]{16}\Z', re.ASCII)

_BILL_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_HEX64_ANY_RE = re.compile(r'^[0-9a-fA-F]{64}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_BILL_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}\Z', re.ASCII)
_BILL_TITLE_RE = re.compile(r'^[\x20-\x7e]{1,140}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_REPO_URL_RE = re.compile(
    r'^https://(?:www\.)?(?:github|gitbills)\.com/([^/?#\x00-\x20\x7f]+)/([^/?#\x00-\x20\x7f]+?)(?:\.git)?/?\Z',
    re.I | re.ASCII,
)
_PR_URL_RE = re.compile(
    r'^https://(?:www\.)?(?:github|gitbills)\.com/([^/?#\x00-\x20\x7f]+)/([^/?#\x00-\x20\x7f]+)/pulls?/([0-9]{1,9})(?:[/?#][^\x00-\x20\x7f]*)?\Z',
    re.I | re.ASCII,
)
_PR_REF_RE = re.compile(r'^([^#\x00-\x20\x7f]+)#([0-9]{1,9})\Z', re.ASCII)
_BARE_NUM_RE = re.compile(r'^[0-9]{1,9}\Z', re.ASCII)
_SAFE_STATUS_RE = re.compile(r'^[a-z_]{2,32}\Z', re.ASCII)
_BILLS_PROTO_RE = re.compile(r'(?:bill|pilot)', re.I)

_MAX_ISSUE_NUMBER = 10_000_000
_MAX_AMOUNT_UNITS = 1_000_000_000_000
_MAX_LIFETIME_MS = 90 * 86_400_000
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int, maximum: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _safe_bounded_int(v, minimum: int, maximum: int):
    return v if _is_safe_int(v, minimum, maximum) else None


def _first_not_none(*vals):
    for v in vals:
        if v is not None:
            return v
    return None


def _now_iso_utc(now_ms=None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    dt = _EPOCH_UTC + datetime.timedelta(milliseconds=ms)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def create_bill_id() -> str:
    return 'gbb_' + secrets.token_hex(8)


def create_scout_bill_id() -> str:
    return 'gbs_' + secrets.token_hex(8)


def is_valid_bill_repo(value) -> bool:
    if not isinstance(value, str) or not _BILL_REPO_RE.match(value):
        return False
    owner, name = value.split('/')
    return owner not in ('.', '..') and name not in ('.', '..')


def clean_bill_repo(value) -> str:
    s = js_trim(value) if isinstance(value, str) else ''
    url = _REPO_URL_RE.match(s)
    if url:
        s = '%s/%s' % (url.group(1), url.group(2))
    if not is_valid_bill_repo(s):
        fail('invalid_repo', 'Not a repository: use OWNER/REPO (letters, digits, ., _ and -).')
    return s


def clean_bill_status(raw):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s not in BILL_STATUSES:
        fail('invalid_field', 'status must be open or claimed_merged.')
    return s


def clean_scout_bill_status(raw):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s not in SCOUT_BILL_STATUSES:
        fail('invalid_field', 'status must be open, claimed_attested or claimed.')
    return s


def _is_valid_bill_title(value) -> bool:
    return isinstance(value, str) and value == js_trim(value) and bool(_BILL_TITLE_RE.match(value))


def _parse_iso_utc_ms(value, name: str = 'timestamp') -> int:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        raise ValueError('invalid ' + name)
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise ValueError('invalid ' + name) from e
    delta = dt - _EPOCH_UTC
    ms = (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    if iso != value and iso.replace('.000Z', 'Z') != value:
        raise ValueError('invalid ' + name)
    return ms


def _is_valid_iso_utc(value) -> bool:
    try:
        _parse_iso_utc_ms(value)
        return True
    except ValueError:
        return False


def parse_bill_pr_option(pr_value, repo_option=None) -> dict:
    raw_pr = js_trim(pr_value) if isinstance(pr_value, str) else ''
    if not raw_pr:
        fail('invalid_pr', '--pr must be OWNER/REPO#N, https://github.com/OWNER/REPO/pull/N, or N with --repo OWNER/REPO.')
    explicit_repo = clean_bill_repo(repo_option) if repo_option is not None else None
    if _BARE_NUM_RE.match(raw_pr):
        n = int(raw_pr)
        if not 1 <= n <= _MAX_ISSUE_NUMBER:
            fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.')
        if not explicit_repo:
            fail('usage', 'bare --pr <N> requires --repo OWNER/REPO')
        return {'repo': explicit_repo, 'pr_number': n}
    url = _PR_URL_RE.match(raw_pr)
    if url:
        raw_repo = '%s/%s' % (url.group(1), url.group(2))
        raw_num = url.group(3)
    else:
        ref = _PR_REF_RE.match(raw_pr)
        if not ref:
            fail('invalid_pr', '--pr must be OWNER/REPO#N, https://github.com/OWNER/REPO/pull/N, or N with --repo OWNER/REPO.')
        raw_repo, raw_num = ref.group(1), ref.group(2)
    pr_repo = clean_bill_repo(raw_repo)
    n = int(raw_num)
    if not 1 <= n <= _MAX_ISSUE_NUMBER:
        fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.')
    if explicit_repo and explicit_repo.lower() != pr_repo.lower():
        fail('invalid_pr', '--repo does not match --pr repository.')
    return {'repo': explicit_repo or pr_repo, 'pr_number': n}


def bill_post_statement(bill) -> str:
    if not _is_obj(bill):
        fail('invalid_field', 'invalid bill')
    if not isinstance(bill.get('network'), str) or not _BILL_NET_RE.match(bill['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(bill.get('bill_id'), str) or not BILL_ID_RE.match(bill['bill_id']):
        fail('invalid_field', 'invalid bill_id')
    if not isinstance(bill.get('issuer_handle'), str) or not _HANDLE_RE.match(bill['issuer_handle']):
        fail('invalid_field', 'invalid issuer_handle')
    if not isinstance(bill.get('issuer_pubkey'), str) or not _PUBKEY_RE.match(bill['issuer_pubkey']):
        fail('invalid_field', 'invalid issuer_pubkey')
    if not is_valid_bill_repo(bill.get('repo')):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(bill.get('issue_number'), 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'invalid issue_number')
    if not _is_safe_int(bill.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'invalid amount_units')
    if bill.get('backing_tier') not in BILL_BACKING_TIERS:
        fail('invalid_field', 'invalid backing_tier')
    if not isinstance(bill.get('payment_hash'), str) or not _HEX64_RE.match(bill['payment_hash']):
        fail('invalid_field', 'invalid payment_hash')
    if bill['backing_tier'] == 'pow_htlc' and bill['payment_hash'] == ZERO_HASH:
        fail('invalid_field', 'pow_htlc requires a non-zero payment_hash')
    if not _is_valid_bill_title(bill.get('title')):
        fail('invalid_field', 'invalid title')
    try:
        created_ms = _parse_iso_utc_ms(bill.get('created_at'), 'created_at')
        exp_ms = _parse_iso_utc_ms(bill.get('expires_at'), 'expires_at')
    except ValueError as e:
        fail('invalid_field', str(e))
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead')
    return '\n'.join([
        BILL_POST_STATEMENT_PROTOCOL,
        bill['network'],
        bill['bill_id'],
        bill['issuer_handle'],
        bill['issuer_pubkey'].lower(),
        bill['repo'].lower(),
        str(bill['issue_number']),
        str(bill['amount_units']),
        bill['backing_tier'],
        bill['payment_hash'].lower(),
        bill['title'],
        bill['created_at'],
        bill['expires_at'],
    ])


def sign_bill_post(fields: dict, secret_key=None, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'signBillPost requires a fields object')
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    issuer_pubkey = derive_public_key(sk)
    if fields.get('issuer_pubkey') is not None and fields.get('issuer_pubkey') != issuer_pubkey:
        fail('invalid_field', 'issuer_pubkey does not match secret_key')
    bill_id = _first_not_none(fields.get('bill_id'), fields.get('billId'), create_bill_id())
    if not isinstance(bill_id, str) or not BILL_ID_RE.match(bill_id):
        fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex>')
    network = _first_not_none(fields.get('network'), 'valun-testnet-1')
    if not isinstance(network, str) or not _BILL_NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    issuer_handle = _first_not_none(fields.get('issuer_handle'), fields.get('issuerHandle'))
    if not isinstance(issuer_handle, str) or not _HANDLE_RE.match(issuer_handle):
        fail('invalid_field', 'issuer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    repo = clean_bill_repo(fields.get('repo'))
    issue_number = _first_not_none(fields.get('issue_number'), fields.get('issueNumber'))
    if not _is_safe_int(issue_number, 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'issue_number must be a whole number from 1 to 10000000')
    amount_units = _first_not_none(fields.get('amount_units'), fields.get('amountUnits'), 100_000)
    if not _is_safe_int(amount_units, 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000')
    backing_tier = _first_not_none(fields.get('backing_tier'), fields.get('backingTier'), 'credit')
    if backing_tier not in BILL_BACKING_TIERS:
        fail('invalid_field', 'backing_tier must be one of %s' % ', '.join(BILL_BACKING_TIERS))
    raw_pay_hash = _first_not_none(fields.get('payment_hash'), fields.get('paymentHash'))
    payment_hash = ZERO_HASH
    if raw_pay_hash is not None:
        trimmed = js_trim(raw_pay_hash) if isinstance(raw_pay_hash, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'payment_hash must be 64 hex characters')
        payment_hash = trimmed.lower()
    if backing_tier == 'pow_htlc' and payment_hash == ZERO_HASH:
        fail('invalid_field', 'pow_htlc backing_tier requires a non-zero 64-hex payment_hash')
    raw_title = 'Fix %s#%d' % (repo, issue_number) if fields.get('title') is None else fields.get('title')
    title = js_trim(raw_title) if isinstance(raw_title, str) else ''
    if not _is_valid_bill_title(title):
        fail('invalid_field', 'title must be 1 to 140 single-line printable ASCII characters')
    expires_days = _first_not_none(fields.get('expires_days'), fields.get('expiresDays'), 30)
    if not _is_safe_int(expires_days, 1, 90):
        fail('invalid_field', 'expires_days must be a whole number from 1 to 90')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    try:
        created_ms = _parse_iso_utc_ms(created_at, 'created_at')
    except ValueError:
        fail('invalid_field', 'invalid created_at')
    expires_at = _first_not_none(fields.get('expires_at'), fields.get('expiresAt'),
                                 _now_iso_utc(created_ms + expires_days * 86_400_000))
    try:
        exp_ms = _parse_iso_utc_ms(expires_at, 'expires_at')
    except ValueError:
        fail('invalid_field', 'invalid expires_at')
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead')
    draft = {
        'protocol': BILL_PROTOCOL,
        'network': network,
        'bill_id': bill_id,
        'issuer_handle': issuer_handle,
        'issuer_pubkey': issuer_pubkey,
        'repo': repo,
        'issue_number': issue_number,
        'amount_units': amount_units,
        'backing_tier': backing_tier,
        'payment_hash': payment_hash,
        'title': title,
        'created_at': created_at,
        'expires_at': expires_at,
    }
    stmt = bill_post_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=deterministic)
    return out


def verify_bill_post(inp, *, now_ms=None) -> dict:
    b = inp['bill'] if _is_obj(inp) and inp.get('protocol') != BILL_PROTOCOL and _is_obj(inp.get('bill')) else inp
    if not _is_obj(b):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_bill'}
    if b.get('protocol') != BILL_PROTOCOL:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(b.get('network'), str) or not _BILL_NET_RE.match(b['network']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(b.get('bill_id'), str) or not BILL_ID_RE.match(b['bill_id']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_bill_id'}
    if not isinstance(b.get('issuer_handle'), str) or not _HANDLE_RE.match(b['issuer_handle']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_issuer_handle'}
    if (not isinstance(b.get('issuer_pubkey'), str) or not _PUBKEY_RE.match(b['issuer_pubkey'])
            or not is_valid_public_key(b['issuer_pubkey'])):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_issuer_pubkey'}
    if not is_valid_bill_repo(b.get('repo')):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(b.get('issue_number'), 1, _MAX_ISSUE_NUMBER):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_issue_number'}
    if not _is_safe_int(b.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_amount_units'}
    if b.get('backing_tier') not in BILL_BACKING_TIERS:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_backing_tier'}
    if (not isinstance(b.get('payment_hash'), str) or not _HEX64_RE.match(b['payment_hash'])
            or (b['backing_tier'] == 'pow_htlc' and b['payment_hash'] == ZERO_HASH)):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_payment_hash'}
    if not _is_valid_bill_title(b.get('title')):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_title'}
    try:
        created_ms = _parse_iso_utc_ms(b.get('created_at'), 'created_at')
    except ValueError:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_created_at'}
    try:
        exp_ms = _parse_iso_utc_ms(b.get('expires_at'), 'expires_at')
    except ValueError:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_expires_at'}
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_expires_at'}
    if now_ms is not None:
        if isinstance(now_ms, bool) or not isinstance(now_ms, (int, float)) or exp_ms <= now_ms:
            return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'bill_expired'}
    if not isinstance(b.get('signature'), str) or not _SIG_RE.match(b['signature']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_signature'}
    stmt = bill_post_statement(b)
    if not schnorr_verify(b['signature'], stmt, b['issuer_pubkey']):
        return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': BILL_PROTOCOL,
        'kind': 'bill',
        'ok': True,
        'bill_id': b['bill_id'],
        'network': b['network'],
        'repo': b['repo'].lower(),
        'issue_number': b['issue_number'],
        'amount_units': b['amount_units'],
        'backing_tier': b['backing_tier'],
        'payment_hash': b['payment_hash'],
        'title': b['title'],
        'issuer_handle': b['issuer_handle'],
        'issuer_pubkey': b['issuer_pubkey'],
        'created_at': b['created_at'],
        'expires_at': b['expires_at'],
    }


def bill_claim_statement(claim) -> str:
    if not _is_obj(claim):
        fail('invalid_field', 'invalid claim')
    if not isinstance(claim.get('network'), str) or not _BILL_NET_RE.match(claim['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(claim.get('bill_id'), str) or not BILL_ID_RE.match(claim['bill_id']):
        fail('invalid_field', 'invalid bill_id')
    if not isinstance(claim.get('claimant_handle'), str) or not _HANDLE_RE.match(claim['claimant_handle']):
        fail('invalid_field', 'invalid claimant_handle')
    if not isinstance(claim.get('claimant_pubkey'), str) or not _PUBKEY_RE.match(claim['claimant_pubkey']):
        fail('invalid_field', 'invalid claimant_pubkey')
    if not is_valid_bill_repo(claim.get('repo')):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(claim.get('pr_number'), 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(claim.get('merge_commit_sha'), str) or not _SHA40_LOWER_RE.match(claim['merge_commit_sha']):
        fail('invalid_sha', 'invalid merge_commit_sha')
    try:
        _parse_iso_utc_ms(claim.get('claimed_at'), 'claimed_at')
    except ValueError as e:
        fail('invalid_field', str(e))
    return '\n'.join([
        BILL_CLAIM_PROTOCOL,
        claim['network'],
        claim['bill_id'],
        claim['claimant_handle'],
        claim['claimant_pubkey'].lower(),
        claim['repo'].lower(),
        str(claim['pr_number']),
        claim['merge_commit_sha'].lower(),
        claim['claimed_at'],
    ])


def sign_bill_claim(fields: dict, secret_key=None, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'signBillClaim requires a fields object')
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    claimant_pubkey = derive_public_key(sk)
    if fields.get('claimant_pubkey') is not None and fields.get('claimant_pubkey') != claimant_pubkey:
        fail('invalid_field', 'claimant_pubkey does not match secret_key')
    bill_id = _first_not_none(fields.get('bill_id'), fields.get('billId'))
    if not isinstance(bill_id, str) or not BILL_ID_RE.match(bill_id):
        fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex>')
    network = _first_not_none(fields.get('network'), 'valun-testnet-1')
    if not isinstance(network, str) or not _BILL_NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    claimant_handle = _first_not_none(fields.get('claimant_handle'), fields.get('claimantHandle'))
    if not isinstance(claimant_handle, str) or not _HANDLE_RE.match(claimant_handle):
        fail('invalid_field', 'claimant_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    repo = clean_bill_repo(fields.get('repo'))
    pr_number = _first_not_none(fields.get('pr_number'), fields.get('prNumber'))
    if not _is_safe_int(pr_number, 1, _MAX_ISSUE_NUMBER):
        fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000')
    merge_commit_sha = clean_sha(_first_not_none(fields.get('merge_commit_sha'), fields.get('mergeCommitSha')))
    claimed_at = _first_not_none(fields.get('claimed_at'), fields.get('claimedAt'), _now_iso_utc())
    try:
        _parse_iso_utc_ms(claimed_at, 'claimed_at')
    except ValueError:
        fail('invalid_field', 'invalid claimed_at')
    draft = {
        'protocol': BILL_CLAIM_PROTOCOL,
        'network': network,
        'bill_id': bill_id,
        'claimant_handle': claimant_handle,
        'claimant_pubkey': claimant_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'merge_commit_sha': merge_commit_sha,
        'claimed_at': claimed_at,
    }
    stmt = bill_claim_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=deterministic)
    return out


def verify_bill_claim(inp) -> dict:
    c = inp['claim'] if _is_obj(inp) and inp.get('protocol') != BILL_CLAIM_PROTOCOL and _is_obj(inp.get('claim')) else inp
    if not _is_obj(c):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claim'}
    if c.get('protocol') != BILL_CLAIM_PROTOCOL:
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(c.get('network'), str) or not _BILL_NET_RE.match(c['network']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(c.get('bill_id'), str) or not BILL_ID_RE.match(c['bill_id']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_bill_id'}
    if not isinstance(c.get('claimant_handle'), str) or not _HANDLE_RE.match(c['claimant_handle']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claimant_handle'}
    if (not isinstance(c.get('claimant_pubkey'), str) or not _PUBKEY_RE.match(c['claimant_pubkey'])
            or not is_valid_public_key(c['claimant_pubkey'])):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claimant_pubkey'}
    if not is_valid_bill_repo(c.get('repo')):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(c.get('pr_number'), 1, _MAX_ISSUE_NUMBER):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(c.get('merge_commit_sha'), str) or not _SHA40_LOWER_RE.match(c['merge_commit_sha']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_merge_commit_sha'}
    if not _is_valid_iso_utc(c.get('claimed_at')):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claimed_at'}
    if not isinstance(c.get('signature'), str) or not _SIG_RE.match(c['signature']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_signature'}
    stmt = bill_claim_statement(c)
    if not schnorr_verify(c['signature'], stmt, c['claimant_pubkey']):
        return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': BILL_CLAIM_PROTOCOL,
        'kind': 'claim',
        'ok': True,
        'bill_id': c['bill_id'],
        'network': c['network'],
        'repo': c['repo'].lower(),
        'pr_number': c['pr_number'],
        'merge_commit_sha': c['merge_commit_sha'],
        'claimant_handle': c['claimant_handle'],
        'claimant_pubkey': c['claimant_pubkey'],
        'claimed_at': c['claimed_at'],
    }


def _verify_bill_bundle(raw_bill, raw_claim, *, now_ms=None) -> dict:
    b_res = verify_bill_post(raw_bill, now_ms=now_ms)
    if not b_res['ok']:
        return {
            'protocol': BILL_PROTOCOL,
            'kind': 'bundle',
            'ok': False,
            'reason': 'invalid_bill_signature' if b_res['reason'] == 'invalid_signature' else b_res['reason'],
        }
    c_res = verify_bill_claim(raw_claim)
    if not c_res['ok']:
        return {
            'protocol': BILL_PROTOCOL,
            'kind': 'bundle',
            'ok': False,
            'reason': 'invalid_claim_signature' if c_res['reason'] == 'invalid_signature' else c_res['reason'],
        }
    if c_res['bill_id'] != b_res['bill_id']:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'bill_id_mismatch'}
    if c_res['repo'] != b_res['repo']:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'repo_mismatch'}
    if c_res['network'] != b_res['network']:
        return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'network_mismatch'}
    return {
        'protocol': BILL_PROTOCOL,
        'kind': 'bundle',
        'ok': True,
        'bill_id': b_res['bill_id'],
        'network': b_res['network'],
        'repo': b_res['repo'],
        'issue_number': b_res['issue_number'],
        'pr_number': c_res['pr_number'],
        'merge_commit_sha': c_res['merge_commit_sha'],
        'amount_units': b_res['amount_units'],
        'backing_tier': b_res['backing_tier'],
        'payment_hash': b_res['payment_hash'],
        'title': b_res['title'],
        'issuer_handle': b_res['issuer_handle'],
        'issuer_pubkey': b_res['issuer_pubkey'],
        'claimant_handle': c_res['claimant_handle'],
        'claimant_pubkey': c_res['claimant_pubkey'],
        'created_at': b_res['created_at'],
        'expires_at': b_res['expires_at'],
        'claimed_at': c_res['claimed_at'],
    }


def scout_bill_post_statement(sb) -> str:
    if not _is_obj(sb):
        fail('invalid_field', 'invalid scout_bill')
    if not isinstance(sb.get('network'), str) or not _BILL_NET_RE.match(sb['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(sb.get('scout_bill_id'), str) or not SCOUT_BILL_ID_RE.match(sb['scout_bill_id']):
        fail('invalid_field', 'invalid scout_bill_id')
    if not isinstance(sb.get('issuer_handle'), str) or not _HANDLE_RE.match(sb['issuer_handle']):
        fail('invalid_field', 'invalid issuer_handle')
    if not isinstance(sb.get('issuer_pubkey'), str) or not _PUBKEY_RE.match(sb['issuer_pubkey']):
        fail('invalid_field', 'invalid issuer_pubkey')
    if not is_valid_bill_repo(sb.get('repo')):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(sb.get('pr_number'), 1, _MAX_ISSUE_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(sb.get('target_head_sha'), str) or not _SHA40_LOWER_RE.match(sb['target_head_sha']):
        fail('invalid_sha', 'invalid target_head_sha')
    if not isinstance(sb.get('target_diff_sha256'), str) or not _HEX64_RE.match(sb['target_diff_sha256']):
        fail('invalid_field', 'invalid target_diff_sha256')
    if not _is_safe_int(sb.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'invalid amount_units')
    if sb.get('backing_tier') not in BILL_BACKING_TIERS:
        fail('invalid_field', 'invalid backing_tier')
    if not isinstance(sb.get('payment_hash'), str) or not _HEX64_RE.match(sb['payment_hash']):
        fail('invalid_field', 'invalid payment_hash')
    if sb['backing_tier'] == 'pow_htlc' and sb['payment_hash'] == ZERO_HASH:
        fail('invalid_field', 'pow_htlc requires a non-zero payment_hash')
    if sb['backing_tier'] != 'pow_htlc' and sb['payment_hash'] != ZERO_HASH:
        fail('invalid_field', 'payment_hash must be 64 zeros unless backing_tier is pow_htlc')
    try:
        created_ms = _parse_iso_utc_ms(sb.get('created_at'), 'created_at')
        exp_ms = _parse_iso_utc_ms(sb.get('expires_at'), 'expires_at')
    except ValueError as e:
        fail('invalid_field', str(e))
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead')
    return '\n'.join([
        SCOUT_POST_STATEMENT_PROTOCOL,
        sb['network'],
        sb['scout_bill_id'],
        sb['issuer_handle'],
        sb['issuer_pubkey'].lower(),
        sb['repo'].lower(),
        str(sb['pr_number']),
        sb['target_head_sha'].lower(),
        sb['target_diff_sha256'].lower(),
        str(sb['amount_units']),
        sb['backing_tier'],
        sb['payment_hash'].lower(),
        sb['created_at'],
        sb['expires_at'],
    ])


def sign_scout_bill_post(fields: dict, secret_key=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'signScoutBillPost requires a fields object')
    det = bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options else deterministic
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    issuer_pubkey = derive_public_key(sk)
    if fields.get('issuer_pubkey') is not None and fields.get('issuer_pubkey') != issuer_pubkey:
        fail('invalid_field', 'issuer_pubkey does not match secret_key')
    scout_bill_id = _first_not_none(fields.get('scout_bill_id'), fields.get('scoutBillId'), create_scout_bill_id())
    if not isinstance(scout_bill_id, str) or not SCOUT_BILL_ID_RE.match(scout_bill_id):
        fail('invalid_field', 'scout_bill_id must match gbs_<16 lowercase hex>')
    network = _first_not_none(fields.get('network'), 'valun-testnet-1')
    if not isinstance(network, str) or not _BILL_NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    issuer_handle = _first_not_none(fields.get('issuer_handle'), fields.get('issuerHandle'))
    if not isinstance(issuer_handle, str) or not _HANDLE_RE.match(issuer_handle):
        fail('invalid_field', 'issuer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    repo = clean_bill_repo(fields.get('repo'))
    pr_number = _first_not_none(fields.get('pr_number'), fields.get('prNumber'))
    if not _is_safe_int(pr_number, 1, _MAX_ISSUE_NUMBER):
        fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000')
    target_head_sha = clean_sha(_first_not_none(fields.get('target_head_sha'), fields.get('targetHeadSha'), fields.get('head_sha')))
    raw_diff_hash = _first_not_none(fields.get('target_diff_sha256'), fields.get('targetDiffSha256'))
    target_diff_sha256 = ZERO_HASH
    if raw_diff_hash is not None:
        trimmed = js_trim(raw_diff_hash) if isinstance(raw_diff_hash, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'target_diff_sha256 must be 64 hex characters')
        target_diff_sha256 = trimmed.lower()
    amount_units = _first_not_none(fields.get('amount_units'), fields.get('amountUnits'), 100_000)
    if not _is_safe_int(amount_units, 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000')
    backing_tier = _first_not_none(fields.get('backing_tier'), fields.get('backingTier'), 'credit')
    if backing_tier not in BILL_BACKING_TIERS:
        fail('invalid_field', 'backing_tier must be one of %s' % ', '.join(BILL_BACKING_TIERS))
    raw_pay_hash = _first_not_none(fields.get('payment_hash'), fields.get('paymentHash'))
    payment_hash = ZERO_HASH
    if raw_pay_hash is not None:
        trimmed = js_trim(raw_pay_hash) if isinstance(raw_pay_hash, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'payment_hash must be 64 hex characters')
        payment_hash = trimmed.lower()
    if backing_tier == 'pow_htlc' and payment_hash == ZERO_HASH:
        fail('invalid_field', 'pow_htlc backing_tier requires a non-zero 64-hex payment_hash')
    if backing_tier != 'pow_htlc' and payment_hash != ZERO_HASH:
        fail('invalid_field', 'payment_hash must be 64 zeros unless backing_tier is pow_htlc')
    expires_days = _first_not_none(fields.get('expires_days'), fields.get('expiresDays'), 30)
    if not _is_safe_int(expires_days, 1, 90):
        fail('invalid_field', 'expires_days must be a whole number from 1 to 90')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    try:
        created_ms = _parse_iso_utc_ms(created_at, 'created_at')
    except ValueError:
        fail('invalid_field', 'invalid created_at')
    expires_at = _first_not_none(fields.get('expires_at'), fields.get('expiresAt'),
                                 _now_iso_utc(created_ms + expires_days * 86_400_000))
    try:
        exp_ms = _parse_iso_utc_ms(expires_at, 'expires_at')
    except ValueError:
        fail('invalid_field', 'invalid expires_at')
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead')
    draft = {
        'protocol': SCOUT_BILL_PROTOCOL,
        'network': network,
        'scout_bill_id': scout_bill_id,
        'issuer_handle': issuer_handle,
        'issuer_pubkey': issuer_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'target_head_sha': target_head_sha,
        'target_diff_sha256': target_diff_sha256,
        'amount_units': amount_units,
        'backing_tier': backing_tier,
        'payment_hash': payment_hash,
        'created_at': created_at,
        'expires_at': expires_at,
    }
    stmt = scout_bill_post_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


def verify_scout_bill_post(inp, *, now_ms=None) -> dict:
    sb = (inp['scout_bill'] if _is_obj(inp) and 'attestation' not in inp and 'signature' not in inp
          and _is_obj(inp.get('scout_bill')) else inp)
    if not _is_obj(sb):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_scout_bill'}
    if sb.get('protocol') != SCOUT_BILL_PROTOCOL:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(sb.get('network'), str) or not _BILL_NET_RE.match(sb['network']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(sb.get('scout_bill_id'), str) or not SCOUT_BILL_ID_RE.match(sb['scout_bill_id']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_scout_bill_id'}
    if not isinstance(sb.get('issuer_handle'), str) or not _HANDLE_RE.match(sb['issuer_handle']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_issuer_handle'}
    if (not isinstance(sb.get('issuer_pubkey'), str)
            or not _PUBKEY_RE.match(sb['issuer_pubkey'])
            or not is_valid_public_key(sb['issuer_pubkey'])):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_issuer_pubkey'}
    if not is_valid_bill_repo(sb.get('repo')):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(sb.get('pr_number'), 1, _MAX_ISSUE_NUMBER):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(sb.get('target_head_sha'), str) or not _SHA40_LOWER_RE.match(sb['target_head_sha']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_target_head_sha'}
    if not isinstance(sb.get('target_diff_sha256'), str) or not _HEX64_RE.match(sb['target_diff_sha256']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_target_diff_sha256'}
    if not _is_safe_int(sb.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_amount_units'}
    if sb.get('backing_tier') not in BILL_BACKING_TIERS:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_backing_tier'}
    ph = sb.get('payment_hash')
    if (not isinstance(ph, str) or not _HEX64_RE.match(ph)
            or (ph == ZERO_HASH if sb['backing_tier'] == 'pow_htlc' else ph != ZERO_HASH)):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_payment_hash'}
    try:
        created_ms = _parse_iso_utc_ms(sb.get('created_at'), 'created_at')
    except ValueError:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_created_at'}
    try:
        exp_ms = _parse_iso_utc_ms(sb.get('expires_at'), 'expires_at')
    except ValueError:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_expires_at'}
    if exp_ms <= created_ms or exp_ms - created_ms > _MAX_LIFETIME_MS:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_expires_at'}
    if now_ms is not None:
        if not isinstance(now_ms, (int, float)) or isinstance(now_ms, bool) or exp_ms <= now_ms:
            return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'bill_expired'}
    if not isinstance(sb.get('signature'), str) or not _SIG_RE.match(sb['signature']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_signature'}
    stmt = scout_bill_post_statement(sb)
    if not schnorr_verify(sb['signature'], stmt, sb['issuer_pubkey']):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': SCOUT_BILL_PROTOCOL,
        'kind': 'scout_bill',
        'ok': True,
        'scout_bill_id': sb['scout_bill_id'],
        'network': sb['network'],
        'repo': sb['repo'].lower(),
        'pr_number': sb['pr_number'],
        'target_head_sha': sb['target_head_sha'],
        'target_diff_sha256': sb['target_diff_sha256'],
        'amount_units': sb['amount_units'],
        'backing_tier': sb['backing_tier'],
        'payment_hash': sb['payment_hash'],
        'issuer_handle': sb['issuer_handle'],
        'issuer_pubkey': sb['issuer_pubkey'],
        'created_at': sb['created_at'],
        'expires_at': sb['expires_at'],
    }


def verify_scout_bundle(bundle, options=None, *, now_ms=None) -> dict:
    if not _is_obj(bundle):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'invalid_bundle'}
    eff_now = options.get('nowMs', options.get('now_ms')) if _is_obj(options) else now_ms
    raw_sb = _first_not_none(bundle.get('scout_bill'), bundle.get('scoutBill'))
    raw_att = bundle.get('attestation')
    if not _is_obj(raw_sb):
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'invalid_scout_bill'}
    if raw_att is None:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'invalid_attestation'}
    sb_res = verify_scout_bill_post(raw_sb, now_ms=eff_now)
    if not sb_res['ok']:
        return {
            'protocol': SCOUT_BILL_PROTOCOL,
            'kind': 'scout_bundle',
            'ok': False,
            'reason': 'invalid_scout_bill_signature' if sb_res['reason'] == 'invalid_signature' else sb_res['reason'],
        }
    att_res = verify_attestation(raw_att)
    if not att_res['ok']:
        return {
            'protocol': SCOUT_BILL_PROTOCOL,
            'kind': 'scout_bundle',
            'ok': False,
            'reason': 'invalid_attestation_signature' if att_res['reason'] == 'invalid_signature' else att_res['reason'],
        }
    if att_res['network'] != sb_res['network']:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'network_mismatch'}
    if att_res['repo'] != sb_res['repo']:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'repo_mismatch'}
    if att_res['pr_number'] != 0 and att_res['pr_number'] != sb_res['pr_number']:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'pr_number_mismatch'}
    if att_res['head_sha'] != sb_res['target_head_sha']:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'head_sha_mismatch'}
    if sb_res['target_diff_sha256'] != ZERO_HASH and att_res['diff_sha256'] != sb_res['target_diff_sha256']:
        return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bundle', 'ok': False, 'reason': 'diff_sha256_mismatch'}
    return {
        'protocol': SCOUT_BILL_PROTOCOL,
        'kind': 'scout_bundle',
        'ok': True,
        'scout_bill_id': sb_res['scout_bill_id'],
        'attestation_id': att_res['attestation_id'],
        'network': sb_res['network'],
        'repo': sb_res['repo'],
        'pr_number': sb_res['pr_number'],
        'target_head_sha': sb_res['target_head_sha'],
        'target_diff_sha256': sb_res['target_diff_sha256'],
        'diff_sha256': att_res['diff_sha256'],
        'amount_units': sb_res['amount_units'],
        'backing_tier': sb_res['backing_tier'],
        'payment_hash': sb_res['payment_hash'],
        'issuer_handle': sb_res['issuer_handle'],
        'issuer_pubkey': sb_res['issuer_pubkey'],
        'attester_handle': att_res['attester_handle'],
        'attester_pubkey': att_res['attester_pubkey'],
        'risk_grade': att_res['risk_grade'],
        'created_at': sb_res['created_at'],
        'expires_at': sb_res['expires_at'],
        'attested_at': att_res['created_at'],
    }


def htlc_reveal_statement(rev) -> str:
    if not _is_obj(rev):
        fail('invalid_field', 'invalid reveal')
    if not isinstance(rev.get('network'), str) or not _BILL_NET_RE.match(rev['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(rev.get('bill_id'), str) or not ANY_BILL_ID_RE.match(rev['bill_id']):
        fail('invalid_field', 'invalid bill_id')
    if not isinstance(rev.get('revealer_handle'), str) or not _HANDLE_RE.match(rev['revealer_handle']):
        fail('invalid_field', 'invalid revealer_handle')
    if not isinstance(rev.get('revealer_pubkey'), str) or not _PUBKEY_RE.match(rev['revealer_pubkey']):
        fail('invalid_field', 'invalid revealer_pubkey')
    if not isinstance(rev.get('payment_hash'), str) or not _HEX64_RE.match(rev['payment_hash']) or rev['payment_hash'] == ZERO_HASH:
        fail('invalid_field', 'invalid payment_hash')
    if not isinstance(rev.get('preimage'), str) or not _HEX64_RE.match(rev['preimage']):
        fail('invalid_field', 'invalid preimage')
    if sha256_hex(bytes.fromhex(rev['preimage'])) != rev['payment_hash']:
        fail('invalid_field', 'preimage SHA-256 does not match payment_hash')
    try:
        _parse_iso_utc_ms(rev.get('revealed_at'), 'revealed_at')
    except ValueError as e:
        fail('invalid_field', str(e))
    return '\n'.join([
        HTLC_REVEAL_PROTOCOL,
        rev['network'],
        rev['bill_id'],
        rev['revealer_handle'],
        rev['revealer_pubkey'].lower(),
        rev['payment_hash'].lower(),
        rev['preimage'].lower(),
        rev['revealed_at'],
    ])


def sign_htlc_reveal(fields: dict, secret_key=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'signHtlcReveal requires a fields object')
    det = bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options else deterministic
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    revealer_pubkey = derive_public_key(sk)
    if fields.get('revealer_pubkey') is not None and fields.get('revealer_pubkey') != revealer_pubkey:
        fail('invalid_field', 'revealer_pubkey does not match secret_key')
    bill_id = _first_not_none(fields.get('bill_id'), fields.get('billId'))
    if not isinstance(bill_id, str) or not ANY_BILL_ID_RE.match(bill_id):
        fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex> or gbs_<16 lowercase hex>')
    network = _first_not_none(fields.get('network'), 'valun-testnet-1')
    if not isinstance(network, str) or not _BILL_NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    revealer_handle = _first_not_none(fields.get('revealer_handle'), fields.get('revealerHandle'), fields.get('handle'))
    if not isinstance(revealer_handle, str) or not _HANDLE_RE.match(revealer_handle):
        fail('invalid_field', 'revealer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    raw_preimage = js_trim(fields['preimage']) if isinstance(fields.get('preimage'), str) else ''
    if not _HEX64_ANY_RE.match(raw_preimage):
        fail('invalid_field', 'preimage must be 64 hex characters')
    preimage = raw_preimage.lower()
    computed_hash = sha256_hex(bytes.fromhex(preimage))
    raw_pay_hash = _first_not_none(fields.get('payment_hash'), fields.get('paymentHash'))
    payment_hash = computed_hash
    if raw_pay_hash is not None:
        trimmed = js_trim(raw_pay_hash) if isinstance(raw_pay_hash, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'payment_hash must be 64 hex characters')
        payment_hash = trimmed.lower()
    if payment_hash == ZERO_HASH:
        fail('invalid_field', 'payment_hash must be non-zero')
    if computed_hash != payment_hash:
        fail('invalid_field', 'preimage SHA-256 does not match payment_hash')
    revealed_at = _first_not_none(fields.get('revealed_at'), fields.get('revealedAt'), _now_iso_utc())
    if not _is_valid_iso_utc(revealed_at):
        fail('invalid_field', 'invalid revealed_at')
    draft = {
        'protocol': HTLC_REVEAL_PROTOCOL,
        'network': network,
        'bill_id': bill_id,
        'revealer_handle': revealer_handle,
        'revealer_pubkey': revealer_pubkey,
        'payment_hash': payment_hash,
        'preimage': preimage,
        'revealed_at': revealed_at,
    }
    stmt = htlc_reveal_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


def verify_htlc_reveal(inp) -> dict:
    r = inp['reveal'] if _is_obj(inp) and 'signature' not in inp and _is_obj(inp.get('reveal')) else inp
    if not _is_obj(r):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_reveal'}
    if r.get('protocol') != HTLC_REVEAL_PROTOCOL:
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(r.get('network'), str) or not _BILL_NET_RE.match(r['network']):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(r.get('bill_id'), str) or not ANY_BILL_ID_RE.match(r['bill_id']):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_bill_id'}
    if not isinstance(r.get('revealer_handle'), str) or not _HANDLE_RE.match(r['revealer_handle']):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_revealer_handle'}
    if (not isinstance(r.get('revealer_pubkey'), str)
            or not _PUBKEY_RE.match(r['revealer_pubkey'])
            or not is_valid_public_key(r['revealer_pubkey'])):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_revealer_pubkey'}
    if not isinstance(r.get('payment_hash'), str) or not _HEX64_RE.match(r['payment_hash']) or r['payment_hash'] == ZERO_HASH:
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_payment_hash'}
    if not isinstance(r.get('preimage'), str) or not _HEX64_RE.match(r['preimage']):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_preimage'}
    if sha256_hex(bytes.fromhex(r['preimage'])) != r['payment_hash']:
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'preimage_hash_mismatch'}
    if not _is_valid_iso_utc(r.get('revealed_at')):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_revealed_at'}
    if not isinstance(r.get('signature'), str) or not _SIG_RE.match(r['signature']):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_signature'}
    stmt = htlc_reveal_statement(r)
    if not schnorr_verify(r['signature'], stmt, r['revealer_pubkey']):
        return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': HTLC_REVEAL_PROTOCOL,
        'kind': 'htlc_reveal',
        'ok': True,
        'bill_id': r['bill_id'],
        'network': r['network'],
        'revealer_handle': r['revealer_handle'],
        'revealer_pubkey': r['revealer_pubkey'],
        'payment_hash': r['payment_hash'],
        'preimage': r['preimage'],
        'revealed_at': r['revealed_at'],
    }


def verify_bill_payload(inp, *, now_ms=None) -> dict:
    if not _is_obj(inp):
        return {'protocol': BILL_PROTOCOL, 'kind': 'unknown', 'ok': False, 'reason': 'invalid_payload'}
    has_scout_key = inp.get('scout_bill') is not None
    has_attest_key = inp.get('attestation') is not None
    has_reveal_key = inp.get('reveal') is not None
    if has_scout_key and has_attest_key:
        return verify_scout_bundle(inp, now_ms=now_ms)
    if has_scout_key:
        if not _is_obj(inp['scout_bill']):
            return {'protocol': SCOUT_BILL_PROTOCOL, 'kind': 'scout_bill', 'ok': False, 'reason': 'invalid_scout_bill'}
        return verify_scout_bill_post(inp['scout_bill'], now_ms=now_ms)
    if has_reveal_key:
        if not _is_obj(inp['reveal']):
            return {'protocol': HTLC_REVEAL_PROTOCOL, 'kind': 'htlc_reveal', 'ok': False, 'reason': 'invalid_reveal'}
        return verify_htlc_reveal(inp['reveal'])
    if (inp.get('protocol') == SCOUT_BILL_PROTOCOL
            or (inp.get('protocol') is None and ('scout_bill_id' in inp or 'target_head_sha' in inp))):
        if has_attest_key:
            return verify_scout_bundle({'scout_bill': inp, 'attestation': inp['attestation']}, now_ms=now_ms)
        return verify_scout_bill_post(inp, now_ms=now_ms)
    if (inp.get('protocol') == HTLC_REVEAL_PROTOCOL
            or (inp.get('protocol') is None and ('preimage' in inp or 'revealer_handle' in inp))):
        return verify_htlc_reveal(inp)
    has_bill_key = inp.get('bill') is not None
    has_claim_key = inp.get('claim') is not None
    looks_like_bill = 'issuer_handle' in inp or 'issue_number' in inp or 'amount_units' in inp
    looks_like_claim = 'claimant_handle' in inp or 'merge_commit_sha' in inp or 'pr_number' in inp

    if has_bill_key and has_claim_key:
        if not _is_obj(inp['bill']):
            return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'invalid_bill'}
        if not _is_obj(inp['claim']):
            return {'protocol': BILL_PROTOCOL, 'kind': 'bundle', 'ok': False, 'reason': 'invalid_claim'}
        return _verify_bill_bundle(inp['bill'], inp['claim'], now_ms=now_ms)
    if has_bill_key and not has_claim_key:
        if not _is_obj(inp['bill']):
            return {'protocol': BILL_PROTOCOL, 'kind': 'bill', 'ok': False, 'reason': 'invalid_bill'}
        return verify_bill_post(inp['bill'], now_ms=now_ms)
    if not has_bill_key and has_claim_key:
        if not _is_obj(inp['claim']):
            return {'protocol': BILL_CLAIM_PROTOCOL, 'kind': 'claim', 'ok': False, 'reason': 'invalid_claim'}
        if looks_like_bill:
            return _verify_bill_bundle(inp, inp['claim'], now_ms=now_ms)
        return verify_bill_claim(inp['claim'])
    if inp.get('protocol') == BILL_CLAIM_PROTOCOL or (inp.get('protocol') is None and looks_like_claim and not looks_like_bill):
        return verify_bill_claim(inp)
    if inp.get('protocol') == BILL_PROTOCOL or looks_like_bill:
        return verify_bill_post(inp, now_ms=now_ms)
    if looks_like_claim:
        return verify_bill_claim(inp)
    if isinstance(inp.get('protocol'), str):
        return {'protocol': BILL_PROTOCOL, 'kind': 'unknown', 'ok': False, 'reason': 'invalid_protocol'}
    return {'protocol': BILL_PROTOCOL, 'kind': 'unknown', 'ok': False, 'reason': 'invalid_payload'}


def post_bill(bill: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/bills' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(bill, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/bills failed with HTTP %d%s' % (res['status'], detail))
    return j


def post_bill_claim(claim: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/bills/claim' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(claim, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/bills/claim failed with HTTP %d%s' % (res['status'], detail))
    return j


def post_scout_bill(scout_bill: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/scout-bills' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(scout_bill, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/scout-bills failed with HTTP %d%s' % (res['status'], detail))
    return j


def claim_scout_bill(payload: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if not _is_obj(payload):
        fail('invalid_field', 'claimScoutBill requires {scout_bill_id, attestation}')
    scout_bill_id = _first_not_none(payload.get('scout_bill_id'), payload.get('scoutBillId'))
    if not isinstance(scout_bill_id, str) or not SCOUT_BILL_ID_RE.match(scout_bill_id):
        fail('invalid_field', 'scout_bill_id must match gbs_<16 lowercase hex>')
    att_obj = extract_attestation_object(payload.get('attestation'))
    v_res = verify_attestation(att_obj)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid attestation (%s)' % v_res.get('reason'))
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/scout-bills/claim' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps({'scout_bill_id': scout_bill_id, 'attestation': att_obj}, separators=(',', ':')),
                       opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/scout-bills/claim failed with HTTP %d%s' % (res['status'], detail))
    return j


def post_htlc_reveal(reveal: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/bills/reveal-preimage' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(reveal, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/bills/reveal-preimage failed with HTTP %d%s' % (res['status'], detail))
    return j


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def _normalize_claim_subrow(raw_claim, fallback_network: str, bill_id: str, fallback_repo: str):
    if not _is_obj(raw_claim):
        return None
    ch = raw_claim.get('claimant_handle')
    claimant_handle = ch if isinstance(ch, str) and _HANDLE_RE.match(ch) else None
    cpk = raw_claim.get('claimant_pubkey')
    claimant_pubkey = cpk if isinstance(cpk, str) and _PUBKEY_RE.match(cpk) else None
    pr_number = _safe_bounded_int(raw_claim.get('pr_number'), 1, _MAX_ISSUE_NUMBER)
    mcs = raw_claim.get('merge_commit_sha')
    merge_commit_sha = mcs.lower() if isinstance(mcs, str) and _SHA40_LOWER_RE.match(mcs.lower()) else None
    if claimant_handle is None and pr_number is None and merge_commit_sha is None:
        return None
    net_raw = raw_claim.get('network')
    network = net_raw if isinstance(net_raw, str) and _BILL_NET_RE.match(net_raw) else fallback_network
    cbid = raw_claim.get('bill_id')
    claim_bill_id = cbid if isinstance(cbid, str) and BILL_ID_RE.match(cbid) else bill_id
    crepo = raw_claim.get('repo')
    repo = js_trim(crepo) if isinstance(crepo, str) and is_valid_bill_repo(js_trim(crepo)) else fallback_repo
    cat = raw_claim.get('claimed_at')
    claimed_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    csig = raw_claim.get('signature')
    signature = csig if isinstance(csig, str) and _SIG_RE.match(csig) else None
    candidate = {
        'protocol': BILL_CLAIM_PROTOCOL,
        'network': network,
        'bill_id': claim_bill_id,
        'claimant_handle': claimant_handle,
        'claimant_pubkey': claimant_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'merge_commit_sha': merge_commit_sha,
        'claimed_at': claimed_at,
        'signature': signature,
    }
    out = dict(candidate)
    out['signature_valid'] = verify_bill_claim(candidate)['ok']
    return out


def _normalize_bill_row(item):
    if not _is_obj(item):
        return None
    b = item['bill'] if _is_obj(item.get('bill')) else item
    bid = b.get('bill_id')
    bill_id = bid if isinstance(bid, str) and BILL_ID_RE.match(bid) else None
    if not bill_id:
        return None
    raw_repo = js_trim(b['repo']) if isinstance(b.get('repo'), str) else ''
    if not is_valid_bill_repo(raw_repo):
        return None
    issue_number = _safe_bounded_int(b.get('issue_number'), 1, _MAX_ISSUE_NUMBER)
    if issue_number is None:
        return None
    net_raw = b.get('network')
    network = net_raw if isinstance(net_raw, str) and _BILL_NET_RE.match(net_raw) else 'valun-testnet-1'
    ih = b.get('issuer_handle')
    issuer_handle = ih if isinstance(ih, str) and _HANDLE_RE.match(ih) else None
    ipk = b.get('issuer_pubkey')
    issuer_pubkey = ipk if isinstance(ipk, str) and _PUBKEY_RE.match(ipk) else None
    amount_units = _safe_bounded_int(b.get('amount_units'), 1, _MAX_AMOUNT_UNITS) or 0
    bt = b.get('backing_tier')
    backing_tier = bt if bt in BILL_BACKING_TIERS else 'credit'
    ph = b.get('payment_hash')
    payment_hash = ph.lower() if isinstance(ph, str) and _HEX64_RE.match(ph.lower()) else ZERO_HASH
    t_raw = b.get('title')
    if isinstance(t_raw, str) and _is_valid_bill_title(js_trim(t_raw)):
        clean_title = js_trim(t_raw)
    else:
        fallback_t = t_raw if isinstance(t_raw, str) and js_trim(t_raw) else 'Fix %s#%d' % (raw_repo, issue_number)
        clean_title = display_text(fallback_t, 140)
    cat = b.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    eat = b.get('expires_at')
    expires_at = eat if isinstance(eat, str) and _is_valid_iso_utc(eat) else None
    sig_raw = b.get('signature')
    signature = sig_raw if isinstance(sig_raw, str) and _SIG_RE.match(sig_raw) else None
    claim_src = item['claim'] if _is_obj(item.get('claim')) else b['claim'] if _is_obj(b.get('claim')) else item
    claim = _normalize_claim_subrow(claim_src, network, bill_id, raw_repo)
    raw_status = _first_not_none(item.get('status'), b.get('status'))
    status = (raw_status if isinstance(raw_status, str) and _SAFE_STATUS_RE.match(raw_status)
              else ('claimed_merged' if claim else 'open'))
    candidate = {
        'protocol': BILL_PROTOCOL,
        'network': network,
        'bill_id': bill_id,
        'issuer_handle': issuer_handle,
        'issuer_pubkey': issuer_pubkey,
        'repo': raw_repo,
        'issue_number': issue_number,
        'amount_units': amount_units,
        'backing_tier': backing_tier,
        'payment_hash': payment_hash,
        'title': clean_title,
        'created_at': created_at,
        'expires_at': expires_at,
        'signature': signature,
    }
    out = dict(candidate)
    out['status'] = status
    out['issue_url'] = 'https://github.com/%s/issues/%d' % (raw_repo.lower(), issue_number)
    out['signature_valid'] = verify_bill_post(candidate)['ok']
    out['claim'] = claim
    return out


def normalize_bills(root, origin: str = DEFAULT_ORIGIN, repo=None, status=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    status_filter = clean_bill_status(status)
    raw_list = (j['bills'] if isinstance(j.get('bills'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_bill_row(x) for x in raw_list) if r is not None]
    if repo_filter:
        rows = [r for r in rows if r['repo'].lower() == repo_filter]
    if status_filter:
        rows = [r for r in rows if r['status'] == status_filter]
    rows = rows[:100]
    open_count = sum(1 for r in rows if r['status'] == 'open')
    claimed_merged_count = sum(1 for r in rows if r['status'] == 'claimed_merged')
    total_amount_units = sum(r['amount_units'] for r in rows)
    return {
        'protocol': BILL_PROTOCOL,
        'origin': clean_orig,
        'repo': repo_filter,
        'status': status_filter,
        'summary': {
            'total_count': len(rows),
            'open_count': open_count,
            'claimed_merged_count': claimed_merged_count,
            'total_amount_units': total_amount_units,
        },
        'bills': rows,
    }


def _check_bills_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no GitBills list yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _BILLS_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no GitBills list yet.')
    if not isinstance(j.get('bills'), list) and not isinstance(j.get('items'), list) and not isinstance(j.get('rows'), list):
        fail('not_available', 'gitbills.com has no GitBills list yet.')


def fetch_bills(repo=None, status=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    status_filter = clean_bill_status(status)
    qs = []
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if status_filter:
        qs.append('status=%s' % quote(status_filter, safe=''))
    url = '%s/pilot/v1/gitbills/bills%s' % (clean_orig, ('?' + '&'.join(qs)) if qs else '')
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills list')
    _check_bills_shape(res['json'])
    return normalize_bills(res['json'], clean_orig, repo_filter, status_filter)


def _clean_pr_number_filter(raw):
    if raw is None:
        return None
    n = int(js_trim(raw)) if isinstance(raw, str) and re.match(r'^[1-9][0-9]{0,7}\Z', js_trim(raw), re.ASCII) else raw
    if not _is_safe_int(n, 1, _MAX_ISSUE_NUMBER):
        fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.')
    return n


def _normalize_scout_attestation_subrow(raw_att):
    if not _is_obj(raw_att) or not isinstance(raw_att.get('attestation_id'), str) or not ATTESTATION_ID_RE.match(raw_att['attestation_id']):
        return None
    v_res = verify_attestation(raw_att)
    out = dict(raw_att)
    out['protocol'] = ATTESTATION_PROTOCOL
    out['signature_valid'] = v_res['ok']
    return out


def _normalize_scout_bill_row(item):
    if not _is_obj(item):
        return None
    sb = item['scout_bill'] if _is_obj(item.get('scout_bill')) else item
    sbid = sb.get('scout_bill_id')
    scout_bill_id = sbid if isinstance(sbid, str) and SCOUT_BILL_ID_RE.match(sbid) else None
    if not scout_bill_id:
        return None
    raw_repo = js_trim(sb['repo']) if isinstance(sb.get('repo'), str) else ''
    if not is_valid_bill_repo(raw_repo):
        return None
    pr_number = _safe_bounded_int(sb.get('pr_number'), 1, _MAX_ISSUE_NUMBER)
    if pr_number is None:
        return None
    net_raw = sb.get('network')
    network = net_raw if isinstance(net_raw, str) and _BILL_NET_RE.match(net_raw) else 'valun-testnet-1'
    ih = sb.get('issuer_handle')
    issuer_handle = ih if isinstance(ih, str) and _HANDLE_RE.match(ih) else None
    ipk = sb.get('issuer_pubkey')
    issuer_pubkey = ipk if isinstance(ipk, str) and _PUBKEY_RE.match(ipk) else None
    ths = sb.get('target_head_sha')
    target_head_sha = ths.lower() if isinstance(ths, str) and _SHA40_LOWER_RE.match(ths.lower()) else None
    tds = sb.get('target_diff_sha256')
    target_diff_sha256 = tds.lower() if isinstance(tds, str) and _HEX64_RE.match(tds.lower()) else ZERO_HASH
    amount_units = _safe_bounded_int(sb.get('amount_units'), 1, _MAX_AMOUNT_UNITS) or 0
    bt = sb.get('backing_tier')
    backing_tier = bt if bt in BILL_BACKING_TIERS else 'credit'
    ph = sb.get('payment_hash')
    payment_hash = ph.lower() if isinstance(ph, str) and _HEX64_RE.match(ph.lower()) else ZERO_HASH
    cat = sb.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    eat = sb.get('expires_at')
    expires_at = eat if isinstance(eat, str) and _is_valid_iso_utc(eat) else None
    sig_raw = sb.get('signature')
    signature = sig_raw if isinstance(sig_raw, str) and _SIG_RE.match(sig_raw) else None
    att_src = item['attestation'] if _is_obj(item.get('attestation')) else sb['attestation'] if _is_obj(sb.get('attestation')) else None
    attestation = _normalize_scout_attestation_subrow(att_src)
    raw_status = _first_not_none(item.get('status'), sb.get('status'))
    status = (raw_status if isinstance(raw_status, str) and _SAFE_STATUS_RE.match(raw_status)
              else ('claimed_attested' if attestation else 'open'))
    candidate = {
        'protocol': SCOUT_BILL_PROTOCOL,
        'network': network,
        'scout_bill_id': scout_bill_id,
        'issuer_handle': issuer_handle,
        'issuer_pubkey': issuer_pubkey,
        'repo': raw_repo,
        'pr_number': pr_number,
        'target_head_sha': target_head_sha,
        'target_diff_sha256': target_diff_sha256,
        'amount_units': amount_units,
        'backing_tier': backing_tier,
        'payment_hash': payment_hash,
        'created_at': created_at,
        'expires_at': expires_at,
        'signature': signature,
    }
    out = dict(candidate)
    out['status'] = status
    out['pr_url'] = 'https://github.com/%s/pull/%d' % (raw_repo.lower(), pr_number)
    out['signature_valid'] = verify_scout_bill_post(candidate)['ok']
    out['attestation'] = attestation
    return out


def normalize_scout_bills(root, origin: str = DEFAULT_ORIGIN, repo=None, pr=None, status=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    pr_filter = _clean_pr_number_filter(pr)
    status_filter = clean_scout_bill_status(status)
    raw_list = (j['scout_bills'] if isinstance(j.get('scout_bills'), list)
                else j['bills'] if isinstance(j.get('bills'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_scout_bill_row(x) for x in raw_list) if r is not None]
    if repo_filter:
        rows = [r for r in rows if r['repo'].lower() == repo_filter]
    if pr_filter is not None:
        rows = [r for r in rows if r['pr_number'] == pr_filter]
    if status_filter:
        rows = [r for r in rows if r['status'] == status_filter]
    rows = rows[:100]
    open_count = sum(1 for r in rows if r['status'] == 'open')
    claimed_count = sum(1 for r in rows if r['status'] in ('claimed_attested', 'claimed'))
    total_amount_units = sum(r['amount_units'] for r in rows)
    return {
        'protocol': SCOUT_BILL_PROTOCOL,
        'origin': clean_orig,
        'repo': repo_filter,
        'pr_number': pr_filter,
        'status': status_filter,
        'summary': {
            'total_count': len(rows),
            'open_count': open_count,
            'claimed_attested_count': claimed_count,
            'total_amount_units': total_amount_units,
        },
        'scout_bills': rows,
    }


def _check_scout_bills_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no Scout Verification Bills list yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not re.search(r'(?:scout|bill|pilot)', proto, re.I):
        fail('not_available', 'gitbills.com has no Scout Verification Bills list yet.')
    if (not isinstance(j.get('scout_bills'), list)
            and not isinstance(j.get('bills'), list)
            and not isinstance(j.get('items'), list)
            and not isinstance(j.get('rows'), list)):
        fail('not_available', 'gitbills.com has no Scout Verification Bills list yet.')


def fetch_scout_bills(repo=None, pr=None, status=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    pr_filter = _clean_pr_number_filter(pr)
    status_filter = clean_scout_bill_status(status)
    qs = []
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if pr_filter is not None:
        qs.append('pr=%s' % quote(str(pr_filter), safe=''))
    if status_filter:
        qs.append('status=%s' % quote(status_filter, safe=''))
    url = '%s/pilot/v1/gitbills/scout-bills%s' % (clean_orig, ('?' + '&'.join(qs)) if qs else '')
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'Scout Verification Bills list')
    _check_scout_bills_shape(res['json'])
    return normalize_scout_bills(res['json'], clean_orig, repo_filter, pr_filter, status_filter)


def format_bill_post_terminal(result: dict) -> str:
    b = result['bill']
    lines = [
        'GitBills bill (%s): %s on %s#%d (%s)' % (
            result['protocol'], b['bill_id'], b['repo'], b['issue_number'], 'posted' if result['posted'] else 'offline'),
        '  Title:      %s' % display_text(b['title'], 140),
        '  Amount:     %d units (backing: %s)' % (b['amount_units'], b['backing_tier']),
        '  Issuer:     @%s (%s)' % (b['issuer_handle'], b['issuer_pubkey']),
        '  Expires:    %s' % b['expires_at'],
    ]
    if b['backing_tier'] == 'pow_htlc' or b['payment_hash'] != ZERO_HASH:
        lines.append('  Pay hash:   %s' % b['payment_hash'])
    return '\n'.join(lines)


def format_bill_claim_terminal(result: dict) -> str:
    c = result['claim']
    return '\n'.join([
        'GitBills bill claim (%s): %s -> %s#%d (%s)' % (
            result['protocol'], c['bill_id'], c['repo'], c['pr_number'], 'posted' if result['posted'] else 'offline'),
        '  Commit:     %s' % c['merge_commit_sha'],
        '  Claimant:   @%s (%s)' % (c['claimant_handle'], c['claimant_pubkey']),
        '  Claimed at: %s' % c['claimed_at'],
    ])


def format_bills_list_terminal(view: dict) -> str:
    s = view['summary']
    filter_parts = []
    if view['repo']:
        filter_parts.append(view['repo'])
    if view['status']:
        filter_parts.append('status=%s' % view['status'])
    filter_note = ' [%s]' % ', '.join(filter_parts) if filter_parts else ''
    lines = [
        'GitBills bills%s: %d bill(s) (%d open, %d claimed_merged, %d units)' % (
            filter_note, s['total_count'], s['open_count'], s['claimed_merged_count'], s['total_amount_units']),
    ]
    if not view['bills']:
        lines.append('  No matching GitBills found.')
        return '\n'.join(lines)
    for b in view['bills']:
        issuer = ' by @%s' % b['issuer_handle'] if b['issuer_handle'] else ''
        claim_note = ''
        if b['claim']:
            c = b['claim']
            pr_part = 'PR #%d' % c['pr_number'] if c['pr_number'] is not None else 'claimed'
            who_part = ' @%s' % c['claimant_handle'] if c['claimant_handle'] else ''
            sha_part = ' (%s)' % c['merge_commit_sha'][:12] if c['merge_commit_sha'] else ''
            claim_note = ' -> %s%s%s' % (pr_part, who_part, sha_part)
        lines.append('  [%s] %s %s#%d: %d units (%s)%s%s -- %s' % (
            b['status'], b['bill_id'], b['repo'], b['issue_number'], b['amount_units'], b['backing_tier'],
            issuer, claim_note, display_text(b['title'], 100)))
    return '\n'.join(lines)


def format_bill_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills atomic bill verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    if res.get('kind') == 'claim':
        return '\n'.join([
            'GitBills atomic bill verification: valid (%s, claim)' % res['protocol'],
            '  Bill ID:    %s -> %s#%d' % (res['bill_id'], res['repo'], res['pr_number']),
            '  Commit:     %s' % res['merge_commit_sha'],
            '  Claimant:   @%s (%s)' % (res['claimant_handle'], res['claimant_pubkey']),
            '  Claimed at: %s' % res['claimed_at'],
        ])
    if res.get('kind') == 'bundle':
        return '\n'.join([
            'GitBills atomic bill verification: valid (%s + %s, bundle)' % (BILL_PROTOCOL, BILL_CLAIM_PROTOCOL),
            '  Bill ID:    %s (%s#%d -> PR #%d)' % (res['bill_id'], res['repo'], res['issue_number'], res['pr_number']),
            '  Amount:     %d units (%s)' % (res['amount_units'], res['backing_tier']),
            '  Issuer:     @%s -> Claimant: @%s' % (res['issuer_handle'], res['claimant_handle']),
            '  Commit:     %s' % res['merge_commit_sha'],
        ])
    if res.get('kind') == 'scout_bill':
        return '\n'.join([
            'GitBills atomic bill verification: valid (%s, scout_bill)' % res['protocol'],
            '  Scout ID:   %s (%s#%d @ %s)' % (res['scout_bill_id'], res['repo'], res['pr_number'], res['target_head_sha'][:12]),
            '  Amount:     %d units (%s)' % (res['amount_units'], res['backing_tier']),
            '  Issuer:     @%s (%s)' % (res['issuer_handle'], res['issuer_pubkey']),
            '  Expires:    %s' % res['expires_at'],
        ])
    if res.get('kind') == 'scout_bundle':
        return '\n'.join([
            'GitBills atomic bill verification: valid (%s + %s, scout_bundle)' % (SCOUT_BILL_PROTOCOL, ATTESTATION_PROTOCOL),
            '  Scout ID:   %s -> %s (%s#%d)' % (res['scout_bill_id'], res['attestation_id'], res['repo'], res['pr_number']),
            '  Amount:     %d units (%s)' % (res['amount_units'], res['backing_tier']),
            '  Issuer:     @%s -> Attester: @%s' % (res['issuer_handle'], res['attester_handle']),
            '  Head SHA:   %s (diff %s, grade %s)' % (res['target_head_sha'], res['diff_sha256'][:12], res['risk_grade']),
        ])
    if res.get('kind') == 'htlc_reveal':
        return '\n'.join([
            'GitBills atomic bill verification: valid (%s, htlc_reveal)' % res['protocol'],
            '  Bill ID:    %s' % res['bill_id'],
            '  Revealer:   @%s (%s)' % (res['revealer_handle'], res['revealer_pubkey']),
            '  Pay hash:   %s' % res['payment_hash'],
            '  Preimage:   %s' % res['preimage'],
        ])
    return '\n'.join([
        'GitBills atomic bill verification: valid (%s, bill)' % res['protocol'],
        '  Bill ID:    %s (%s#%d)' % (res['bill_id'], res['repo'], res['issue_number']),
        '  Amount:     %d units (%s)' % (res['amount_units'], res['backing_tier']),
        '  Issuer:     @%s (%s)' % (res['issuer_handle'], res['issuer_pubkey']),
        '  Expires:    %s' % res['expires_at'],
    ])


def format_scout_bill_post_terminal(result: dict) -> str:
    sb = result['scout_bill']
    diff_note = ' (diff %s)' % sb['target_diff_sha256'][:12] if sb['target_diff_sha256'] != ZERO_HASH else ''
    lines = [
        'GitBills scout bill (%s): %s on %s#%d (%s)' % (
            result['protocol'], sb['scout_bill_id'], sb['repo'], sb['pr_number'], 'posted' if result['posted'] else 'offline'),
        '  Head SHA:   %s%s' % (sb['target_head_sha'], diff_note),
        '  Amount:     %d units (backing: %s)' % (sb['amount_units'], sb['backing_tier']),
        '  Issuer:     @%s (%s)' % (sb['issuer_handle'], sb['issuer_pubkey']),
        '  Expires:    %s' % sb['expires_at'],
    ]
    if sb['backing_tier'] == 'pow_htlc' or sb['payment_hash'] != ZERO_HASH:
        lines.append('  Pay hash:   %s' % sb['payment_hash'])
    return '\n'.join(lines)


def format_scout_bill_claim_terminal(result: dict) -> str:
    a = result['attestation']
    return '\n'.join([
        'GitBills scout bill claim (%s): %s <- %s (%s)' % (
            result['protocol'], result['scout_bill_id'], a['attestation_id'], 'posted' if result['posted'] else 'offline'),
        '  Head SHA:   %s (diff %s, grade %s)' % (a['head_sha'], a['diff_sha256'][:12], a['risk_grade']),
        '  Attester:   @%s (%s)' % (a['attester_handle'], a['attester_pubkey']),
        '  Attested:   %s' % a['created_at'],
    ])


def format_scout_bills_list_terminal(view: dict) -> str:
    s = view['summary']
    filter_parts = []
    if view['repo']:
        filter_parts.append(view['repo'])
    if view['pr_number'] is not None:
        filter_parts.append('pr=%d' % view['pr_number'])
    if view['status']:
        filter_parts.append('status=%s' % view['status'])
    filter_note = ' [%s]' % ', '.join(filter_parts) if filter_parts else ''
    lines = [
        'GitBills scout bills%s: %d bill(s) (%d open, %d claimed_attested, %d units)' % (
            filter_note, s['total_count'], s['open_count'], s['claimed_attested_count'], s['total_amount_units']),
    ]
    if not view['scout_bills']:
        lines.append('  No matching Scout Verification Bills found.')
        return '\n'.join(lines)
    for sb in view['scout_bills']:
        issuer = ' by @%s' % sb['issuer_handle'] if sb['issuer_handle'] else ''
        head_part = ' @ %s' % sb['target_head_sha'][:12] if sb['target_head_sha'] else ''
        att_part = (' -> @%s (%s)' % (sb['attestation']['attester_handle'], sb['attestation']['attestation_id'])
                    if sb['attestation'] and sb['attestation'].get('attester_handle') else '')
        lines.append('  [%s] %s %s#%d%s: %d units (%s)%s%s' % (
            sb['status'], sb['scout_bill_id'], sb['repo'], sb['pr_number'], head_part,
            sb['amount_units'], sb['backing_tier'], issuer, att_part))
    return '\n'.join(lines)


def format_htlc_reveal_terminal(result: dict) -> str:
    r = result['reveal']
    return '\n'.join([
        'GitBills HTLC preimage reveal (%s): %s (%s)' % (
            result['protocol'], r['bill_id'], 'posted' if result['posted'] else 'offline'),
        '  Revealer:   @%s (%s)' % (r['revealer_handle'], r['revealer_pubkey']),
        '  Pay hash:   %s' % r['payment_hash'],
        '  Preimage:   %s' % r['preimage'],
        '  Revealed:   %s' % r['revealed_at'],
    ])
