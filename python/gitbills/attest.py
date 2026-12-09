"""Cryptographic diff-bound execution attestations (gitbills-attestation/1, src/attest.js):
offline secp256k1 Basis Schnorr signing of proven worktree runs, git trailers, offline verification, and live queries.
"""
from __future__ import annotations

import base64
import datetime
import json
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .preflight import DEFAULT_ORIGIN, clean_origin
from .prove import PROOF_PROTOCOL
from .remote import request_json
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import ascii_json, display_text, fail, has_lone_surrogate, js_trim, sha256_hex, utf16_key
from .vouch import clean_sha

ATTESTATION_PROTOCOL = 'gitbills-attestation/1'
ATTESTATION_ID_RE = re.compile(r'^gba_[0-9a-f]{16}\Z', re.ASCII)
ATTESTATION_RISK_GRADES = ('A', 'B', 'C', 'D', 'F')

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_HEX64_ANY_RE = re.compile(r'^[0-9a-fA-F]{64}\Z', re.ASCII)
_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}\Z', re.ASCII)
_REPO_URL_RE = re.compile(
    r'^https://(?:www\.)?(?:github|gitbills)\.com/([^/?#\x00-\x20\x7f]+)/([^/?#\x00-\x20\x7f]+?)(?:\.git)?/?\Z',
    re.I | re.ASCII,
)
_COMMAND_RE = re.compile(r'^[\x20-\x7e]{1,500}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_TRAILER_LINE_RE = re.compile(r'^[ \t]*GitBills-Attestation:[ \t]*([A-Za-z0-9_-]{40,16384})[ \t]*\Z', re.ASCII)
_TRAILER_MARKER_RE = re.compile(r'(?:^|\r?\n)[ \t]*GitBills-Attestation:', re.I | re.ASCII)
_B64URL_RE = re.compile(r'^[A-Za-z0-9_-]+\Z', re.ASCII)
_ATTEST_PROTO_RE = re.compile(r'(?:attest|pilot|gitbills)', re.I)
_DRIVE_RE = re.compile(r'^[A-Za-z]:', re.ASCII)
_POS_INT_RE = re.compile(r'^[1-9][0-9]{0,7}\Z', re.ASCII)

_MAX_PR_NUMBER = 10_000_000
_MAX_TEST_FILES = 64
_MAX_TEST_PATH_LEN = 1024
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


def _is_valid_repo(value) -> bool:
    if not isinstance(value, str) or not _REPO_RE.match(value):
        return False
    owner, name = value.split('/')
    return owner not in ('.', '..') and name not in ('.', '..')


def _clean_repo(value) -> str:
    s = js_trim(value) if isinstance(value, str) else ''
    url = _REPO_URL_RE.match(s)
    if url:
        s = '%s/%s' % (url.group(1), url.group(2))
    if not _is_valid_repo(s):
        fail('invalid_repo', 'Not a repository: use OWNER/REPO (letters, digits, ., _ and -).')
    return s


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


def create_attestation_id() -> str:
    return 'gba_' + secrets.token_hex(8)


def _is_valid_relative_test_path(p) -> bool:
    if not isinstance(p, str) or not 1 <= len(p) <= _MAX_TEST_PATH_LEN:
        return False
    if '\0' in p or '\r' in p or '\n' in p or '\\' in p or has_lone_surrogate(p):
        return False
    if _DRIVE_RE.match(p):
        return False
    segs = p.split('/')
    return len(segs) >= 1 and all(s not in ('', '.', '..') for s in segs)


def _is_valid_test_files(files) -> bool:
    return isinstance(files, list) and 1 <= len(files) <= _MAX_TEST_FILES and all(
        _is_valid_relative_test_path(p) for p in files
    )


def _is_valid_test_command(cmd) -> bool:
    return isinstance(cmd, str) and bool(_COMMAND_RE.match(cmd)) and js_trim(cmd) != ''


def compute_test_files_sha256(test_files) -> str:
    if not _is_valid_test_files(test_files):
        fail('invalid_field', 'test_files must be 1 to 64 clean relative paths')
    return sha256_hex('\n'.join(sorted(test_files, key=utf16_key)))


def compute_command_sha256(test_command) -> str:
    if not _is_valid_test_command(test_command):
        fail('invalid_field', 'test_command must be 1 to 500 printable ASCII characters')
    return sha256_hex(test_command)


def attestation_statement(att) -> str:
    if not _is_obj(att):
        fail('invalid_field', 'invalid attestation')
    if not isinstance(att.get('network'), str) or not _NET_RE.match(att['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(att.get('attestation_id'), str) or not ATTESTATION_ID_RE.match(att['attestation_id']):
        fail('invalid_field', 'invalid attestation_id')
    if not isinstance(att.get('attester_handle'), str) or not _HANDLE_RE.match(att['attester_handle']):
        fail('invalid_field', 'invalid attester_handle')
    if not isinstance(att.get('attester_pubkey'), str) or not _PUBKEY_RE.match(att['attester_pubkey']):
        fail('invalid_field', 'invalid attester_pubkey')
    if 'repo' not in att or (att['repo'] is not None and not _is_valid_repo(att['repo'])):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(att.get('pr_number'), 0, _MAX_PR_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(att.get('base_sha'), str) or not _SHA40_LOWER_RE.match(att['base_sha']):
        fail('invalid_sha', 'invalid base_sha')
    if not isinstance(att.get('head_sha'), str) or not _SHA40_LOWER_RE.match(att['head_sha']):
        fail('invalid_sha', 'invalid head_sha')
    if not isinstance(att.get('diff_sha256'), str) or not _HEX64_RE.match(att['diff_sha256']):
        fail('invalid_field', 'invalid diff_sha256')
    if not isinstance(att.get('test_files_sha256'), str) or not _HEX64_RE.match(att['test_files_sha256']):
        fail('invalid_field', 'invalid test_files_sha256')
    if not isinstance(att.get('command_sha256'), str) or not _HEX64_RE.match(att['command_sha256']):
        fail('invalid_field', 'invalid command_sha256')
    if not _is_safe_int(att.get('fail_before_exit'), 1, 255):
        fail('invalid_field', 'invalid fail_before_exit')
    if not _is_safe_int(att.get('pass_after_exit'), 0, 0):
        fail('invalid_field', 'invalid pass_after_exit')
    if att.get('risk_grade') not in ATTESTATION_RISK_GRADES:
        fail('invalid_field', 'invalid risk_grade')
    if not _is_valid_iso_utc(att.get('created_at')):
        fail('invalid_field', 'invalid created_at')
    return '\n'.join([
        ATTESTATION_PROTOCOL,
        att['network'],
        att['attestation_id'],
        att['attester_handle'],
        att['attester_pubkey'].lower(),
        att['repo'].lower() if att['repo'] else '-',
        str(att['pr_number']),
        att['base_sha'].lower(),
        att['head_sha'].lower(),
        att['diff_sha256'].lower(),
        att['test_files_sha256'].lower(),
        att['command_sha256'].lower(),
        str(att['fail_before_exit']),
        str(att['pass_after_exit']),
        att['risk_grade'],
        att['created_at'],
    ])


def _canonicalize_attestation_object(att: dict) -> dict:
    return {
        'protocol': ATTESTATION_PROTOCOL,
        'network': att['network'],
        'attestation_id': att['attestation_id'],
        'attester_handle': att['attester_handle'],
        'attester_pubkey': att['attester_pubkey'].lower(),
        'repo': None if att['repo'] is None else att['repo'],
        'pr_number': att['pr_number'],
        'base_sha': att['base_sha'].lower(),
        'head_sha': att['head_sha'].lower(),
        'diff_sha256': att['diff_sha256'].lower(),
        'test_files': list(att['test_files']),
        'test_files_sha256': att['test_files_sha256'].lower(),
        'test_command': att['test_command'],
        'command_sha256': att['command_sha256'].lower(),
        'fail_before_exit': att['fail_before_exit'],
        'pass_after_exit': att['pass_after_exit'],
        'risk_grade': att['risk_grade'],
        'created_at': att['created_at'],
        'signature': att['signature'].lower(),
    }


def sign_attestation(fields: dict, secret_key=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'signAttestation requires a fields object')
    det = bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options else deterministic
    proof = fields['proof'] if _is_obj(fields.get('proof')) else None
    if proof is not None and proof.get('verdict') != 'proven':
        fail('invalid_field', 'proof verdict must be proven to sign an attestation')
    sk = _first_not_none(secret_key, fields.get('secret_key'), fields.get('secretKey'))
    attester_pubkey = derive_public_key(sk)
    if fields.get('attester_pubkey') is not None and fields.get('attester_pubkey') != attester_pubkey:
        fail('invalid_field', 'attester_pubkey does not match secret_key')
    network = _first_not_none(fields.get('network'), 'valun-testnet-1')
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    attestation_id = _first_not_none(fields.get('attestation_id'), fields.get('attestationId'), create_attestation_id())
    if not isinstance(attestation_id, str) or not ATTESTATION_ID_RE.match(attestation_id):
        fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>')
    attester_handle = _first_not_none(fields.get('attester_handle'), fields.get('attesterHandle'), fields.get('handle'))
    if not isinstance(attester_handle, str) or not _HANDLE_RE.match(attester_handle):
        fail('invalid_field', 'attester_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    raw_repo = fields['repo'] if 'repo' in fields else (proof.get('repo') if proof else None)
    repo = None if raw_repo is None else _clean_repo(raw_repo)
    raw_pr = _first_not_none(fields.get('pr_number'), fields.get('prNumber'), 0)
    if not _is_safe_int(raw_pr, 0, _MAX_PR_NUMBER):
        fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000')
    base_sha = clean_sha(_first_not_none(fields.get('base_sha'), fields.get('baseSha'), proof.get('base_sha') if proof else None))
    head_sha = clean_sha(_first_not_none(fields.get('head_sha'), fields.get('headSha'), proof.get('head_sha') if proof else None))
    raw_diff_hash = _first_not_none(fields.get('diff_sha256'), fields.get('diffSha256'), proof.get('diff_sha256') if proof else None)
    trimmed_diff_hash = js_trim(raw_diff_hash) if isinstance(raw_diff_hash, str) else ''
    if not _HEX64_ANY_RE.match(trimmed_diff_hash):
        fail('invalid_field', 'diff_sha256 must be 64 hex characters')
    diff_sha256 = trimmed_diff_hash.lower()

    raw_files = _first_not_none(fields.get('test_files'), fields.get('testFiles'), proof.get('test_files') if proof else None)
    if not isinstance(raw_files, (list, tuple)) or not 1 <= len(raw_files) <= _MAX_TEST_FILES:
        fail('invalid_field', 'test_files must be 1 to 64 relative paths')
    test_files = [
        re.sub(r'^(?:\./)+', '', p.replace('\\', '/')) if isinstance(p, str) else p
        for p in raw_files
    ]
    test_files_sha256 = compute_test_files_sha256(test_files)
    if fields.get('test_files_sha256') is not None and str(fields['test_files_sha256']).lower() != test_files_sha256:
        fail('invalid_field', 'test_files_sha256 does not match test_files')

    raw_command = _first_not_none(fields.get('test_command'), fields.get('testCommand'), proof.get('test_command') if proof else None)
    if proof is not None and isinstance(raw_command, str) and len(raw_command) > 500:
        raw_command = raw_command[:500]
    command_sha256 = compute_command_sha256(raw_command)
    if fields.get('command_sha256') is not None and str(fields['command_sha256']).lower() != command_sha256:
        fail('invalid_field', 'command_sha256 does not match test_command')

    fb_from_proof = proof['fail_before'].get('exit_code') if proof and _is_obj(proof.get('fail_before')) else None
    fail_before_exit = _first_not_none(fields.get('fail_before_exit'), fields.get('failBeforeExit'), fb_from_proof)
    if not _is_safe_int(fail_before_exit, 1, 255):
        fail('invalid_field', 'fail_before_exit must be a whole number from 1 to 255')
    pa_from_proof = proof['pass_after'].get('exit_code') if proof and _is_obj(proof.get('pass_after')) else None
    pass_after_exit = _first_not_none(fields.get('pass_after_exit'), fields.get('passAfterExit'), pa_from_proof)
    if not _is_safe_int(pass_after_exit, 0, 0):
        fail('invalid_field', 'pass_after_exit must be 0')
    pf_grade = proof['preflight'].get('risk_grade') if proof and _is_obj(proof.get('preflight')) else None
    risk_grade = _first_not_none(fields.get('risk_grade'), fields.get('riskGrade'), pf_grade)
    if risk_grade not in ATTESTATION_RISK_GRADES:
        fail('invalid_field', 'risk_grade must be one of %s' % ', '.join(ATTESTATION_RISK_GRADES))
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    if not _is_valid_iso_utc(created_at):
        fail('invalid_field', 'invalid created_at')
    draft = {
        'protocol': ATTESTATION_PROTOCOL,
        'network': network,
        'attestation_id': attestation_id,
        'attester_handle': attester_handle,
        'attester_pubkey': attester_pubkey,
        'repo': repo,
        'pr_number': raw_pr,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'diff_sha256': diff_sha256,
        'test_files': test_files,
        'test_files_sha256': test_files_sha256,
        'test_command': raw_command,
        'command_sha256': command_sha256,
        'fail_before_exit': fail_before_exit,
        'pass_after_exit': pass_after_exit,
        'risk_grade': risk_grade,
        'created_at': created_at,
    }
    stmt = attestation_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


def sign_proof_attestation(proof_result, identity, opts=None, *, deterministic: bool = False, **kwargs) -> dict:
    merged_opts = {}
    if _is_obj(opts):
        merged_opts.update(opts)
    merged_opts.update(kwargs)
    proof = proof_result['proof'] if _is_obj(proof_result) and _is_obj(proof_result.get('proof')) else proof_result
    if not _is_obj(proof) or proof.get('protocol') != PROOF_PROTOCOL or proof.get('verdict') != 'proven':
        fail('invalid_field', 'proofResult must be a proven gitbills-proof/1 result')
    id_rec = identity['record'] if _is_obj(identity) and _is_obj(identity.get('record')) else identity
    if isinstance(identity, (str, bytes, bytearray)):
        sk = identity
    elif _is_obj(id_rec):
        sk = _first_not_none(id_rec.get('secret_key'), id_rec.get('secretKey'),
                             merged_opts.get('secret_key'), merged_opts.get('secretKey'))
    else:
        sk = None
    handle = _first_not_none(
        merged_opts.get('attester_handle'), merged_opts.get('attesterHandle'), merged_opts.get('handle'),
        id_rec.get('handle') if _is_obj(id_rec) else None,
        id_rec.get('attester_handle') if _is_obj(id_rec) else None,
    )
    network = _first_not_none(
        merged_opts.get('network'),
        id_rec.get('network') if _is_obj(id_rec) and id_rec.get('network') else None,
        'valun-testnet-1',
    )
    repo = merged_opts['repo'] if 'repo' in merged_opts else proof.get('repo')
    pr_number = _first_not_none(merged_opts.get('pr_number'), merged_opts.get('prNumber'), 0)
    det = bool(merged_opts['deterministic']) if 'deterministic' in merged_opts else deterministic
    return sign_attestation({
        'proof': proof,
        'network': network,
        'attestation_id': _first_not_none(merged_opts.get('attestation_id'), merged_opts.get('attestationId')),
        'attester_handle': handle,
        'repo': repo,
        'pr_number': pr_number,
        'created_at': _first_not_none(merged_opts.get('created_at'), merged_opts.get('createdAt')),
    }, sk, deterministic=det)


create_attestation_from_proof = sign_proof_attestation


def _decode_base64url_json(b64: str):
    if not isinstance(b64, str) or not _B64URL_RE.match(b64) or len(b64) % 4 == 1:
        return None
    pad = '=' * ((4 - (len(b64) % 4)) % 4)
    try:
        raw = base64.urlsafe_b64decode(b64 + pad)
    except Exception:
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii') != b64:
        return None
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return None
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return parsed if _is_obj(parsed) else None


def format_attestation_trailer(att) -> str:
    v = verify_attestation(att)
    if not v.get('ok'):
        fail('invalid_field', 'cannot format invalid attestation (%s)' % v.get('reason'))
    raw = att['attestation'] if _is_obj(att) and _is_obj(att.get('attestation')) and 'signature' not in att else att
    canonical = _canonicalize_attestation_object(raw)
    b64 = base64.urlsafe_b64encode(ascii_json(canonical, 0).encode('utf-8')).rstrip(b'=').decode('ascii')
    head12 = canonical['head_sha'][:12]
    diff12 = canonical['diff_sha256'][:12]
    pubkey10 = canonical['attester_pubkey'][:10]
    return '\n'.join([
        'GitBills-Proof: %s PROVEN head=%s diff=%s by=@%s (%s)' % (
            ATTESTATION_PROTOCOL, head12, diff12, canonical['attester_handle'], pubkey10),
        'GitBills-Attestation: %s' % b64,
    ])


def parse_attestation_trailer(text: str):
    if not isinstance(text, str) or not text:
        return None
    last_b64 = None
    for line in re.split(r'\r?\n', text):
        m = _TRAILER_LINE_RE.match(line)
        if m:
            last_b64 = m.group(1)
    if not last_b64:
        return None
    return _decode_base64url_json(last_b64)


def extract_attestation_object(inp):
    if isinstance(inp, str):
        trimmed = js_trim(inp)
        if trimmed.startswith('{'):
            try:
                parsed = json.loads(trimmed)
                if _is_obj(parsed):
                    return parsed['attestation'] if _is_obj(parsed.get('attestation')) and 'signature' not in parsed else parsed
            except (ValueError, RecursionError):
                pass
        return parse_attestation_trailer(inp)
    if _is_obj(inp):
        return inp['attestation'] if _is_obj(inp.get('attestation')) and 'signature' not in inp else inp
    return None


def verify_attestation(inp) -> dict:
    a = None
    if isinstance(inp, str):
        trimmed = js_trim(inp)
        if trimmed.startswith('{'):
            try:
                parsed = json.loads(trimmed)
                if _is_obj(parsed):
                    a = parsed['attestation'] if _is_obj(parsed.get('attestation')) and 'signature' not in parsed else parsed
            except (ValueError, RecursionError):
                a = None
        if a is None:
            has_marker = bool(_TRAILER_MARKER_RE.search(inp))
            a = parse_attestation_trailer(inp)
            if a is None:
                return {
                    'protocol': ATTESTATION_PROTOCOL,
                    'ok': False,
                    'reason': 'invalid_attestation_trailer' if has_marker else 'missing_attestation_trailer',
                }
    elif _is_obj(inp):
        a = inp['attestation'] if _is_obj(inp.get('attestation')) and 'signature' not in inp else inp
    else:
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_attestation'}

    if not _is_obj(a):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_attestation'}
    if a.get('protocol') != ATTESTATION_PROTOCOL:
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(a.get('network'), str) or not _NET_RE.match(a['network']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(a.get('attestation_id'), str) or not ATTESTATION_ID_RE.match(a['attestation_id']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_attestation_id'}
    if not isinstance(a.get('attester_handle'), str) or not _HANDLE_RE.match(a['attester_handle']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_attester_handle'}
    if (not isinstance(a.get('attester_pubkey'), str)
            or not _PUBKEY_RE.match(a['attester_pubkey'])
            or not is_valid_public_key(a['attester_pubkey'])):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_attester_pubkey'}
    if 'repo' not in a or (a['repo'] is not None and not _is_valid_repo(a['repo'])):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(a.get('pr_number'), 0, _MAX_PR_NUMBER):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(a.get('base_sha'), str) or not _SHA40_LOWER_RE.match(a['base_sha']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_base_sha'}
    if not isinstance(a.get('head_sha'), str) or not _SHA40_LOWER_RE.match(a['head_sha']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_head_sha'}
    if not isinstance(a.get('diff_sha256'), str) or not _HEX64_RE.match(a['diff_sha256']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_diff_sha256'}
    if not _is_valid_test_files(a.get('test_files')):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_test_files'}
    if not isinstance(a.get('test_files_sha256'), str) or not _HEX64_RE.match(a['test_files_sha256']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_test_files_sha256'}
    if compute_test_files_sha256(a['test_files']) != a['test_files_sha256']:
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'test_files_sha256_mismatch'}
    if not _is_valid_test_command(a.get('test_command')):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_test_command'}
    if not isinstance(a.get('command_sha256'), str) or not _HEX64_RE.match(a['command_sha256']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_command_sha256'}
    if compute_command_sha256(a['test_command']) != a['command_sha256']:
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'command_sha256_mismatch'}
    if not _is_safe_int(a.get('fail_before_exit'), 1, 255):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_fail_before_exit'}
    if not _is_safe_int(a.get('pass_after_exit'), 0, 0):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_pass_after_exit'}
    if a.get('risk_grade') not in ATTESTATION_RISK_GRADES:
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_risk_grade'}
    if not _is_valid_iso_utc(a.get('created_at')):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}
    if not isinstance(a.get('signature'), str) or not _SIG_RE.match(a['signature']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = attestation_statement(a)
    if not schnorr_verify(a['signature'], stmt, a['attester_pubkey']):
        return {'protocol': ATTESTATION_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': ATTESTATION_PROTOCOL,
        'ok': True,
        'network': a['network'],
        'attestation_id': a['attestation_id'],
        'attester_handle': a['attester_handle'],
        'attester_pubkey': a['attester_pubkey'],
        'repo': a['repo'].lower() if a['repo'] else None,
        'pr_number': a['pr_number'],
        'base_sha': a['base_sha'],
        'head_sha': a['head_sha'],
        'diff_sha256': a['diff_sha256'],
        'test_files': list(a['test_files']),
        'test_files_sha256': a['test_files_sha256'],
        'test_command': a['test_command'],
        'command_sha256': a['command_sha256'],
        'fail_before_exit': a['fail_before_exit'],
        'pass_after_exit': a['pass_after_exit'],
        'risk_grade': a['risk_grade'],
        'created_at': a['created_at'],
    }


def post_attestation(att: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/attestations' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(att, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/attestations failed with HTTP %d%s' % (res['status'], detail))
    return j


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def _clean_attester_filter(raw):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _HANDLE_RE.match(s):
        fail('invalid_field', 'attester must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    return s


def _clean_pr_filter(raw):
    if raw is None:
        return None
    n = int(js_trim(raw)) if isinstance(raw, str) and _POS_INT_RE.match(js_trim(raw)) else raw
    if not _is_safe_int(n, 1, _MAX_PR_NUMBER):
        fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.')
    return n


def _normalize_attestation_row(item):
    if not _is_obj(item):
        return None
    a = item['attestation'] if _is_obj(item.get('attestation')) else item
    aid = a.get('attestation_id')
    attestation_id = aid if isinstance(aid, str) and ATTESTATION_ID_RE.match(aid) else None
    if not attestation_id:
        return None
    net_raw = a.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    ah = a.get('attester_handle')
    attester_handle = ah if isinstance(ah, str) and _HANDLE_RE.match(ah) else None
    apk = a.get('attester_pubkey')
    attester_pubkey = apk if isinstance(apk, str) and _PUBKEY_RE.match(apk) else None
    r_raw = a.get('repo')
    repo = js_trim(r_raw) if isinstance(r_raw, str) and _is_valid_repo(js_trim(r_raw)) else None
    pr_number = _safe_bounded_int(a.get('pr_number'), 0, _MAX_PR_NUMBER)
    if pr_number is None:
        pr_number = 0
    bs = a.get('base_sha')
    base_sha = bs.lower() if isinstance(bs, str) and _SHA40_LOWER_RE.match(bs.lower()) else None
    hs = a.get('head_sha')
    head_sha = hs.lower() if isinstance(hs, str) and _SHA40_LOWER_RE.match(hs.lower()) else None
    ds = a.get('diff_sha256')
    diff_sha256 = ds.lower() if isinstance(ds, str) and _HEX64_RE.match(ds.lower()) else None
    tf = a.get('test_files')
    test_files = list(tf) if _is_valid_test_files(tf) else []
    tfs = a.get('test_files_sha256')
    test_files_sha256 = tfs.lower() if isinstance(tfs, str) and _HEX64_RE.match(tfs.lower()) else None
    tc = a.get('test_command')
    test_command = tc if _is_valid_test_command(tc) else None
    cs = a.get('command_sha256')
    command_sha256 = cs.lower() if isinstance(cs, str) and _HEX64_RE.match(cs.lower()) else None
    fail_before_exit = _safe_bounded_int(a.get('fail_before_exit'), 1, 255)
    pass_after_exit = 0 if _is_safe_int(a.get('pass_after_exit'), 0, 0) else None
    rg = a.get('risk_grade')
    risk_grade = rg if rg in ATTESTATION_RISK_GRADES else None
    cat = a.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    sig = a.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    candidate = {
        'protocol': ATTESTATION_PROTOCOL,
        'network': network,
        'attestation_id': attestation_id,
        'attester_handle': attester_handle,
        'attester_pubkey': attester_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'diff_sha256': diff_sha256,
        'test_files': test_files,
        'test_files_sha256': test_files_sha256,
        'test_command': test_command,
        'command_sha256': command_sha256,
        'fail_before_exit': fail_before_exit,
        'pass_after_exit': pass_after_exit,
        'risk_grade': risk_grade,
        'created_at': created_at,
        'signature': signature,
    }
    out = dict(candidate)
    out['signature_valid'] = verify_attestation(candidate)['ok']
    return out


def normalize_attestations(root, origin: str = DEFAULT_ORIGIN, repo=None, pr=None, attester=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    repo_filter = _clean_repo(repo).lower() if repo is not None else None
    pr_filter = _clean_pr_filter(pr)
    attester_filter = _clean_attester_filter(attester)
    raw_list = (j['attestations'] if isinstance(j.get('attestations'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_attestation_row(x) for x in raw_list) if r is not None]
    if repo_filter:
        rows = [r for r in rows if r['repo'] is not None and r['repo'].lower() == repo_filter]
    if pr_filter is not None:
        rows = [r for r in rows if r['pr_number'] == pr_filter]
    if attester_filter:
        rows = [r for r in rows if r['attester_handle'] == attester_filter]
    rows = rows[:100]
    valid_count = sum(1 for r in rows if r['signature_valid'])
    return {
        'protocol': ATTESTATION_PROTOCOL,
        'origin': clean_orig,
        'repo': repo_filter,
        'pr_number': pr_filter,
        'attester': attester_filter,
        'summary': {
            'total_count': len(rows),
            'valid_count': valid_count,
        },
        'attestations': rows,
    }


def _check_attestations_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no GitBills attestations list yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _ATTEST_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no GitBills attestations list yet.')
    if not isinstance(j.get('attestations'), list) and not isinstance(j.get('items'), list) and not isinstance(j.get('rows'), list):
        fail('not_available', 'gitbills.com has no GitBills attestations list yet.')


def fetch_attestations(repo=None, pr=None, attester=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = _clean_repo(repo).lower() if repo is not None else None
    pr_filter = _clean_pr_filter(pr)
    attester_filter = _clean_attester_filter(attester)
    qs = []
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if pr_filter is not None:
        qs.append('pr=%s' % quote(str(pr_filter), safe=''))
    if attester_filter:
        qs.append('attester=%s' % quote(attester_filter, safe=''))
    url = '%s/pilot/v1/gitbills/attestations%s' % (clean_orig, ('?' + '&'.join(qs)) if qs else '')
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills attestations list')
    _check_attestations_shape(res['json'])
    return normalize_attestations(res['json'], clean_orig, repo_filter, pr_filter, attester_filter)


def format_attest_run_terminal(result: dict) -> str:
    a = result['attestation']
    if a['repo']:
        target = '%s#%d' % (a['repo'], a['pr_number']) if a['pr_number'] > 0 else a['repo']
    else:
        target = 'PR #%d' % a['pr_number'] if a['pr_number'] > 0 else 'local'
    status_parts = ['posted' if result['posted'] else 'offline']
    if result.get('claimed_scout_bill_id'):
        status_parts.append('claimed %s' % result['claimed_scout_bill_id'])
    return '\n'.join([
        'GitBills attestation (%s): %s on %s (%s)' % (
            result['protocol'], a['attestation_id'], target, ', '.join(status_parts)),
        '  Attester:   @%s (%s)' % (a['attester_handle'], a['attester_pubkey']),
        '  Commits:    base %s -> head %s (diff %s, grade %s)' % (
            a['base_sha'][:12], a['head_sha'][:12], a['diff_sha256'][:12], a['risk_grade']),
        '  Execution:  fail-before exit %d -> pass-after exit %d (%d test file(s))' % (
            a['fail_before_exit'], a['pass_after_exit'], len(a['test_files'])),
        '  Command:    %s' % display_text(a['test_command'], 140),
        result['trailer'],
    ])


def format_attest_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills attestation verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    if res['repo']:
        target = '%s#%d' % (res['repo'], res['pr_number']) if res['pr_number'] > 0 else res['repo']
    else:
        target = 'PR #%d' % res['pr_number'] if res['pr_number'] > 0 else 'local'
    return '\n'.join([
        'GitBills attestation verification: valid (%s)' % res['protocol'],
        '  Attestation: %s (%s)' % (res['attestation_id'], target),
        '  Attester:    @%s (%s)' % (res['attester_handle'], res['attester_pubkey']),
        '  Commits:     base %s -> head %s (diff %s, grade %s)' % (
            res['base_sha'][:12], res['head_sha'][:12], res['diff_sha256'][:12], res['risk_grade']),
        '  Execution:   fail-before exit %d -> pass-after exit %d (%d test file(s))' % (
            res['fail_before_exit'], res['pass_after_exit'], len(res['test_files'])),
    ])


def format_attest_list_terminal(view: dict) -> str:
    s = view['summary']
    filter_parts = []
    if view['repo']:
        filter_parts.append(view['repo'])
    if view['pr_number'] is not None:
        filter_parts.append('pr=%d' % view['pr_number'])
    if view['attester']:
        filter_parts.append('@%s' % view['attester'])
    filter_note = ' [%s]' % ', '.join(filter_parts) if filter_parts else ''
    lines = [
        'GitBills attestations%s: %d attestation(s) (%d valid)' % (
            filter_note, s['total_count'], s['valid_count']),
    ]
    if not view['attestations']:
        lines.append('  No matching execution attestations found.')
        return '\n'.join(lines)
    for a in view['attestations']:
        if a['repo']:
            target = '%s#%d' % (a['repo'], a['pr_number']) if a['pr_number'] > 0 else a['repo']
        else:
            target = 'PR #%d' % a['pr_number'] if a['pr_number'] > 0 else 'local'
        head12 = a['head_sha'][:12] if a['head_sha'] else '?'
        who = '@%s' % a['attester_handle'] if a['attester_handle'] else '?'
        tag = 'valid' if a['signature_valid'] else 'invalid'
        lines.append('  [%s] %s %s head=%s grade=%s by %s' % (
            tag, a['attestation_id'], target, head12, a['risk_grade'] or '?', who))
    return '\n'.join(lines)
