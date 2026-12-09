"""Fraud-proof execution challenges (gitbills-challenge/1, src/challenge.js):
deterministic two-worktree re-execution against diff-bound execution attestations (gitbills-attestation/1),
zero-remote-command-injection SHA-256 command lock, anti-self-challenge enforcement, offline verification, and live queries.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .attest import ATTESTATION_ID_RE, compute_command_sha256, extract_attestation_object, verify_attestation
from .bill import clean_bill_repo, is_valid_bill_repo
from .endorse import ZERO_HASH
from .identity import load_identity
from .local import READ_ERRORS, safe_read_file
from .preflight import DEFAULT_ORIGIN, clean_origin
from .prove import prove_pull_request
from .remote import request_json
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import decode_utf8, display_text, fail, js_trim

CHALLENGE_PROTOCOL = 'gitbills-challenge/1'
CHALLENGE_ID_RE = re.compile(r'^gbc_[0-9a-f]{16}\Z', re.ASCII)
CHALLENGE_OUTCOMES = ('corroborated', 'disputed')

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_CHALLENGE_PROTO_RE = re.compile(r'(?:challenge|pilot|gitbills)', re.I)
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_exit_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255


def _first_not_none(*vals):
    for v in vals:
        if v is not None:
            return v
    return None


def _now_iso_utc(now_ms=None) -> str:
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    dt = _EPOCH_UTC + datetime.timedelta(milliseconds=ms)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def _is_valid_iso_utc(value) -> bool:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        return False
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    return iso == value or iso.replace('.000Z', 'Z') == value


def create_challenge_id() -> str:
    return 'gbc_' + secrets.token_hex(8)


def classify_challenge_outcome(fields: dict) -> str:
    if not _is_obj(fields):
        fail('invalid_field', 'classifyChallengeOutcome requires a fields object')
    fb = _first_not_none(fields.get('observed_fail_before_exit'), fields.get('observedFailBeforeExit'))
    pa = _first_not_none(fields.get('observed_pass_after_exit'), fields.get('observedPassAfterExit'))
    obs_diff = _first_not_none(fields.get('observed_diff_sha256'), fields.get('observedDiffSha256'))
    target_diff = _first_not_none(fields.get('target_diff_sha256'), fields.get('targetDiffSha256'))
    if not _is_exit_int(fb):
        fail('invalid_field', 'observed_fail_before_exit must be an integer from 0 to 255')
    if not _is_exit_int(pa):
        fail('invalid_field', 'observed_pass_after_exit must be an integer from 0 to 255')
    if not isinstance(obs_diff, str) or not _HEX64_RE.match(obs_diff):
        fail('invalid_field', 'observed_diff_sha256 must be 64 lowercase hex characters')
    if target_diff is not None:
        if not isinstance(target_diff, str) or not _HEX64_RE.match(target_diff):
            fail('invalid_field', 'target_diff_sha256 must be 64 lowercase hex characters')
        return 'corroborated' if (fb != 0 and pa == 0 and obs_diff == target_diff) else 'disputed'
    return 'corroborated' if (fb != 0 and pa == 0) else 'disputed'


def challenge_statement(ch) -> str:
    if not _is_obj(ch):
        fail('invalid_field', 'invalid challenge')
    if not isinstance(ch.get('network'), str) or not _NET_RE.match(ch['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(ch.get('challenge_id'), str) or not CHALLENGE_ID_RE.match(ch['challenge_id']):
        fail('invalid_field', 'invalid challenge_id')
    if not isinstance(ch.get('target_attestation_id'), str) or not ATTESTATION_ID_RE.match(ch['target_attestation_id']):
        fail('invalid_field', 'invalid target_attestation_id')
    if not isinstance(ch.get('challenger_handle'), str) or not _HANDLE_RE.match(ch['challenger_handle']):
        fail('invalid_field', 'invalid challenger_handle')
    if not isinstance(ch.get('challenger_pubkey'), str) or not _PUBKEY_RE.match(ch['challenger_pubkey']):
        fail('invalid_field', 'invalid challenger_pubkey')
    if not isinstance(ch.get('base_sha'), str) or not _SHA40_LOWER_RE.match(ch['base_sha']):
        fail('invalid_sha', 'invalid base_sha')
    if not isinstance(ch.get('head_sha'), str) or not _SHA40_LOWER_RE.match(ch['head_sha']):
        fail('invalid_sha', 'invalid head_sha')
    if not isinstance(ch.get('observed_diff_sha256'), str) or not _HEX64_RE.match(ch['observed_diff_sha256']):
        fail('invalid_field', 'invalid observed_diff_sha256')
    if not isinstance(ch.get('command_sha256'), str) or not _HEX64_RE.match(ch['command_sha256']):
        fail('invalid_field', 'invalid command_sha256')
    if not _is_exit_int(ch.get('observed_fail_before_exit')):
        fail('invalid_field', 'invalid observed_fail_before_exit')
    if not _is_exit_int(ch.get('observed_pass_after_exit')):
        fail('invalid_field', 'invalid observed_pass_after_exit')
    if ch.get('outcome') not in CHALLENGE_OUTCOMES:
        fail('invalid_field', 'invalid outcome')
    if not _is_valid_iso_utc(ch.get('created_at')):
        fail('invalid_field', 'invalid created_at')
    return '|'.join([
        CHALLENGE_PROTOCOL,
        ch['network'],
        ch['challenge_id'],
        ch['target_attestation_id'],
        ch['challenger_handle'],
        ch['challenger_pubkey'],
        ch['base_sha'],
        ch['head_sha'],
        ch['observed_diff_sha256'],
        ch['command_sha256'],
        str(ch['observed_fail_before_exit']),
        str(ch['observed_pass_after_exit']),
        ch['outcome'],
        ch['created_at'],
    ])


def create_challenge(fields: dict, secret_key=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'createChallenge requires a fields object')
    det = bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options else (
        bool(fields.get('deterministic')) if 'deterministic' in fields else deterministic
    )
    raw_id_obj = secret_key if _is_obj(secret_key) else (fields['identity'] if _is_obj(fields.get('identity')) else None)
    id_rec = raw_id_obj['record'] if _is_obj(raw_id_obj) and _is_obj(raw_id_obj.get('record')) else raw_id_obj
    if isinstance(secret_key, (str, bytes, bytearray)):
        sk = secret_key
    else:
        sk = _first_not_none(
            id_rec.get('secret_key') if _is_obj(id_rec) else None,
            id_rec.get('secretKey') if _is_obj(id_rec) else None,
            fields.get('secret_key'),
            fields.get('secretKey'),
        )
    challenger_pubkey = derive_public_key(sk)
    if fields.get('challenger_pubkey') is not None and fields.get('challenger_pubkey') != challenger_pubkey:
        fail('invalid_field', 'challenger_pubkey does not match secret_key')

    target = (fields['target'] if _is_obj(fields.get('target'))
              else fields['target_attestation'] if _is_obj(fields.get('target_attestation'))
              else fields['targetAttestation'] if _is_obj(fields.get('targetAttestation')) else None)

    network = _first_not_none(
        fields.get('network'),
        target.get('network') if target else None,
        id_rec.get('network') if _is_obj(id_rec) and id_rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    challenge_id = _first_not_none(fields.get('challenge_id'), fields.get('challengeId'), create_challenge_id())
    if not isinstance(challenge_id, str) or not CHALLENGE_ID_RE.match(challenge_id):
        fail('invalid_field', 'challenge_id must match gbc_<16 lowercase hex>')
    target_attestation_id = _first_not_none(
        fields.get('target_attestation_id'),
        fields.get('targetAttestationId'),
        target.get('attestation_id') if target else None,
    )
    if not isinstance(target_attestation_id, str) or not ATTESTATION_ID_RE.match(target_attestation_id):
        fail('invalid_field', 'target_attestation_id must match gba_<16 lowercase hex>')
    challenger_handle = _first_not_none(
        fields.get('challenger_handle'),
        fields.get('challengerHandle'),
        id_rec.get('handle') if _is_obj(id_rec) else None,
        fields.get('handle'),
    )
    if not isinstance(challenger_handle, str) or not _HANDLE_RE.match(challenger_handle):
        fail('invalid_field', 'challenger_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')

    target_attester_pubkey = _first_not_none(
        fields.get('attester_pubkey'),
        fields.get('attesterPubkey'),
        target.get('attester_pubkey') if target else None,
    )
    target_attester_handle = _first_not_none(
        fields.get('attester_handle'),
        fields.get('attesterHandle'),
        target.get('attester_handle') if target else None,
    )
    if isinstance(target_attester_pubkey, str) and target_attester_pubkey.lower() == challenger_pubkey:
        fail('invalid_field', 'self-challenge refused: challenger_pubkey must differ from target attester_pubkey')
    if isinstance(target_attester_handle, str) and target_attester_handle == challenger_handle:
        fail('invalid_field', 'self-challenge refused: challenger_handle must differ from target attester_handle')

    raw_repo = fields['repo'] if 'repo' in fields else (target.get('repo') if target else None)
    repo = None if raw_repo is None else clean_bill_repo(raw_repo).lower()

    base_sha = _first_not_none(fields.get('base_sha'), fields.get('baseSha'), target.get('base_sha') if target else None)
    if not isinstance(base_sha, str) or not _SHA40_LOWER_RE.match(base_sha):
        fail('invalid_sha', 'base_sha must be 40 lowercase hex characters')
    head_sha = _first_not_none(fields.get('head_sha'), fields.get('headSha'), target.get('head_sha') if target else None)
    if not isinstance(head_sha, str) or not _SHA40_LOWER_RE.match(head_sha):
        fail('invalid_sha', 'head_sha must be 40 lowercase hex characters')
    observed_diff_sha256 = _first_not_none(fields.get('observed_diff_sha256'), fields.get('observedDiffSha256'))
    if not isinstance(observed_diff_sha256, str) or not _HEX64_RE.match(observed_diff_sha256):
        fail('invalid_field', 'observed_diff_sha256 must be 64 lowercase hex characters')
    command_sha256 = _first_not_none(fields.get('command_sha256'), fields.get('commandSha256'), target.get('command_sha256') if target else None)
    if not isinstance(command_sha256, str) or not _HEX64_RE.match(command_sha256):
        fail('invalid_field', 'command_sha256 must be 64 lowercase hex characters')
    if target and isinstance(target.get('command_sha256'), str) and command_sha256 != target['command_sha256']:
        fail('invalid_field', 'command_sha256 does not match target attestation command_sha256')
    observed_fail_before_exit = _first_not_none(fields.get('observed_fail_before_exit'), fields.get('observedFailBeforeExit'))
    if not _is_exit_int(observed_fail_before_exit):
        fail('invalid_field', 'observed_fail_before_exit must be an integer from 0 to 255')
    observed_pass_after_exit = _first_not_none(fields.get('observed_pass_after_exit'), fields.get('observedPassAfterExit'))
    if not _is_exit_int(observed_pass_after_exit):
        fail('invalid_field', 'observed_pass_after_exit must be an integer from 0 to 255')

    target_diff_sha256 = _first_not_none(
        fields.get('target_diff_sha256'),
        fields.get('targetDiffSha256'),
        target.get('diff_sha256') if target else None,
    )
    if target_diff_sha256 is not None and (not isinstance(target_diff_sha256, str) or not _HEX64_RE.match(target_diff_sha256)):
        fail('invalid_field', 'target_diff_sha256 must be 64 lowercase hex characters')
    expected_outcome = classify_challenge_outcome({
        'observed_fail_before_exit': observed_fail_before_exit,
        'observed_pass_after_exit': observed_pass_after_exit,
        'observed_diff_sha256': observed_diff_sha256,
        'target_diff_sha256': target_diff_sha256,
    })
    outcome = expected_outcome
    if fields.get('outcome') is not None:
        if fields['outcome'] not in CHALLENGE_OUTCOMES:
            fail('invalid_field', 'outcome must be one of %s' % ', '.join(CHALLENGE_OUTCOMES))
        if target_diff_sha256 is not None and fields['outcome'] != expected_outcome:
            fail('invalid_field', 'outcome %s contradicts observed execution and target_diff_sha256' % fields['outcome'])
        if fields['outcome'] == 'corroborated' and not (observed_fail_before_exit != 0 and observed_pass_after_exit == 0):
            fail('invalid_field', 'corroborated outcome requires observed_fail_before_exit != 0 and observed_pass_after_exit == 0')
        if (observed_fail_before_exit == 0 or observed_pass_after_exit != 0) and fields['outcome'] != 'disputed':
            fail('invalid_field', 'failed execution checks must have outcome disputed')
        outcome = fields['outcome']

    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    if not _is_valid_iso_utc(created_at):
        fail('invalid_field', 'invalid created_at')

    draft = {
        'protocol': CHALLENGE_PROTOCOL,
        'network': network,
        'challenge_id': challenge_id,
        'target_attestation_id': target_attestation_id,
        'repo': repo,
        'challenger_handle': challenger_handle,
        'challenger_pubkey': challenger_pubkey,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'observed_diff_sha256': observed_diff_sha256,
        'command_sha256': command_sha256,
        'observed_fail_before_exit': observed_fail_before_exit,
        'observed_pass_after_exit': observed_pass_after_exit,
        'outcome': outcome,
        'created_at': created_at,
    }
    stmt = challenge_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


sign_challenge = create_challenge


def verify_challenge(inp, options=None, *, target_diff_sha256=None, target_attestation=None) -> dict:
    t_diff_opt = target_diff_sha256
    t_att_opt = target_attestation
    if _is_obj(options):
        if t_diff_opt is None:
            t_diff_opt = _first_not_none(options.get('targetDiffSha256'), options.get('target_diff_sha256'))
        if t_att_opt is None:
            t_att_opt = _first_not_none(options.get('targetAttestation'), options.get('target_attestation'))

    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_challenge'}
    ch = raw['challenge'] if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('challenge')) else raw
    if not _is_obj(ch):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_challenge'}
    if ch.get('protocol') != CHALLENGE_PROTOCOL:
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(ch.get('network'), str) or not _NET_RE.match(ch['network']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(ch.get('challenge_id'), str) or not CHALLENGE_ID_RE.match(ch['challenge_id']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_challenge_id'}
    if not isinstance(ch.get('target_attestation_id'), str) or not ATTESTATION_ID_RE.match(ch['target_attestation_id']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_target_attestation_id'}
    if 'repo' in ch and ch['repo'] is not None and not is_valid_bill_repo(ch['repo']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_repo'}
    if not isinstance(ch.get('challenger_handle'), str) or not _HANDLE_RE.match(ch['challenger_handle']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_challenger_handle'}
    if (not isinstance(ch.get('challenger_pubkey'), str)
            or not _PUBKEY_RE.match(ch['challenger_pubkey'])
            or not is_valid_public_key(ch['challenger_pubkey'])):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_challenger_pubkey'}
    if not isinstance(ch.get('base_sha'), str) or not _SHA40_LOWER_RE.match(ch['base_sha']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_base_sha'}
    if not isinstance(ch.get('head_sha'), str) or not _SHA40_LOWER_RE.match(ch['head_sha']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_head_sha'}
    if not isinstance(ch.get('observed_diff_sha256'), str) or not _HEX64_RE.match(ch['observed_diff_sha256']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_observed_diff_sha256'}
    if not isinstance(ch.get('command_sha256'), str) or not _HEX64_RE.match(ch['command_sha256']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_command_sha256'}
    if not _is_exit_int(ch.get('observed_fail_before_exit')):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_observed_fail_before_exit'}
    if not _is_exit_int(ch.get('observed_pass_after_exit')):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_observed_pass_after_exit'}
    if ch.get('outcome') not in CHALLENGE_OUTCOMES:
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_outcome'}
    if not _is_valid_iso_utc(ch.get('created_at')):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}

    if ch['outcome'] == 'corroborated' and not (ch['observed_fail_before_exit'] != 0 and ch['observed_pass_after_exit'] == 0):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'outcome_mismatch'}
    if (ch['observed_fail_before_exit'] == 0 or ch['observed_pass_after_exit'] != 0) and ch['outcome'] != 'disputed':
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'outcome_mismatch'}

    t_diff = t_diff_opt if t_diff_opt is not None else (t_att_opt.get('diff_sha256') if _is_obj(t_att_opt) else None)
    if t_diff is not None:
        if not isinstance(t_diff, str) or not _HEX64_RE.match(t_diff):
            return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_target_diff_sha256'}
        expected = ('corroborated'
                    if (ch['observed_fail_before_exit'] != 0 and ch['observed_pass_after_exit'] == 0
                        and ch['observed_diff_sha256'] == t_diff)
                    else 'disputed')
        if ch['outcome'] != expected:
            return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'outcome_mismatch'}

    if _is_obj(t_att_opt):
        apk = t_att_opt.get('attester_pubkey')
        ah = t_att_opt.get('attester_handle')
        if ((isinstance(apk, str) and apk.lower() == ch['challenger_pubkey'])
                or (isinstance(ah, str) and ah == ch['challenger_handle'])):
            return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'self_challenge'}
        if isinstance(t_att_opt.get('attestation_id'), str) and ch['target_attestation_id'] != t_att_opt['attestation_id']:
            return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'attestation_id_mismatch'}
        if isinstance(t_att_opt.get('command_sha256'), str) and ch['command_sha256'] != t_att_opt['command_sha256']:
            return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'command_sha256_mismatch'}

    if not isinstance(ch.get('signature'), str) or not _SIG_RE.match(ch['signature']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = challenge_statement(ch)
    if not schnorr_verify(ch['signature'], stmt, ch['challenger_pubkey']):
        return {'protocol': CHALLENGE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': CHALLENGE_PROTOCOL,
        'ok': True,
        'network': ch['network'],
        'challenge_id': ch['challenge_id'],
        'target_attestation_id': ch['target_attestation_id'],
        'repo': ch['repo'].lower() if isinstance(ch.get('repo'), str) else None,
        'challenger_handle': ch['challenger_handle'],
        'challenger_pubkey': ch['challenger_pubkey'],
        'base_sha': ch['base_sha'],
        'head_sha': ch['head_sha'],
        'observed_diff_sha256': ch['observed_diff_sha256'],
        'command_sha256': ch['command_sha256'],
        'observed_fail_before_exit': ch['observed_fail_before_exit'],
        'observed_pass_after_exit': ch['observed_pass_after_exit'],
        'outcome': ch['outcome'],
        'created_at': ch['created_at'],
    }


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def resolve_target_attestation(attestation_ref, cwd=None, origin: str = DEFAULT_ORIGIN, opener=None, read_text=None) -> dict:
    cwd = cwd or os.getcwd()
    if _is_obj(attestation_ref):
        obj = extract_attestation_object(attestation_ref)
        v_res = verify_attestation(obj)
        if not v_res.get('ok'):
            fail('invalid_field', 'invalid target attestation (%s)' % v_res.get('reason'))
        return obj
    if not isinstance(attestation_ref, str) or not js_trim(attestation_ref):
        fail('usage', 'challenge requires --attestation <gba_id_or_file>')
    ref = js_trim(attestation_ref)
    abs_cand = None if ref == '-' else os.path.abspath(os.path.join(cwd, ref))
    exists_locally = abs_cand is not None and os.path.isfile(abs_cand) and not os.path.islink(abs_cand)
    if ATTESTATION_ID_RE.match(ref) and not exists_locally:
        clean_orig = clean_origin(origin)
        host = urlsplit(clean_orig).netloc
        url = '%s/pilot/v1/gitbills/attestations?attestation_id=%s' % (clean_orig, quote(ref, safe=''))
        res = request_json(url, timeout_s=30, opener=opener)
        if res['status'] != 200 or not _is_obj(res['json']):
            _http_fail(502 if res['status'] == 200 else res['status'], host, 'attestation %s' % ref)
        j = res['json']
        found = None
        if _is_obj(j.get('attestation')) and j['attestation'].get('attestation_id') == ref:
            found = j['attestation']
        else:
            raw_list = (j['attestations'] if isinstance(j.get('attestations'), list)
                        else j['items'] if isinstance(j.get('items'), list)
                        else j['rows'] if isinstance(j.get('rows'), list) else [])
            for item in raw_list:
                cand = item['attestation'] if _is_obj(item) and _is_obj(item.get('attestation')) else item
                if _is_obj(cand) and cand.get('attestation_id') == ref:
                    found = cand
                    break
        if found is None:
            fail('not_found', 'attestation %s was not found on %s.' % (ref, host))
        v_res = verify_attestation(found)
        if not v_res.get('ok'):
            fail('invalid_field', 'remote attestation %s failed verification (%s)' % (ref, v_res.get('reason')))
        return found

    if callable(read_text):
        raw_text = read_text(ref)
    else:
        r = safe_read_file(abs_cand, 1_048_576)
        if 'error' in r:
            fail('invalid_field', 'attestation file %s: %s' % (display_text(ref, 200), READ_ERRORS[r['error']]))
        raw_text = decode_utf8(r['bytes'])
    obj = extract_attestation_object(raw_text)
    v_res = verify_attestation(obj)
    if not v_res.get('ok'):
        fail('invalid_field', 'target attestation failed verification (%s)' % v_res.get('reason'))
    return obj


def _clamp_exit(code, fallback: int) -> int:
    if not (isinstance(code, int) and not isinstance(code, bool)):
        return fallback
    if code < 0 or code > 255:
        return 1
    return code


def post_challenge(ch: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    v_res = verify_challenge(ch)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid challenge (%s)' % v_res.get('reason'))
    payload = ch['challenge'] if _is_obj(ch) and 'signature' not in ch and _is_obj(ch.get('challenge')) else ch
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/challenges' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/challenges failed with HTTP %d%s' % (res['status'], detail))
    return j


def run_challenge(attestation, test_cmd, repo_dir=None, timeout: int = 120, identity_file=None, network=None,
                  challenge_id=None, post: bool = False, cwd=None, env=None, origin: str = DEFAULT_ORIGIN,
                  opener=None, read_text=None) -> dict:
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    if not isinstance(test_cmd, str) or not js_trim(test_cmd):
        fail('usage', 'challenge requires explicit local --test-cmd "<COMMAND>"')
    caller_cmd_sha256 = compute_command_sha256(test_cmd)
    work_dir = os.path.abspath(os.path.join(cwd, repo_dir)) if repo_dir is not None else cwd
    if not os.path.isdir(work_dir):
        fail('invalid_field', '--repo-dir is not a folder')

    clean_orig = clean_origin(origin)
    target = resolve_target_attestation(attestation, cwd=cwd, origin=clean_orig, opener=opener, read_text=read_text)

    # Security gate: caller-supplied --test-cmd MUST hash-match target.command_sha256 BEFORE any execution!
    if caller_cmd_sha256 != target['command_sha256']:
        fail('invalid_field', 'caller --test-cmd SHA-256 does not match target attestation command_sha256')

    # Load challenger identity and enforce anti-self-challenge BEFORE any execution!
    ident = load_identity(cwd, env, identity_file)['record']
    if ident['pubkey'].lower() == target['attester_pubkey'].lower():
        fail('invalid_field', 'self-challenge refused: challenger_pubkey must differ from target attester_pubkey')
    if ident['handle'] == target['attester_handle']:
        fail('invalid_field', 'self-challenge refused: challenger_handle must differ from target attester_handle')

    proof = prove_pull_request(
        cwd=work_dir,
        base=target['base_sha'],
        head=target['head_sha'],
        shell_command=test_cmd,
        test_files=target['test_files'] if isinstance(target.get('test_files'), list) and target['test_files'] else None,
        timeout=timeout,
        repo=target.get('repo'),
        env=env,
        always_run_pass_after=True,
    )

    observed_diff_sha256 = (proof['diff_sha256']
                            if isinstance(proof.get('diff_sha256'), str) and _HEX64_RE.match(proof['diff_sha256'])
                            else ZERO_HASH)
    fb = proof.get('fail_before')
    pa = proof.get('pass_after')
    observed_fail_before_exit = (
        _clamp_exit(fb.get('exit_code'), 0)
        if _is_obj(fb) and not fb.get('timed_out') and isinstance(fb.get('exit_code'), int) and not isinstance(fb.get('exit_code'), bool)
        else 0
    )
    if _is_obj(pa) and not pa.get('timed_out') and isinstance(pa.get('exit_code'), int) and not isinstance(pa.get('exit_code'), bool):
        observed_pass_after_exit = _clamp_exit(pa.get('exit_code'), 1)
    elif _is_obj(pa) and pa.get('timed_out'):
        observed_pass_after_exit = 124
    else:
        observed_pass_after_exit = 1

    ch = create_challenge({
        'target': target,
        'network': network or target.get('network') or ident.get('network') or 'valun-testnet-1',
        'challenge_id': challenge_id,
        'challenger_handle': ident['handle'],
        'base_sha': target['base_sha'],
        'head_sha': target['head_sha'],
        'observed_diff_sha256': observed_diff_sha256,
        'command_sha256': caller_cmd_sha256,
        'observed_fail_before_exit': observed_fail_before_exit,
        'observed_pass_after_exit': observed_pass_after_exit,
        'target_diff_sha256': target['diff_sha256'],
    }, ident['secret_key'])

    out = dict(ch)
    out['challenge'] = ch
    if post:
        server_receipt = post_challenge(ch, clean_orig, opener)
        out['posted'] = True
        out['tx_url'] = '%s/tx/%s' % (clean_orig, ch['challenge_id'])
        out['server_receipt'] = server_receipt
    else:
        out['posted'] = False
    return out


def _normalize_challenge_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    c = item['challenge'] if _is_obj(item.get('challenge')) else item
    cid = c.get('challenge_id')
    challenge_id = cid if isinstance(cid, str) and CHALLENGE_ID_RE.match(cid) else None
    if not challenge_id:
        return None
    taid = c.get('target_attestation_id')
    target_attestation_id = taid if isinstance(taid, str) and ATTESTATION_ID_RE.match(taid) else None
    if not target_attestation_id:
        return None
    net_raw = c.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    r_raw = c.get('repo')
    repo = js_trim(r_raw).lower() if isinstance(r_raw, str) and is_valid_bill_repo(js_trim(r_raw)) else None
    ch = c.get('challenger_handle')
    challenger_handle = ch if isinstance(ch, str) and _HANDLE_RE.match(ch) else None
    cpk = c.get('challenger_pubkey')
    challenger_pubkey = cpk if isinstance(cpk, str) and _PUBKEY_RE.match(cpk) else None
    bs = c.get('base_sha')
    base_sha = bs if isinstance(bs, str) and _SHA40_LOWER_RE.match(bs) else None
    hs = c.get('head_sha')
    head_sha = hs if isinstance(hs, str) and _SHA40_LOWER_RE.match(hs) else None
    ods = c.get('observed_diff_sha256')
    observed_diff_sha256 = ods if isinstance(ods, str) and _HEX64_RE.match(ods) else None
    cs = c.get('command_sha256')
    command_sha256 = cs if isinstance(cs, str) and _HEX64_RE.match(cs) else None
    fb = c.get('observed_fail_before_exit')
    observed_fail_before_exit = fb if _is_exit_int(fb) else None
    pa = c.get('observed_pass_after_exit')
    observed_pass_after_exit = pa if _is_exit_int(pa) else None
    oc = c.get('outcome')
    outcome = oc if oc in CHALLENGE_OUTCOMES else None
    cat = c.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    sig = c.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    candidate = {
        'protocol': CHALLENGE_PROTOCOL,
        'network': network,
        'challenge_id': challenge_id,
        'target_attestation_id': target_attestation_id,
        'repo': repo,
        'challenger_handle': challenger_handle,
        'challenger_pubkey': challenger_pubkey,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'observed_diff_sha256': observed_diff_sha256,
        'command_sha256': command_sha256,
        'observed_fail_before_exit': observed_fail_before_exit,
        'observed_pass_after_exit': observed_pass_after_exit,
        'outcome': outcome,
        'created_at': created_at,
        'signature': signature,
    }
    out = dict(candidate)
    out['tx_url'] = '%s/tx/%s' % (clean_orig, challenge_id)
    out['signature_valid'] = verify_challenge(candidate)['ok']
    return out


def normalize_challenges(root, origin: str = DEFAULT_ORIGIN, attestation_id=None, repo=None, outcome=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    if attestation_id is not None and (not isinstance(attestation_id, str) or not ATTESTATION_ID_RE.match(attestation_id)):
        fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>')
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    if outcome is not None and outcome not in CHALLENGE_OUTCOMES:
        fail('invalid_field', 'outcome must be corroborated or disputed')
    raw_list = (j['challenges'] if isinstance(j.get('challenges'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_challenge_row(x, clean_orig) for x in raw_list) if r is not None]
    if attestation_id:
        rows = [r for r in rows if r['target_attestation_id'] == attestation_id]
    if repo_filter:
        rows = [r for r in rows if r['repo'] == repo_filter]
    if outcome:
        rows = [r for r in rows if r['outcome'] == outcome]
    rows = rows[:100]
    valid_count = sum(1 for r in rows if r['signature_valid'])
    corroborated_count = sum(1 for r in rows if r['outcome'] == 'corroborated')
    disputed_count = sum(1 for r in rows if r['outcome'] == 'disputed')
    return {
        'protocol': CHALLENGE_PROTOCOL,
        'origin': clean_orig,
        'attestation_id': attestation_id,
        'repo': repo_filter,
        'outcome': outcome,
        'summary': {
            'total_count': len(rows),
            'valid_count': valid_count,
            'corroborated_count': corroborated_count,
            'disputed_count': disputed_count,
        },
        'challenges': rows,
    }


def _check_challenges_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no execution challenges list yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _CHALLENGE_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no execution challenges list yet.')
    if not isinstance(j.get('challenges'), list) and not isinstance(j.get('items'), list) and not isinstance(j.get('rows'), list):
        fail('not_available', 'gitbills.com has no execution challenges list yet.')


def fetch_challenges(attestation_id=None, repo=None, outcome=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    if attestation_id is not None and (not isinstance(attestation_id, str) or not ATTESTATION_ID_RE.match(attestation_id)):
        fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>')
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    if outcome is not None and outcome not in CHALLENGE_OUTCOMES:
        fail('invalid_field', 'outcome must be corroborated or disputed')
    qs = []
    if attestation_id:
        qs.append('attestation_id=%s' % quote(attestation_id, safe=''))
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if outcome:
        qs.append('outcome=%s' % quote(outcome, safe=''))
    url = '%s/pilot/v1/gitbills/challenges%s' % (clean_orig, ('?' + '&'.join(qs)) if qs else '')
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills challenges list')
    _check_challenges_shape(res['json'])
    return normalize_challenges(res['json'], clean_orig, attestation_id, repo_filter, outcome)


def format_challenge_run_terminal(result: dict) -> str:
    c = result['challenge'] if _is_obj(result.get('challenge')) else result
    lines = [
        'GitBills execution challenge (%s): %s -> %s [%s] (%s)' % (
            CHALLENGE_PROTOCOL, c['challenge_id'], c['target_attestation_id'],
            c['outcome'].upper(), 'posted' if result.get('posted') else 'offline'),
        '  Challenger: @%s (%s)' % (c['challenger_handle'], c['challenger_pubkey']),
        '  Commits:    base %s -> head %s (observed diff %s)' % (
            c['base_sha'][:12], c['head_sha'][:12], c['observed_diff_sha256'][:12]),
        '  Execution:  fail-before exit %d -> pass-after exit %d' % (
            c['observed_fail_before_exit'], c['observed_pass_after_exit']),
    ]
    if result.get('tx_url'):
        lines.append('  Tx URL:     %s' % result['tx_url'])
    return '\n'.join(lines)


def format_challenge_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills challenge verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    return '\n'.join([
        'GitBills challenge verification: valid (%s, %s)' % (res['protocol'], res['outcome']),
        '  Challenge:  %s -> %s' % (res['challenge_id'], res['target_attestation_id']),
        '  Challenger: @%s (%s)' % (res['challenger_handle'], res['challenger_pubkey']),
        '  Commits:    base %s -> head %s (diff %s)' % (
            res['base_sha'][:12], res['head_sha'][:12], res['observed_diff_sha256'][:12]),
        '  Execution:  fail-before exit %d -> pass-after exit %d' % (
            res['observed_fail_before_exit'], res['observed_pass_after_exit']),
    ])


def format_challenge_list_terminal(view: dict) -> str:
    s = view['summary']
    filter_parts = []
    if view.get('attestation_id'):
        filter_parts.append(view['attestation_id'])
    if view.get('repo'):
        filter_parts.append(view['repo'])
    if view.get('outcome'):
        filter_parts.append('outcome=%s' % view['outcome'])
    filter_note = (' [%s]' % ', '.join(filter_parts)) if filter_parts else ''
    lines = [
        'GitBills challenges%s: %d challenge(s) (%d corroborated, %d disputed, %d valid)' % (
            filter_note, s['total_count'], s['corroborated_count'], s['disputed_count'], s['valid_count']),
    ]
    if not view['challenges']:
        lines.append('  No matching execution challenges found.')
        return '\n'.join(lines)
    for c in view['challenges']:
        tag = 'valid' if c['signature_valid'] else 'invalid'
        lines.append('  [%s] %s -> %s outcome=%s by @%s (%s)' % (
            tag, c['challenge_id'], c['target_attestation_id'], c['outcome'] or '?',
            c['challenger_handle'] or '?', c['tx_url']))
    return '\n'.join(lines)
