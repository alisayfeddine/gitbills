"""Empirical Sandbox Execution Observations (gitbills-observation/1), Live Observatory (gitbills-observatory/1),
and Reciprocal Peer Verification Requests (gitbills-verify-request/1, src/observatory.js).
"""
from __future__ import annotations

import datetime
import json
import math
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .attest import ATTESTATION_RISK_GRADES, compute_command_sha256, compute_test_files_sha256
from .bill import clean_bill_repo, is_valid_bill_repo
from .endorse import ZERO_HASH
from .preflight import DEFAULT_ORIGIN, clean_origin
from .prove import PROOF_PROTOCOL
from .remote import request_json
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import GitBillsError, display_text, fail, has_lone_surrogate, js_trim
from .vouch import clean_sha

OBSERVATION_PROTOCOL = 'gitbills-observation/1'
OBSERVATION_ID_RE = re.compile(r'^gbo_[0-9a-f]{16}\Z', re.ASCII)
OBSERVATION_SANDBOX_MODES = ('bwrap-no-net', 'docker-no-net', 'worktree')
OBSERVATION_VERDICTS = ('proven', 'tautological_test', 'fix_failed')
AGENT_ATTRIBUTIONS = ('human', 'claude', 'codex', 'copilot', 'cursor', 'devin', 'sweep', 'hermes', 'bot_other', 'unknown')
OBSERVATION_ECOSYSTEMS = ('python', 'javascript', 'typescript', 'rust', 'go', 'other')
AGENT_LABELS = {
    'human': 'Human',
    'claude': 'Claude Code',
    'codex': 'Codex',
    'copilot': 'GitHub Copilot',
    'cursor': 'Cursor',
    'devin': 'Devin',
    'sweep': 'Sweep',
    'hermes': 'Hermes',
    'bot_other': 'Other Bot',
    'unknown': 'Unknown',
}
OBSERVATORY_PROTOCOL = 'gitbills-observatory/1'

VERIFY_REQUEST_PROTOCOL = 'gitbills-verify-request/1'
VERIFY_REQUEST_ID_RE = re.compile(r'^gbrq_[0-9a-f]{16}\Z', re.ASCII)
VERIFY_REQUEST_STATUSES = ('open', 'fulfilled')
RECIPROCITY_TIERS = ('reciprocal_peer', 'cold_start')
DEFAULT_VERIFY_REWARD_UNITS = 50_000

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_HEX64_ANY_RE = re.compile(r'^[0-9a-fA-F]{64}\Z', re.ASCII)
_COMMAND_RE = re.compile(r'^[\x20-\x7e]{1,500}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_OBS_PROTO_RE = re.compile(r'(?:observ|verify|request|pilot|gitbills)', re.I)
_RECEIPT_ID_RE = re.compile(r'^gb(?:o|a)_[0-9a-f]{16}\Z', re.ASCII)
_DRIVE_RE = re.compile(r'^[A-Za-z]:', re.ASCII)
_POS_INT_RE = re.compile(r'^[1-9][0-9]{0,7}\Z', re.ASCII)

_MAX_PR_NUMBER = 10_000_000
_MAX_TEST_FILES = 64
_MAX_TEST_PATH_LEN = 1024
_MAX_REWARD_UNITS = 1_000_000_000_000
_MAX_EXPIRES_MS = 90 * 86_400_000
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int, maximum: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _bounded_int(v, minimum: int, maximum: int):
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


def _parse_iso_ms(value):
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        return None
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    if iso != value and iso.replace('.000Z', 'Z') != value:
        return None
    delta = dt - _EPOCH_UTC
    return (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)


def _is_valid_iso_utc(value) -> bool:
    return _parse_iso_ms(value) is not None


def create_observation_id() -> str:
    return 'gbo_' + secrets.token_hex(8)


def create_verify_request_id() -> str:
    return 'gbrq_' + secrets.token_hex(8)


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


def is_valid_observation_verdict_exits(verdict, fail_before_exit, pass_after_exit) -> bool:
    if verdict not in OBSERVATION_VERDICTS:
        return False
    if not _is_safe_int(fail_before_exit, 0, 255) or not _is_safe_int(pass_after_exit, 0, 255):
        return False
    if verdict == 'proven':
        return fail_before_exit >= 1 and pass_after_exit == 0
    if verdict == 'tautological_test':
        return fail_before_exit == 0 and pass_after_exit == 0
    return pass_after_exit >= 1


def _clamp_exit_code(code) -> int:
    if not isinstance(code, int) or isinstance(code, bool):
        fail('invalid_field', 'stage exit_code must be an integer')
    return 0 if code == 0 else min(255, max(1, abs(code)))


def _resolve_identity_and_key(identity, fields=None, opts=None):
    f = fields if _is_obj(fields) else {}
    o = opts if _is_obj(opts) else {}
    raw_obj = identity if _is_obj(identity) else (f['identity'] if _is_obj(f.get('identity')) else None)
    rec = raw_obj['record'] if _is_obj(raw_obj) and _is_obj(raw_obj.get('record')) else raw_obj
    if isinstance(identity, (str, bytes, bytearray)):
        sk = identity
    else:
        sk = _first_not_none(
            rec.get('secret_key') if _is_obj(rec) else None,
            rec.get('secretKey') if _is_obj(rec) else None,
            o.get('secret_key'),
            o.get('secretKey'),
            f.get('secret_key'),
            f.get('secretKey'),
        )
    return rec, sk


def observation_statement(obs) -> str:
    if not _is_obj(obs):
        fail('invalid_field', 'invalid observation')
    if not isinstance(obs.get('network'), str) or not _NET_RE.match(obs['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(obs.get('observation_id'), str) or not OBSERVATION_ID_RE.match(obs['observation_id']):
        fail('invalid_field', 'invalid observation_id')
    if not isinstance(obs.get('observer_handle'), str) or not _HANDLE_RE.match(obs['observer_handle']):
        fail('invalid_field', 'invalid observer_handle')
    if not isinstance(obs.get('observer_pubkey'), str) or not _PUBKEY_RE.match(obs['observer_pubkey']):
        fail('invalid_field', 'invalid observer_pubkey')
    if 'repo' not in obs or (obs['repo'] is not None and not is_valid_bill_repo(obs['repo'])):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(obs.get('pr_number'), 0, _MAX_PR_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(obs.get('base_sha'), str) or not _SHA40_LOWER_RE.match(obs['base_sha']):
        fail('invalid_sha', 'invalid base_sha')
    if not isinstance(obs.get('head_sha'), str) or not _SHA40_LOWER_RE.match(obs['head_sha']):
        fail('invalid_sha', 'invalid head_sha')
    if not isinstance(obs.get('diff_sha256'), str) or not _HEX64_RE.match(obs['diff_sha256']):
        fail('invalid_field', 'invalid diff_sha256')
    if not isinstance(obs.get('test_files_sha256'), str) or not _HEX64_RE.match(obs['test_files_sha256']):
        fail('invalid_field', 'invalid test_files_sha256')
    if not isinstance(obs.get('command_sha256'), str) or not _HEX64_RE.match(obs['command_sha256']):
        fail('invalid_field', 'invalid command_sha256')
    if obs.get('sandbox_mode') not in OBSERVATION_SANDBOX_MODES:
        fail('invalid_field', 'invalid sandbox_mode')
    if obs.get('verdict') not in OBSERVATION_VERDICTS:
        fail('invalid_field', 'invalid verdict')
    if not _is_safe_int(obs.get('fail_before_exit'), 0, 255):
        fail('invalid_field', 'invalid fail_before_exit')
    if not _is_safe_int(obs.get('pass_after_exit'), 0, 255):
        fail('invalid_field', 'invalid pass_after_exit')
    if not is_valid_observation_verdict_exits(obs['verdict'], obs['fail_before_exit'], obs['pass_after_exit']):
        fail('invalid_field', 'verdict does not match fail_before_exit and pass_after_exit invariants')
    if obs.get('risk_grade') not in ATTESTATION_RISK_GRADES:
        fail('invalid_field', 'invalid risk_grade')
    if not _is_valid_iso_utc(obs.get('created_at')):
        fail('invalid_field', 'invalid created_at')
    return '\n'.join([
        OBSERVATION_PROTOCOL,
        obs['network'],
        obs['observation_id'],
        obs['observer_handle'],
        obs['observer_pubkey'].lower(),
        obs['repo'].lower() if obs['repo'] else '-',
        str(obs['pr_number']),
        obs['base_sha'].lower(),
        obs['head_sha'].lower(),
        obs['diff_sha256'].lower(),
        obs['test_files_sha256'].lower(),
        obs['command_sha256'].lower(),
        obs['sandbox_mode'],
        obs['verdict'],
        str(obs['fail_before_exit']),
        str(obs['pass_after_exit']),
        obs['risk_grade'],
        obs['created_at'],
    ])


def sign_observation(fields: dict, secret_key=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'signObservation requires a fields object')
    det = (bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options
           else bool(fields.get('deterministic')) if 'deterministic' in fields else deterministic)
    rec, sk = _resolve_identity_and_key(secret_key, fields, sign_options)
    observer_pubkey = derive_public_key(sk)
    if fields.get('observer_pubkey') is not None and fields.get('observer_pubkey') != observer_pubkey:
        fail('invalid_field', 'observer_pubkey does not match secret_key')
    network = _first_not_none(
        fields.get('network'),
        rec.get('network') if _is_obj(rec) and rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    observation_id = _first_not_none(fields.get('observation_id'), fields.get('observationId'), create_observation_id())
    if not isinstance(observation_id, str) or not OBSERVATION_ID_RE.match(observation_id):
        fail('invalid_field', 'observation_id must match gbo_<16 lowercase hex>')
    observer_handle = _first_not_none(
        fields.get('observer_handle'),
        fields.get('observerHandle'),
        rec.get('handle') if _is_obj(rec) else None,
        fields.get('handle'),
    )
    if not isinstance(observer_handle, str) or not _HANDLE_RE.match(observer_handle):
        fail('invalid_field', 'observer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    raw_repo = fields['repo'] if 'repo' in fields else None
    repo = None if raw_repo is None else clean_bill_repo(raw_repo)
    raw_pr = _first_not_none(fields.get('pr_number'), fields.get('prNumber'), 0)
    if not _is_safe_int(raw_pr, 0, _MAX_PR_NUMBER):
        fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000')
    base_sha = clean_sha(_first_not_none(fields.get('base_sha'), fields.get('baseSha')))
    head_sha = clean_sha(_first_not_none(fields.get('head_sha'), fields.get('headSha')))
    raw_diff = _first_not_none(fields.get('diff_sha256'), fields.get('diffSha256'))
    trimmed_diff = js_trim(raw_diff) if isinstance(raw_diff, str) else ''
    if not _HEX64_ANY_RE.match(trimmed_diff):
        fail('invalid_field', 'diff_sha256 must be 64 hex characters')
    diff_sha256 = trimmed_diff.lower()

    raw_files = _first_not_none(fields.get('test_files'), fields.get('testFiles'))
    if not isinstance(raw_files, (list, tuple)) or not 1 <= len(raw_files) <= _MAX_TEST_FILES:
        fail('invalid_field', 'test_files must be 1 to 64 relative paths')
    test_files = [
        re.sub(r'^(?:\./)+', '', p.replace('\\', '/')) if isinstance(p, str) else p
        for p in raw_files
    ]
    test_files_sha256 = compute_test_files_sha256(test_files)
    if fields.get('test_files_sha256') is not None and str(fields['test_files_sha256']).lower() != test_files_sha256:
        fail('invalid_field', 'test_files_sha256 does not match test_files')
    test_command = _first_not_none(fields.get('test_command'), fields.get('testCommand'))
    command_sha256 = compute_command_sha256(test_command)
    if fields.get('command_sha256') is not None and str(fields['command_sha256']).lower() != command_sha256:
        fail('invalid_field', 'command_sha256 does not match test_command')

    sandbox_mode = _first_not_none(fields.get('sandbox_mode'), fields.get('sandboxMode'), 'worktree')
    if sandbox_mode not in OBSERVATION_SANDBOX_MODES:
        fail('invalid_field', 'sandbox_mode must be one of %s' % ', '.join(OBSERVATION_SANDBOX_MODES))
    verdict = fields.get('verdict')
    if verdict not in OBSERVATION_VERDICTS:
        fail('invalid_field', 'verdict must be one of %s' % ', '.join(OBSERVATION_VERDICTS))
    fb_exit = _first_not_none(fields.get('fail_before_exit'), fields.get('failBeforeExit'))
    pa_exit = _first_not_none(fields.get('pass_after_exit'), fields.get('passAfterExit'))
    if not _is_safe_int(fb_exit, 0, 255) or not _is_safe_int(pa_exit, 0, 255):
        fail('invalid_field', 'fail_before_exit and pass_after_exit must be whole numbers from 0 to 255')
    if not is_valid_observation_verdict_exits(verdict, fb_exit, pa_exit):
        fail('invalid_field', 'verdict %s is incompatible with exits %d -> %d' % (verdict, fb_exit, pa_exit))
    risk_grade = _first_not_none(fields.get('risk_grade'), fields.get('riskGrade'))
    if risk_grade not in ATTESTATION_RISK_GRADES:
        fail('invalid_field', 'risk_grade must be one of %s' % ', '.join(ATTESTATION_RISK_GRADES))
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    if not _is_valid_iso_utc(created_at):
        fail('invalid_field', 'invalid created_at')

    draft = {
        'protocol': OBSERVATION_PROTOCOL,
        'network': network,
        'observation_id': observation_id,
        'observer_handle': observer_handle,
        'observer_pubkey': observer_pubkey,
        'repo': repo,
        'pr_number': raw_pr,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'diff_sha256': diff_sha256,
        'test_files': test_files,
        'test_files_sha256': test_files_sha256,
        'test_command': test_command,
        'command_sha256': command_sha256,
        'sandbox_mode': sandbox_mode,
        'verdict': verdict,
        'fail_before_exit': fb_exit,
        'pass_after_exit': pa_exit,
        'risk_grade': risk_grade,
        'created_at': created_at,
    }
    stmt = observation_statement(draft)
    sig = schnorr_sign(stmt, sk, deterministic=det)
    out = dict(draft)
    if 'baseline_exit' in fields:
        be = fields['baseline_exit']
        if be is not None and not _is_safe_int(be, 0, 255):
            fail('invalid_field', 'invalid baseline_exit')
        out['baseline_exit'] = be
    if 'tests_collected' in fields:
        tc = fields['tests_collected']
        if tc is not None and not _is_safe_int(tc, 0, 1_000_000):
            fail('invalid_field', 'invalid tests_collected')
        out['tests_collected'] = tc
    if fields.get('duration_ms') is not None:
        if not _is_safe_int(fields['duration_ms'], 0, 86_400_000):
            fail('invalid_field', 'invalid duration_ms')
        out['duration_ms'] = fields['duration_ms']
    if fields.get('slop_score') is not None:
        if not _is_safe_int(fields['slop_score'], 0, 100):
            fail('invalid_field', 'invalid slop_score')
        out['slop_score'] = fields['slop_score']
    if fields.get('signal_count') is not None:
        if not _is_safe_int(fields['signal_count'], 0, 100_000):
            fail('invalid_field', 'invalid signal_count')
        out['signal_count'] = fields['signal_count']
    raw_agent = _first_not_none(fields.get('agent_attribution'), fields.get('agentAttribution'))
    if raw_agent is not None:
        if not isinstance(raw_agent, str) or raw_agent not in AGENT_ATTRIBUTIONS:
            fail('invalid_field', 'agent_attribution must be one of %s' % ', '.join(AGENT_ATTRIBUTIONS))
        out['agent_attribution'] = raw_agent
    if fields.get('ecosystem') is not None:
        if not isinstance(fields['ecosystem'], str) or fields['ecosystem'] not in OBSERVATION_ECOSYSTEMS:
            fail('invalid_field', 'ecosystem must be one of %s' % ', '.join(OBSERVATION_ECOSYSTEMS))
        out['ecosystem'] = fields['ecosystem']
    raw_house = _first_not_none(fields.get('house_handle'), fields.get('houseHandle'))
    if raw_house is not None:
        if not isinstance(raw_house, str) or not _HANDLE_RE.match(raw_house):
            fail('invalid_field', 'house_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
        out['house_handle'] = raw_house
    out['signature'] = sig
    return out


def create_observation_from_proof(proof_result, identity, opts=None, *, deterministic: bool = False, **kwargs) -> dict:
    merged = {}
    if _is_obj(opts):
        merged.update(opts)
    merged.update(kwargs)
    proof = proof_result['proof'] if _is_obj(proof_result) and _is_obj(proof_result.get('proof')) else proof_result
    if not _is_obj(proof) or proof.get('protocol') != PROOF_PROTOCOL or proof.get('verdict') not in OBSERVATION_VERDICTS:
        fail('invalid_field', 'proofResult must be a gitbills-proof/1 result with verdict proven, tautological_test or fix_failed')
    fb = proof.get('fail_before')
    if not _is_obj(fb) or fb.get('timed_out') or not isinstance(fb.get('exit_code'), int) or isinstance(fb.get('exit_code'), bool):
        fail('invalid_field', 'proof fail_before stage must have an integer exit_code without timeout')
    fb_exit = _clamp_exit_code(fb['exit_code'])
    pa = proof.get('pass_after')
    if pa is None:
        if proof.get('verdict') != 'tautological_test' or fb_exit != 0:
            fail('invalid_field', 'proof pass_after stage is missing')
        pa_exit = 0
    else:
        if not _is_obj(pa) or pa.get('timed_out') or not isinstance(pa.get('exit_code'), int) or isinstance(pa.get('exit_code'), bool):
            fail('invalid_field', 'proof pass_after stage must have an integer exit_code without timeout')
        pa_exit = _clamp_exit_code(pa['exit_code'])
    verdict = 'fix_failed' if pa_exit >= 1 else ('tautological_test' if fb_exit == 0 else 'proven')
    rec, sk = _resolve_identity_and_key(identity, {}, merged)
    handle = _first_not_none(
        merged.get('observer_handle'),
        merged.get('observerHandle'),
        merged.get('handle'),
        rec.get('handle') if _is_obj(rec) else None,
    )
    network = _first_not_none(
        merged.get('network'),
        rec.get('network') if _is_obj(rec) and rec.get('network') else None,
        'valun-testnet-1',
    )
    repo = merged['repo'] if 'repo' in merged else proof.get('repo')
    pr_number = _first_not_none(merged.get('pr_number'), merged.get('prNumber'), 0)
    sandbox_mode = _first_not_none(merged.get('sandbox_mode'), merged.get('sandboxMode'), proof.get('sandbox_mode'), 'worktree')
    raw_cmd = proof.get('test_command')
    if isinstance(raw_cmd, str) and len(raw_cmd) > 500:
        raw_cmd = raw_cmd[:500]
    det = bool(merged['deterministic']) if 'deterministic' in merged else deterministic
    pf = proof.get('preflight') if _is_obj(proof.get('preflight')) else {}
    obs_fields = {
        'network': network,
        'observation_id': _first_not_none(merged.get('observation_id'), merged.get('observationId')),
        'observer_handle': handle,
        'repo': repo,
        'pr_number': pr_number,
        'base_sha': proof.get('base_sha'),
        'head_sha': proof.get('head_sha'),
        'diff_sha256': proof.get('diff_sha256'),
        'test_files': proof.get('test_files'),
        'test_command': raw_cmd,
        'sandbox_mode': sandbox_mode,
        'verdict': verdict,
        'fail_before_exit': fb_exit,
        'pass_after_exit': pa_exit,
        'risk_grade': pf.get('risk_grade'),
        'created_at': _first_not_none(merged.get('created_at'), merged.get('createdAt')),
    }
    opt_agent = _first_not_none(merged.get('agent_attribution'), merged.get('agentAttribution'))
    if opt_agent is not None:
        obs_fields['agent_attribution'] = opt_agent
    if merged.get('ecosystem') is not None:
        obs_fields['ecosystem'] = merged['ecosystem']
    opt_house = _first_not_none(merged.get('house_handle'), merged.get('houseHandle'))
    if opt_house is not None:
        obs_fields['house_handle'] = opt_house
    return sign_observation(obs_fields, sk, deterministic=det)


sign_proof_observation = create_observation_from_proof


def verify_observation(inp) -> dict:
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_observation'}
    o = raw['observation'] if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('observation')) else raw
    if not _is_obj(o):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_observation'}
    if o.get('protocol') != OBSERVATION_PROTOCOL:
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(o.get('network'), str) or not _NET_RE.match(o['network']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(o.get('observation_id'), str) or not OBSERVATION_ID_RE.match(o['observation_id']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_observation_id'}
    if not isinstance(o.get('observer_handle'), str) or not _HANDLE_RE.match(o['observer_handle']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_observer_handle'}
    if (not isinstance(o.get('observer_pubkey'), str)
            or not _PUBKEY_RE.match(o['observer_pubkey'])
            or not is_valid_public_key(o['observer_pubkey'])):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_observer_pubkey'}
    if 'repo' not in o or (o['repo'] is not None and not is_valid_bill_repo(o['repo'])):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(o.get('pr_number'), 0, _MAX_PR_NUMBER):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(o.get('base_sha'), str) or not _SHA40_LOWER_RE.match(o['base_sha']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_base_sha'}
    if not isinstance(o.get('head_sha'), str) or not _SHA40_LOWER_RE.match(o['head_sha']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_head_sha'}
    if not isinstance(o.get('diff_sha256'), str) or not _HEX64_RE.match(o['diff_sha256']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_diff_sha256'}
    if not _is_valid_test_files(o.get('test_files')):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_test_files'}
    if not isinstance(o.get('test_files_sha256'), str) or not _HEX64_RE.match(o['test_files_sha256']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_test_files_sha256'}
    if compute_test_files_sha256(o['test_files']) != o['test_files_sha256']:
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'test_files_sha256_mismatch'}
    if not _is_valid_test_command(o.get('test_command')):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_test_command'}
    if not isinstance(o.get('command_sha256'), str) or not _HEX64_RE.match(o['command_sha256']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_command_sha256'}
    if compute_command_sha256(o['test_command']) != o['command_sha256']:
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'command_sha256_mismatch'}
    if o.get('sandbox_mode') not in OBSERVATION_SANDBOX_MODES:
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_sandbox_mode'}
    if o.get('verdict') not in OBSERVATION_VERDICTS:
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_verdict'}
    if not _is_safe_int(o.get('fail_before_exit'), 0, 255):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_fail_before_exit'}
    if not _is_safe_int(o.get('pass_after_exit'), 0, 255):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_pass_after_exit'}
    if not is_valid_observation_verdict_exits(o['verdict'], o['fail_before_exit'], o['pass_after_exit']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'verdict_exit_mismatch'}
    if o.get('risk_grade') not in ATTESTATION_RISK_GRADES:
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_risk_grade'}
    if not _is_valid_iso_utc(o.get('created_at')):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}
    if 'baseline_exit' in o and o['baseline_exit'] is not None and not _is_safe_int(o['baseline_exit'], 0, 255):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_baseline_exit'}
    if 'tests_collected' in o and o['tests_collected'] is not None and not _is_safe_int(o['tests_collected'], 0, 1_000_000):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_tests_collected'}
    if o.get('agent_attribution') is not None and (
        not isinstance(o['agent_attribution'], str) or o['agent_attribution'] not in AGENT_ATTRIBUTIONS
    ):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_agent_attribution'}
    if o.get('ecosystem') is not None and (
        not isinstance(o['ecosystem'], str) or o['ecosystem'] not in OBSERVATION_ECOSYSTEMS
    ):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_ecosystem'}
    if o.get('house_handle') is not None and (
        not isinstance(o['house_handle'], str) or not _HANDLE_RE.match(o['house_handle'])
    ):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_house_handle'}
    if not isinstance(o.get('signature'), str) or not _SIG_RE.match(o['signature']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = observation_statement(o)
    if not schnorr_verify(o['signature'], stmt, o['observer_pubkey']):
        return {'protocol': OBSERVATION_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    out = {
        'protocol': OBSERVATION_PROTOCOL,
        'ok': True,
        'network': o['network'],
        'observation_id': o['observation_id'],
        'observer_handle': o['observer_handle'],
        'observer_pubkey': o['observer_pubkey'],
        'repo': o['repo'].lower() if o['repo'] else None,
        'pr_number': o['pr_number'],
        'base_sha': o['base_sha'],
        'head_sha': o['head_sha'],
        'diff_sha256': o['diff_sha256'],
        'test_files': list(o['test_files']),
        'test_files_sha256': o['test_files_sha256'],
        'test_command': o['test_command'],
        'command_sha256': o['command_sha256'],
        'sandbox_mode': o['sandbox_mode'],
        'verdict': o['verdict'],
        'fail_before_exit': o['fail_before_exit'],
        'pass_after_exit': o['pass_after_exit'],
        'risk_grade': o['risk_grade'],
        'created_at': o['created_at'],
    }
    if o.get('agent_attribution') is not None:
        out['agent_attribution'] = o['agent_attribution']
    if o.get('ecosystem') is not None:
        out['ecosystem'] = o['ecosystem']
    if o.get('house_handle') is not None:
        out['house_handle'] = o['house_handle']
    return out


def _resolve_origin_opener(origin, opener):
    if _is_obj(origin):
        return origin.get('origin', DEFAULT_ORIGIN), origin.get('opener', opener)
    return (DEFAULT_ORIGIN if origin is None else origin), opener


def post_observation(obs: dict, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    payload = obs['observation'] if _is_obj(obs) and 'signature' not in obs and _is_obj(obs.get('observation')) else obs
    v_res = verify_observation(payload)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid observation (%s)' % v_res.get('reason'))
    if payload.get('repo') is None or not _is_safe_int(payload.get('pr_number'), 1, _MAX_PR_NUMBER):
        fail('invalid_field', 'posted observations require repo (OWNER/REPO) and pr_number (1..10000000)')
    orig_str, op = _resolve_origin_opener(origin, opener)
    server_origin = clean_origin(orig_str)
    res = request_json('%s/pilot/v1/gitbills/observations' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=op)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/observations failed with HTTP %d%s' % (res['status'], detail))
    return j


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def _clean_handle_filter(raw, label: str):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _HANDLE_RE.match(s):
        fail('invalid_field', '%s must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter' % label)
    return s


def _clean_pr_filter(raw):
    if raw is None:
        return None
    n = int(js_trim(raw)) if isinstance(raw, str) and _POS_INT_RE.match(js_trim(raw)) else raw
    if not _is_safe_int(n, 1, _MAX_PR_NUMBER):
        fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.')
    return n


def _clean_verdict_filter(raw):
    if raw is None:
        return None
    if not isinstance(raw, str) or raw not in OBSERVATION_VERDICTS:
        fail('invalid_field', 'verdict must be one of %s' % ', '.join(OBSERVATION_VERDICTS))
    return raw


def _clean_agent_filter(raw):
    if raw is None:
        return None
    s = js_trim(raw).lower() if isinstance(raw, str) else ''
    if s not in AGENT_ATTRIBUTIONS:
        fail('invalid_field', 'agent must be one of %s' % ', '.join(AGENT_ATTRIBUTIONS))
    return s


def _clean_ecosystem_filter(raw):
    if raw is None:
        return None
    s = js_trim(raw).lower() if isinstance(raw, str) else ''
    if s not in OBSERVATION_ECOSYSTEMS:
        fail('invalid_field', 'ecosystem must be one of %s' % ', '.join(OBSERVATION_ECOSYSTEMS))
    return s


def _js_round_2(x: float):
    r = math.floor(x * 100.0 + 0.5) / 100.0
    return int(r) if r.is_integer() else r


def _pct_num(v, fallback=0):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0 or v > 100:
        return fallback
    return _js_round_2(float(v))


def _ratio_pct(part: int, total: int):
    if not total:
        return 0
    return _js_round_2((part / total) * 100.0)


def _clean_limit(raw) -> int:
    if raw is None:
        return 20
    if not _is_safe_int(raw, 1, 100):
        fail('invalid_field', 'limit must be a whole number from 1 to 100')
    return raw


def _normalize_observation_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    o = item['observation'] if _is_obj(item.get('observation')) else item
    oid = o.get('observation_id')
    observation_id = oid if isinstance(oid, str) and OBSERVATION_ID_RE.match(oid) else None
    if not observation_id:
        return None
    net_raw = o.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    oh = o.get('observer_handle')
    observer_handle = oh if isinstance(oh, str) and _HANDLE_RE.match(oh) else None
    opk = o.get('observer_pubkey')
    observer_pubkey = opk if isinstance(opk, str) and _PUBKEY_RE.match(opk) else None
    r_raw = o.get('repo')
    repo = js_trim(r_raw) if isinstance(r_raw, str) and is_valid_bill_repo(js_trim(r_raw)) else None
    pr_number = _bounded_int(o.get('pr_number'), 0, _MAX_PR_NUMBER)
    if pr_number is None:
        pr_number = 0
    bs = o.get('base_sha')
    base_sha = bs.lower() if isinstance(bs, str) and _SHA40_LOWER_RE.match(bs.lower()) else None
    hs = o.get('head_sha')
    head_sha = hs.lower() if isinstance(hs, str) and _SHA40_LOWER_RE.match(hs.lower()) else None
    ds = o.get('diff_sha256')
    diff_sha256 = ds.lower() if isinstance(ds, str) and _HEX64_RE.match(ds.lower()) else None
    tf = o.get('test_files')
    test_files = list(tf) if _is_valid_test_files(tf) else []
    tfs = o.get('test_files_sha256')
    test_files_sha256 = tfs.lower() if isinstance(tfs, str) and _HEX64_RE.match(tfs.lower()) else None
    tc = o.get('test_command')
    test_command = tc if _is_valid_test_command(tc) else None
    cs = o.get('command_sha256')
    command_sha256 = cs.lower() if isinstance(cs, str) and _HEX64_RE.match(cs.lower()) else None
    sm = o.get('sandbox_mode')
    sandbox_mode = sm if sm in OBSERVATION_SANDBOX_MODES else 'worktree'
    vd = o.get('verdict')
    verdict = vd if vd in OBSERVATION_VERDICTS else None
    fb_exit = _bounded_int(o.get('fail_before_exit'), 0, 255)
    pa_exit = _bounded_int(o.get('pass_after_exit'), 0, 255)
    rg = o.get('risk_grade')
    risk_grade = rg if rg in ATTESTATION_RISK_GRADES else None
    cat = o.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    sig = o.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    candidate = {
        'protocol': OBSERVATION_PROTOCOL,
        'network': network,
        'observation_id': observation_id,
        'observer_handle': observer_handle,
        'observer_pubkey': observer_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'base_sha': base_sha,
        'head_sha': head_sha,
        'diff_sha256': diff_sha256,
        'test_files': test_files,
        'test_files_sha256': test_files_sha256,
        'test_command': test_command,
        'command_sha256': command_sha256,
        'sandbox_mode': sandbox_mode,
        'verdict': verdict,
        'fail_before_exit': fb_exit,
        'pass_after_exit': pa_exit,
        'risk_grade': risk_grade,
        'created_at': created_at,
        'signature': signature,
    }
    out = dict(candidate)
    aa = o.get('agent_attribution')
    if isinstance(aa, str) and aa in AGENT_ATTRIBUTIONS:
        out['agent_attribution'] = aa
    ec = o.get('ecosystem')
    if isinstance(ec, str) and ec in OBSERVATION_ECOSYSTEMS:
        out['ecosystem'] = ec
    hh = o.get('house_handle')
    if isinstance(hh, str) and _HANDLE_RE.match(hh):
        out['house_handle'] = hh
    out['tx_url'] = '%s/tx/%s' % (clean_orig, observation_id)
    out['badge_url'] = '%s/badge/tx/%s.svg' % (clean_orig, observation_id)
    out['signature_valid'] = verify_observation(candidate)['ok']
    return out


def normalize_observations(root, options=None, *, origin: str = DEFAULT_ORIGIN, repo=None, pr=None,
                           verdict=None, observer=None, agent=None, ecosystem=None, house=None, limit: int = 20) -> dict:
    if _is_obj(options):
        origin = options.get('origin', origin)
        repo = options.get('repo', repo)
        pr = options.get('pr', pr)
        verdict = options.get('verdict', verdict)
        observer = options.get('observer', observer)
        agent = options.get('agent', agent)
        ecosystem = options.get('ecosystem', ecosystem)
        house = options.get('house', house)
        limit = options.get('limit', limit)
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    pr_filter = _clean_pr_filter(pr)
    verdict_filter = _clean_verdict_filter(verdict)
    observer_filter = _clean_handle_filter(observer, 'observer')
    agent_filter = _clean_agent_filter(agent)
    eco_filter = _clean_ecosystem_filter(ecosystem)
    house_filter = _clean_handle_filter(house, 'house')
    max_rows = _clean_limit(limit)
    raw_list = (j['observations'] if isinstance(j.get('observations'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_observation_row(x, clean_orig) for x in raw_list) if r is not None]
    if repo_filter:
        rows = [r for r in rows if r['repo'] is not None and r['repo'].lower() == repo_filter]
    if pr_filter is not None:
        rows = [r for r in rows if r['pr_number'] == pr_filter]
    if verdict_filter:
        rows = [r for r in rows if r['verdict'] == verdict_filter]
    if observer_filter:
        rows = [r for r in rows if r['observer_handle'] == observer_filter]
    if agent_filter:
        rows = [r for r in rows if r.get('agent_attribution') == agent_filter]
    if eco_filter:
        rows = [r for r in rows if r.get('ecosystem') == eco_filter]
    if house_filter:
        rows = [r for r in rows if r.get('house_handle') == house_filter]
    rows = rows[:max_rows]
    return {
        'protocol': OBSERVATION_PROTOCOL,
        'origin': clean_orig,
        'repo': repo_filter,
        'pr_number': pr_filter,
        'verdict': verdict_filter,
        'observer': observer_filter,
        'agent': agent_filter,
        'ecosystem': eco_filter,
        'house': house_filter,
        'limit': max_rows,
        'summary': {
            'total_count': len(rows),
            'valid_count': sum(1 for r in rows if r['signature_valid']),
            'proven_count': sum(1 for r in rows if r['verdict'] == 'proven'),
            'tautological_test_count': sum(1 for r in rows if r['verdict'] == 'tautological_test'),
            'fix_failed_count': sum(1 for r in rows if r['verdict'] == 'fix_failed'),
        },
        'observations': rows,
    }


def fetch_observations(options=None, *, repo=None, pr=None, verdict=None, observer=None, agent=None,
                       ecosystem=None, house=None, limit: int = 20, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        repo = options.get('repo', repo)
        pr = options.get('pr', pr)
        verdict = options.get('verdict', verdict)
        observer = options.get('observer', observer)
        agent = options.get('agent', agent)
        ecosystem = options.get('ecosystem', ecosystem)
        house = options.get('house', house)
        limit = options.get('limit', limit)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    pr_filter = _clean_pr_filter(pr)
    verdict_filter = _clean_verdict_filter(verdict)
    observer_filter = _clean_handle_filter(observer, 'observer')
    agent_filter = _clean_agent_filter(agent)
    eco_filter = _clean_ecosystem_filter(ecosystem)
    house_filter = _clean_handle_filter(house, 'house')
    max_rows = _clean_limit(limit)
    qs = []
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if pr_filter is not None:
        qs.append('pr=%s' % quote(str(pr_filter), safe=''))
    if verdict_filter:
        qs.append('verdict=%s' % quote(verdict_filter, safe=''))
    if observer_filter:
        qs.append('observer=%s' % quote(observer_filter, safe=''))
    if agent_filter:
        qs.append('agent=%s' % quote(agent_filter, safe=''))
    if eco_filter:
        qs.append('ecosystem=%s' % quote(eco_filter, safe=''))
    if house_filter:
        qs.append('house=%s' % quote(house_filter, safe=''))
    qs.append('limit=%d' % max_rows)
    url = '%s/pilot/v1/gitbills/observations?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills observations list')
    j = res['json']
    proto = j.get('protocol')
    if (isinstance(proto, str) and not _OBS_PROTO_RE.search(proto)) or (
        not isinstance(j.get('observations'), list)
        and not isinstance(j.get('items'), list)
        and not isinstance(j.get('rows'), list)
    ):
        fail('not_available', 'gitbills.com has no GitBills observations list yet.')
    return normalize_observations(j, origin=clean_orig, repo=repo_filter, pr=pr_filter, verdict=verdict_filter,
                                  observer=observer_filter, agent=agent_filter, ecosystem=eco_filter,
                                  house=house_filter, limit=max_rows)


def verify_request_statement(req) -> str:
    if not _is_obj(req):
        fail('invalid_field', 'invalid verify request')
    if not isinstance(req.get('network'), str) or not _NET_RE.match(req['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(req.get('request_id'), str) or not VERIFY_REQUEST_ID_RE.match(req['request_id']):
        fail('invalid_field', 'invalid request_id')
    if not isinstance(req.get('requester_handle'), str) or not _HANDLE_RE.match(req['requester_handle']):
        fail('invalid_field', 'invalid requester_handle')
    if not isinstance(req.get('requester_pubkey'), str) or not _PUBKEY_RE.match(req['requester_pubkey']):
        fail('invalid_field', 'invalid requester_pubkey')
    if not is_valid_bill_repo(req.get('repo')):
        fail('invalid_repo', 'invalid repo')
    if not _is_safe_int(req.get('pr_number'), 1, _MAX_PR_NUMBER):
        fail('invalid_field', 'invalid pr_number')
    if not isinstance(req.get('target_head_sha'), str) or not _SHA40_LOWER_RE.match(req['target_head_sha']):
        fail('invalid_sha', 'invalid target_head_sha')
    if not isinstance(req.get('target_diff_sha256'), str) or not _HEX64_RE.match(req['target_diff_sha256']):
        fail('invalid_field', 'invalid target_diff_sha256')
    if not _is_safe_int(req.get('reward_units'), 1, _MAX_REWARD_UNITS):
        fail('invalid_field', 'invalid reward_units')
    created_ms = _parse_iso_ms(req.get('created_at'))
    expires_ms = _parse_iso_ms(req.get('expires_at'))
    if created_ms is None:
        fail('invalid_field', 'invalid created_at')
    if expires_ms is None:
        fail('invalid_field', 'invalid expires_at')
    if expires_ms <= created_ms or expires_ms - created_ms > _MAX_EXPIRES_MS:
        fail('invalid_field', 'expires_at must be after created_at and within 90 days')
    return '\n'.join([
        VERIFY_REQUEST_PROTOCOL,
        req['network'],
        req['request_id'],
        req['requester_handle'],
        req['requester_pubkey'].lower(),
        req['repo'].lower(),
        str(req['pr_number']),
        req['target_head_sha'].lower(),
        req['target_diff_sha256'].lower(),
        str(req['reward_units']),
        req['created_at'],
        req['expires_at'],
    ])


def create_verify_request(fields: dict, identity=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'createVerifyRequest requires a fields object')
    det = (bool(sign_options.get('deterministic')) if _is_obj(sign_options) and 'deterministic' in sign_options
           else bool(fields.get('deterministic')) if 'deterministic' in fields else deterministic)
    rec, sk = _resolve_identity_and_key(identity, fields, sign_options)
    requester_pubkey = derive_public_key(sk)
    if fields.get('requester_pubkey') is not None and fields.get('requester_pubkey') != requester_pubkey:
        fail('invalid_field', 'requester_pubkey does not match secret_key')
    network = _first_not_none(
        fields.get('network'),
        rec.get('network') if _is_obj(rec) and rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    request_id = _first_not_none(fields.get('request_id'), fields.get('requestId'), create_verify_request_id())
    if not isinstance(request_id, str) or not VERIFY_REQUEST_ID_RE.match(request_id):
        fail('invalid_field', 'request_id must match gbrq_<16 lowercase hex>')
    requester_handle = _first_not_none(
        fields.get('requester_handle'),
        fields.get('requesterHandle'),
        rec.get('handle') if _is_obj(rec) else None,
        fields.get('handle'),
    )
    if not isinstance(requester_handle, str) or not _HANDLE_RE.match(requester_handle):
        fail('invalid_field', 'requester_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    repo = clean_bill_repo(fields.get('repo'))
    pr_number = _first_not_none(fields.get('pr_number'), fields.get('prNumber'))
    if not _is_safe_int(pr_number, 1, _MAX_PR_NUMBER):
        fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000')
    target_head_sha = clean_sha(_first_not_none(
        fields.get('target_head_sha'), fields.get('targetHeadSha'),
        fields.get('head_sha'), fields.get('headSha'),
    ))
    raw_diff = _first_not_none(
        fields.get('target_diff_sha256'), fields.get('targetDiffSha256'),
        fields.get('diff_sha256'), fields.get('diffSha256'),
    )
    target_diff_sha256 = ZERO_HASH
    if raw_diff is not None:
        trimmed = js_trim(raw_diff) if isinstance(raw_diff, str) else ''
        if not _HEX64_ANY_RE.match(trimmed):
            fail('invalid_field', 'target_diff_sha256 must be 64 hex characters')
        target_diff_sha256 = trimmed.lower()
    reward_units = _first_not_none(
        fields.get('reward_units'), fields.get('rewardUnits'),
        fields.get('amount_units'), fields.get('amountUnits'),
        DEFAULT_VERIFY_REWARD_UNITS,
    )
    if not _is_safe_int(reward_units, 1, _MAX_REWARD_UNITS):
        fail('invalid_field', 'reward_units must be a whole number from 1 to 1000000000000')
    created_at = _first_not_none(fields.get('created_at'), fields.get('createdAt'), _now_iso_utc())
    created_ms = _parse_iso_ms(created_at)
    if created_ms is None:
        fail('invalid_field', 'invalid created_at')
    expires_at = _first_not_none(fields.get('expires_at'), fields.get('expiresAt'))
    if expires_at is None:
        days = _first_not_none(fields.get('expires_days'), fields.get('expiresDays'), 30)
        if not _is_safe_int(days, 1, 90):
            fail('invalid_field', 'expires_days must be a whole number from 1 to 90')
        expires_at = _now_iso_utc(created_ms + days * 86_400_000)
    expires_ms = _parse_iso_ms(expires_at)
    if expires_ms is None or expires_ms <= created_ms or expires_ms - created_ms > _MAX_EXPIRES_MS:
        fail('invalid_field', 'expires_at must be after created_at and within 90 days')
    draft = {
        'protocol': VERIFY_REQUEST_PROTOCOL,
        'network': network,
        'request_id': request_id,
        'requester_handle': requester_handle,
        'requester_pubkey': requester_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'target_head_sha': target_head_sha,
        'target_diff_sha256': target_diff_sha256,
        'reward_units': reward_units,
        'created_at': created_at,
        'expires_at': expires_at,
    }
    stmt = verify_request_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


sign_verify_request = create_verify_request


def verify_verify_request(inp, options=None, *, now_ms=None) -> dict:
    if _is_obj(options) and 'nowMs' in options and now_ms is None:
        now_ms = options['nowMs']
    elif _is_obj(options) and 'now_ms' in options and now_ms is None:
        now_ms = options['now_ms']
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_verify_request'}
    if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('verify_request')):
        r = raw['verify_request']
    elif _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('request')):
        r = raw['request']
    else:
        r = raw
    if not _is_obj(r):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_verify_request'}
    if r.get('protocol') != VERIFY_REQUEST_PROTOCOL:
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(r.get('network'), str) or not _NET_RE.match(r['network']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(r.get('request_id'), str) or not VERIFY_REQUEST_ID_RE.match(r['request_id']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_request_id'}
    if not isinstance(r.get('requester_handle'), str) or not _HANDLE_RE.match(r['requester_handle']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_requester_handle'}
    if (not isinstance(r.get('requester_pubkey'), str)
            or not _PUBKEY_RE.match(r['requester_pubkey'])
            or not is_valid_public_key(r['requester_pubkey'])):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_requester_pubkey'}
    if not is_valid_bill_repo(r.get('repo')):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_repo'}
    if not _is_safe_int(r.get('pr_number'), 1, _MAX_PR_NUMBER):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_pr_number'}
    if not isinstance(r.get('target_head_sha'), str) or not _SHA40_LOWER_RE.match(r['target_head_sha']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_target_head_sha'}
    if not isinstance(r.get('target_diff_sha256'), str) or not _HEX64_RE.match(r['target_diff_sha256']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_target_diff_sha256'}
    if not _is_safe_int(r.get('reward_units'), 1, _MAX_REWARD_UNITS):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_reward_units'}
    created_ms = _parse_iso_ms(r.get('created_at'))
    if created_ms is None:
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_created_at'}
    expires_ms = _parse_iso_ms(r.get('expires_at'))
    if expires_ms is None:
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_expires_at'}
    if expires_ms <= created_ms or expires_ms - created_ms > _MAX_EXPIRES_MS:
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_expiry_window'}
    if now_ms is not None:
        if not isinstance(now_ms, int) or isinstance(now_ms, bool) or now_ms < 0:
            fail('invalid_field', 'nowMs must be a non-negative integer')
        if now_ms >= expires_ms:
            return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'expired'}
    if r.get('status') is not None and r.get('status') not in VERIFY_REQUEST_STATUSES:
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_status'}
    if r.get('fulfilled_by_handle') is not None:
        if not isinstance(r['fulfilled_by_handle'], str) or not _HANDLE_RE.match(r['fulfilled_by_handle']):
            return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_fulfilled_by_handle'}
        if r['fulfilled_by_handle'] == r['requester_handle']:
            return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'self_fulfillment'}
    if not isinstance(r.get('signature'), str) or not _SIG_RE.match(r['signature']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = verify_request_statement(r)
    if not schnorr_verify(r['signature'], stmt, r['requester_pubkey']):
        return {'protocol': VERIFY_REQUEST_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': VERIFY_REQUEST_PROTOCOL,
        'ok': True,
        'network': r['network'],
        'request_id': r['request_id'],
        'requester_handle': r['requester_handle'],
        'requester_pubkey': r['requester_pubkey'],
        'repo': r['repo'].lower(),
        'pr_number': r['pr_number'],
        'target_head_sha': r['target_head_sha'],
        'target_diff_sha256': r['target_diff_sha256'],
        'reward_units': r['reward_units'],
        'created_at': r['created_at'],
        'expires_at': r['expires_at'],
    }


def verify_request_to_obligation(req):
    if not _is_obj(req) or req.get('status') != 'fulfilled':
        return None
    if not isinstance(req.get('request_id'), str) or not VERIFY_REQUEST_ID_RE.match(req['request_id']):
        return None
    if not isinstance(req.get('requester_handle'), str) or not _HANDLE_RE.match(req['requester_handle']):
        return None
    if not isinstance(req.get('fulfilled_by_handle'), str) or not _HANDLE_RE.match(req['fulfilled_by_handle']):
        return None
    if req['fulfilled_by_handle'] == req['requester_handle']:
        return None
    if not is_valid_bill_repo(req.get('repo')) or not _is_safe_int(req.get('pr_number'), 1, _MAX_PR_NUMBER):
        return None
    if not _is_safe_int(req.get('reward_units'), 1, _MAX_REWARD_UNITS):
        return None
    if req.get('signature') is not None and not verify_verify_request(req)['ok']:
        return None
    return {
        'obligation_id': req['request_id'],
        'kind': 'verify_request',
        'debtor_handle': req['requester_handle'],
        'creditor_handle': req['fulfilled_by_handle'],
        'amount_units': req['reward_units'],
        'ref': '%s#%d' % (req['repo'].lower(), req['pr_number']),
    }


def collect_verify_request_obligations(requests) -> list[dict]:
    if not isinstance(requests, list):
        return []
    return [ob for ob in (verify_request_to_obligation(r) for r in requests) if ob is not None]


def _verify_request_sort_key(r: dict):
    recip = 1 if r.get('reciprocity_tier') == 'reciprocal_peer' else 0
    created_ms = _parse_iso_ms(r.get('created_at')) or 0
    return (-recip, -r['reward_units'], -created_ms, r['request_id'])


def compare_verify_requests(a: dict, b: dict) -> int:
    ka = _verify_request_sort_key(a)
    kb = _verify_request_sort_key(b)
    return -1 if ka < kb else (1 if ka > kb else 0)


def post_verify_request(req: dict, origin=DEFAULT_ORIGIN, opener=None) -> dict:
    payload = req['verify_request'] if _is_obj(req) and 'signature' not in req and _is_obj(req.get('verify_request')) else req
    v_res = verify_verify_request(payload)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid verify request (%s)' % v_res.get('reason'))
    orig_str, op = _resolve_origin_opener(origin, opener)
    server_origin = clean_origin(orig_str)
    res = request_json('%s/pilot/v1/gitbills/verify-requests' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=op)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/verify-requests failed with HTTP %d%s' % (res['status'], detail))
    return j


def _normalize_verify_request_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    r = (item['verify_request'] if _is_obj(item.get('verify_request'))
         else item['request'] if _is_obj(item.get('request')) else item)
    rid = r.get('request_id')
    request_id = rid if isinstance(rid, str) and VERIFY_REQUEST_ID_RE.match(rid) else None
    if not request_id:
        return None
    net_raw = r.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    rh = r.get('requester_handle')
    requester_handle = rh if isinstance(rh, str) and _HANDLE_RE.match(rh) else None
    rpk = r.get('requester_pubkey')
    requester_pubkey = rpk if isinstance(rpk, str) and _PUBKEY_RE.match(rpk) else None
    r_raw = r.get('repo')
    repo = js_trim(r_raw).lower() if isinstance(r_raw, str) and is_valid_bill_repo(js_trim(r_raw)) else None
    pr_number = _bounded_int(r.get('pr_number'), 1, _MAX_PR_NUMBER)
    if not repo or pr_number is None:
        return None
    hs = r.get('target_head_sha')
    target_head_sha = hs.lower() if isinstance(hs, str) and _SHA40_LOWER_RE.match(hs.lower()) else None
    ds = r.get('target_diff_sha256')
    target_diff_sha256 = ds.lower() if isinstance(ds, str) and _HEX64_RE.match(ds.lower()) else ZERO_HASH
    reward_units = _bounded_int(r.get('reward_units'), 1, _MAX_REWARD_UNITS) or DEFAULT_VERIFY_REWARD_UNITS
    cat = r.get('created_at')
    created_at = cat if isinstance(cat, str) and _is_valid_iso_utc(cat) else None
    eat = r.get('expires_at')
    expires_at = eat if isinstance(eat, str) and _is_valid_iso_utc(eat) else None
    sig = r.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    st = r.get('status')
    status = st if st in VERIFY_REQUEST_STATUSES else 'open'
    rt = r.get('reciprocity_tier')
    reciprocity_tier = rt if rt in RECIPROCITY_TIERS else 'cold_start'
    contrib_cnt = _bounded_int(r.get('requester_contributions_count'), 0, 1_000_000) or 0
    fbh = r.get('fulfilled_by_handle')
    fulfilled_by_handle = fbh if isinstance(fbh, str) and _HANDLE_RE.match(fbh) else None
    frid = r.get('fulfillment_receipt_id')
    fulfillment_receipt_id = frid if isinstance(frid, str) and _RECEIPT_ID_RE.match(frid) else None
    fv = r.get('fulfillment_verdict')
    fulfillment_verdict = fv if fv in OBSERVATION_VERDICTS else None
    fat = r.get('fulfilled_at')
    fulfilled_at = fat if isinstance(fat, str) and _is_valid_iso_utc(fat) else None
    candidate = {
        'protocol': VERIFY_REQUEST_PROTOCOL,
        'network': network,
        'request_id': request_id,
        'requester_handle': requester_handle,
        'requester_pubkey': requester_pubkey,
        'repo': repo,
        'pr_number': pr_number,
        'target_head_sha': target_head_sha,
        'target_diff_sha256': target_diff_sha256,
        'reward_units': reward_units,
        'created_at': created_at,
        'expires_at': expires_at,
        'signature': signature,
    }
    out = dict(candidate)
    out.update({
        'status': status,
        'reciprocity_tier': reciprocity_tier,
        'requester_contributions_count': contrib_cnt,
        'fulfilled_by_handle': fulfilled_by_handle,
        'fulfillment_receipt_id': fulfillment_receipt_id,
        'fulfillment_verdict': fulfillment_verdict,
        'fulfilled_at': fulfilled_at,
        'tx_url': '%s/tx/%s' % (clean_orig, request_id),
        'badge_url': '%s/badge/tx/%s.svg' % (clean_orig, request_id),
        'signature_valid': False if signature is None else verify_verify_request(candidate)['ok'],
    })
    return out


def normalize_verify_requests(root, options=None, *, origin: str = DEFAULT_ORIGIN, status=None, repo=None,
                              requester=None, limit: int = 20) -> dict:
    if _is_obj(options):
        origin = options.get('origin', origin)
        status = options.get('status', status)
        repo = options.get('repo', repo)
        requester = options.get('requester', requester)
        limit = options.get('limit', limit)
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    if status is not None and status not in VERIFY_REQUEST_STATUSES:
        fail('invalid_field', 'status must be open or fulfilled')
    status_filter = status
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    requester_filter = _clean_handle_filter(requester, 'requester')
    max_rows = _clean_limit(limit)
    raw_list = (j['verify_requests'] if isinstance(j.get('verify_requests'), list)
                else j['verification_requests'] if isinstance(j.get('verification_requests'), list)
                else j['requests'] if isinstance(j.get('requests'), list)
                else j['items'] if isinstance(j.get('items'), list) else [])
    rows = [r for r in (_normalize_verify_request_row(x, clean_orig) for x in raw_list) if r is not None]
    if status_filter:
        rows = [r for r in rows if r['status'] == status_filter]
    if repo_filter:
        rows = [r for r in rows if r['repo'] == repo_filter]
    if requester_filter:
        rows = [r for r in rows if r['requester_handle'] == requester_filter]
    rows = rows[:max_rows]
    return {
        'protocol': VERIFY_REQUEST_PROTOCOL,
        'origin': clean_orig,
        'status': status_filter,
        'repo': repo_filter,
        'requester': requester_filter,
        'limit': max_rows,
        'summary': {
            'total_count': len(rows),
            'open_count': sum(1 for r in rows if r['status'] == 'open'),
            'fulfilled_count': sum(1 for r in rows if r['status'] == 'fulfilled'),
            'reciprocal_peer_count': sum(1 for r in rows if r['reciprocity_tier'] == 'reciprocal_peer'),
            'total_reward_units': sum(r['reward_units'] for r in rows),
        },
        'verify_requests': rows,
    }


def fetch_verify_requests(options=None, *, status=None, repo=None, requester=None, limit: int = 20,
                          origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        status = options.get('status', status)
        repo = options.get('repo', repo)
        requester = options.get('requester', requester)
        limit = options.get('limit', limit)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    if status is not None and status not in VERIFY_REQUEST_STATUSES:
        fail('invalid_field', 'status must be open or fulfilled')
    status_filter = status
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    requester_filter = _clean_handle_filter(requester, 'requester')
    max_rows = _clean_limit(limit)
    qs = []
    if status_filter:
        qs.append('status=%s' % quote(status_filter, safe=''))
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if requester_filter:
        qs.append('requester=%s' % quote(requester_filter, safe=''))
    qs.append('limit=%d' % max_rows)
    url = '%s/pilot/v1/gitbills/verify-requests?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills verification requests')
    j = res['json']
    proto = j.get('protocol')
    if (isinstance(proto, str) and not _OBS_PROTO_RE.search(proto)) or (
        not isinstance(j.get('verify_requests'), list)
        and not isinstance(j.get('verification_requests'), list)
        and not isinstance(j.get('requests'), list)
        and not isinstance(j.get('items'), list)
    ):
        fail('not_available', 'gitbills.com has no verification requests endpoint yet.')
    return normalize_verify_requests(j, origin=clean_orig, status=status_filter, repo=repo_filter,
                                     requester=requester_filter, limit=max_rows)


def _normalize_agent_leaderboard(raw_list, rows, clean_orig: str, agent_filter):
    if isinstance(raw_list, list):
        out = []
        for item in raw_list:
            if not _is_obj(item) or not isinstance(item.get('agent'), str) or item['agent'] not in AGENT_ATTRIBUTIONS:
                continue
            ag = item['agent']
            if agent_filter and ag != agent_filter:
                continue
            distinct_prs = _bounded_int(item.get('distinct_prs'), 0, 10_000_000) or 0
            proven_prs = _bounded_int(item.get('proven_prs'), 0, 10_000_000) or 0
            taut_prs = _bounded_int(item.get('tautological_prs'), 0, 10_000_000) or 0
            fail_prs = _bounded_int(item.get('fix_failed_prs'), 0, 10_000_000) or 0
            grade_a_prs = _bounded_int(item.get('grade_a_prs'), 0, 10_000_000) or 0
            corr_prs = _bounded_int(item.get('corroborated_2of2_prs'), 0, 10_000_000) or 0
            raw_lbl = item.get('label')
            label = display_text(js_trim(raw_lbl), 48) if isinstance(raw_lbl, str) and js_trim(raw_lbl) else AGENT_LABELS[ag]
            expected_badge = '%s/badge/agent/%s.svg' % (clean_orig, ag)
            b_url = item.get('badge_url')
            badge_url = b_url if isinstance(b_url, str) and b_url.startswith('%s/badge/agent/' % clean_orig) else expected_badge
            out.append({
                'agent': ag,
                'label': label,
                'distinct_prs': distinct_prs,
                'proven_prs': proven_prs,
                'proven_pct': _pct_num(item.get('proven_pct'), _ratio_pct(proven_prs, distinct_prs)),
                'tautological_prs': taut_prs,
                'tautological_pct': _pct_num(item.get('tautological_pct'), _ratio_pct(taut_prs, distinct_prs)),
                'fix_failed_prs': fail_prs,
                'fix_failed_pct': _pct_num(item.get('fix_failed_pct'), _ratio_pct(fail_prs, distinct_prs)),
                'grade_a_prs': grade_a_prs,
                'grade_a_pct': _pct_num(item.get('grade_a_pct'), _ratio_pct(grade_a_prs, distinct_prs)),
                'corroborated_2of2_prs': corr_prs,
                'badge_url': badge_url,
            })
        out.sort(key=lambda a: (-a['distinct_prs'], a['agent']))
        return out
    by_agent: dict = {}
    for r in rows:
        ag = r.get('agent_attribution')
        if not ag:
            continue
        key = '%s#%d' % (r['repo'] if r.get('repo') else 'local', r['pr_number'])
        prs = by_agent.setdefault(ag, {})
        entry = prs.setdefault(key, {'verdicts': set(), 'observers': set(), 'grade_a': False})
        if r.get('verdict'):
            entry['verdicts'].add(r['verdict'])
        if r.get('observer_handle'):
            entry['observers'].add(r['observer_handle'])
        if r.get('risk_grade') == 'A':
            entry['grade_a'] = True
    out = []
    for ag, prs in by_agent.items():
        distinct_prs = len(prs)
        proven_prs = taut_prs = fail_prs = grade_a_prs = corr_prs = 0
        for p in prs.values():
            if 'proven' in p['verdicts']:
                proven_prs += 1
            elif 'tautological_test' in p['verdicts']:
                taut_prs += 1
            elif 'fix_failed' in p['verdicts']:
                fail_prs += 1
            if p['grade_a']:
                grade_a_prs += 1
            if len(p['observers']) >= 2:
                corr_prs += 1
        out.append({
            'agent': ag,
            'label': AGENT_LABELS[ag],
            'distinct_prs': distinct_prs,
            'proven_prs': proven_prs,
            'proven_pct': _ratio_pct(proven_prs, distinct_prs),
            'tautological_prs': taut_prs,
            'tautological_pct': _ratio_pct(taut_prs, distinct_prs),
            'fix_failed_prs': fail_prs,
            'fix_failed_pct': _ratio_pct(fail_prs, distinct_prs),
            'grade_a_prs': grade_a_prs,
            'grade_a_pct': _ratio_pct(grade_a_prs, distinct_prs),
            'corroborated_2of2_prs': corr_prs,
            'badge_url': '%s/badge/agent/%s.svg' % (clean_orig, ag),
        })
    out.sort(key=lambda a: (-a['distinct_prs'], a['agent']))
    return out


def _normalize_ecosystem_breakdown(raw_list, rows, eco_filter):
    if isinstance(raw_list, list):
        out = []
        for item in raw_list:
            if not _is_obj(item) or not isinstance(item.get('ecosystem'), str) or item['ecosystem'] not in OBSERVATION_ECOSYSTEMS:
                continue
            ec = item['ecosystem']
            if eco_filter and ec != eco_filter:
                continue
            distinct_prs = _bounded_int(item.get('distinct_prs'), 0, 10_000_000) or 0
            distinct_repos = _bounded_int(item.get('distinct_repos'), 0, 10_000_000) or 0
            proven_prs = _bounded_int(item.get('proven_prs'), 0, 10_000_000) or 0
            taut_prs = _bounded_int(item.get('tautological_prs'), 0, 10_000_000) or 0
            fail_prs = _bounded_int(item.get('fix_failed_prs'), 0, 10_000_000) or 0
            out.append({
                'ecosystem': ec,
                'distinct_prs': distinct_prs,
                'distinct_repos': distinct_repos,
                'proven_prs': proven_prs,
                'proven_pct': _pct_num(item.get('proven_pct'), _ratio_pct(proven_prs, distinct_prs)),
                'tautological_prs': taut_prs,
                'tautological_pct': _pct_num(item.get('tautological_pct'), _ratio_pct(taut_prs, distinct_prs)),
                'fix_failed_prs': fail_prs,
                'fix_failed_pct': _pct_num(item.get('fix_failed_pct'), _ratio_pct(fail_prs, distinct_prs)),
            })
        out.sort(key=lambda e: (-e['distinct_prs'], e['ecosystem']))
        return out
    by_eco: dict = {}
    for r in rows:
        ec = r.get('ecosystem')
        if not ec:
            continue
        bucket = by_eco.setdefault(ec, {'prs': {}, 'repos': set()})
        if r.get('repo'):
            bucket['repos'].add(r['repo'].lower())
        key = '%s#%d' % (r['repo'] if r.get('repo') else 'local', r['pr_number'])
        vset = bucket['prs'].setdefault(key, set())
        if r.get('verdict'):
            vset.add(r['verdict'])
    out = []
    for ec, bucket in by_eco.items():
        distinct_prs = len(bucket['prs'])
        proven_prs = taut_prs = fail_prs = 0
        for verdicts in bucket['prs'].values():
            if 'proven' in verdicts:
                proven_prs += 1
            elif 'tautological_test' in verdicts:
                taut_prs += 1
            elif 'fix_failed' in verdicts:
                fail_prs += 1
        out.append({
            'ecosystem': ec,
            'distinct_prs': distinct_prs,
            'distinct_repos': len(bucket['repos']),
            'proven_prs': proven_prs,
            'proven_pct': _ratio_pct(proven_prs, distinct_prs),
            'tautological_prs': taut_prs,
            'tautological_pct': _ratio_pct(taut_prs, distinct_prs),
            'fix_failed_prs': fail_prs,
            'fix_failed_pct': _ratio_pct(fail_prs, distinct_prs),
        })
    out.sort(key=lambda e: (-e['distinct_prs'], e['ecosystem']))
    return out


def normalize_observatory(root, options=None, *, origin: str = DEFAULT_ORIGIN, verdict=None, repo=None,
                          agent=None, ecosystem=None, house=None, limit: int = 20) -> dict:
    if _is_obj(options):
        origin = options.get('origin', origin)
        verdict = options.get('verdict', verdict)
        repo = options.get('repo', repo)
        agent = options.get('agent', agent)
        ecosystem = options.get('ecosystem', ecosystem)
        house = options.get('house', house)
        limit = options.get('limit', limit)
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    verdict_filter = _clean_verdict_filter(verdict)
    agent_filter = _clean_agent_filter(agent)
    eco_filter = _clean_ecosystem_filter(ecosystem)
    house_filter = _clean_handle_filter(house, 'house')
    max_rows = _clean_limit(limit)
    obs_view = normalize_observations(j, origin=clean_orig, repo=repo_filter, verdict=verdict_filter,
                                      agent=agent_filter, ecosystem=eco_filter, house=house_filter, limit=max_rows)
    rows = obs_view['observations']
    raw_reqs = (j['open_verify_requests'] if isinstance(j.get('open_verify_requests'), list)
                else j['verify_requests'] if isinstance(j.get('verify_requests'), list)
                else j['verification_requests'] if isinstance(j.get('verification_requests'), list) else [])
    req_view = normalize_verify_requests({'verify_requests': raw_reqs}, origin=clean_orig, repo=repo_filter, limit=max_rows)
    srv = j['summary'] if _is_obj(j.get('summary')) else (j['stats'] if _is_obj(j.get('stats')) else {})
    distinct_repos = len({r['repo'] for r in rows if r['repo']})
    distinct_observers = len({r['observer_handle'] for r in rows if r['observer_handle']})
    agent_leaderboard = _normalize_agent_leaderboard(j.get('agent_leaderboard'), rows, clean_orig, agent_filter)
    ecosystem_breakdown = _normalize_ecosystem_breakdown(j.get('ecosystem_breakdown'), rows, eco_filter)

    def pick(val, fallback):
        b = _bounded_int(val, 0, 10_000_000)
        return fallback if b is None else b

    return {
        'protocol': OBSERVATORY_PROTOCOL,
        'origin': clean_orig,
        'repo': repo_filter,
        'verdict': verdict_filter,
        'agent': agent_filter,
        'ecosystem': eco_filter,
        'house': house_filter,
        'limit': max_rows,
        'summary': {
            'total_observations': pick(_first_not_none(srv.get('total_observations'), srv.get('total_count')), len(rows)),
            'valid_observations': pick(_first_not_none(srv.get('valid_observations'), srv.get('valid_count')),
                                       obs_view['summary']['valid_count']),
            'proven_count': pick(srv.get('proven_count'), obs_view['summary']['proven_count']),
            'tautological_test_count': pick(srv.get('tautological_test_count'), obs_view['summary']['tautological_test_count']),
            'fix_failed_count': pick(srv.get('fix_failed_count'), obs_view['summary']['fix_failed_count']),
            'bwrap_count': pick(srv.get('bwrap_count'), sum(1 for r in rows if r['sandbox_mode'] == 'bwrap-no-net')),
            'docker_count': pick(srv.get('docker_count'), sum(1 for r in rows if r['sandbox_mode'] == 'docker-no-net')),
            'worktree_count': pick(srv.get('worktree_count'), sum(1 for r in rows if r['sandbox_mode'] == 'worktree')),
            'distinct_repos': pick(srv.get('distinct_repos'), distinct_repos),
            'distinct_observers': pick(srv.get('distinct_observers'), distinct_observers),
            'open_verify_requests': pick(srv.get('open_verify_requests'), req_view['summary']['open_count']),
        },
        'agent_leaderboard': agent_leaderboard,
        'ecosystem_breakdown': ecosystem_breakdown,
        'observations': rows,
        'verify_requests': req_view['verify_requests'],
    }


def fetch_observatory(options=None, *, verdict=None, repo=None, agent=None, ecosystem=None, house=None,
                      limit: int = 20, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        verdict = options.get('verdict', verdict)
        repo = options.get('repo', repo)
        agent = options.get('agent', agent)
        ecosystem = options.get('ecosystem', ecosystem)
        house = options.get('house', house)
        limit = options.get('limit', limit)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    verdict_filter = _clean_verdict_filter(verdict)
    agent_filter = _clean_agent_filter(agent)
    eco_filter = _clean_ecosystem_filter(ecosystem)
    house_filter = _clean_handle_filter(house, 'house')
    max_rows = _clean_limit(limit)
    qs = []
    if verdict_filter:
        qs.append('verdict=%s' % quote(verdict_filter, safe=''))
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    if agent_filter:
        qs.append('agent=%s' % quote(agent_filter, safe=''))
    if eco_filter:
        qs.append('ecosystem=%s' % quote(eco_filter, safe=''))
    if house_filter:
        qs.append('house=%s' % quote(house_filter, safe=''))
    qs.append('limit=%d' % max_rows)
    url = '%s/pilot/v1/gitbills/observatory?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)
    if res['status'] == 200:
        if not _is_obj(res['json']):
            _http_fail(502, host, 'GitBills observatory')
        j = res['json']
        proto = j.get('protocol')
        if (isinstance(proto, str) and not _OBS_PROTO_RE.search(proto)) or (
            not isinstance(j.get('observations'), list)
            and not _is_obj(j.get('summary'))
            and not _is_obj(j.get('stats'))
        ):
            fail('not_available', 'gitbills.com has no GitBills observatory yet.')
        return normalize_observatory(j, origin=clean_orig, verdict=verdict_filter, repo=repo_filter,
                                     agent=agent_filter, ecosystem=eco_filter, house=house_filter, limit=max_rows)
    if res['status'] != 404:
        _http_fail(res['status'], host, 'GitBills observatory')
    try:
        obs_view = fetch_observations(repo=repo_filter, verdict=verdict_filter, agent=agent_filter,
                                      ecosystem=eco_filter, house=house_filter, limit=max_rows,
                                      origin=clean_orig, opener=opener)
        return normalize_observatory({'observations': obs_view['observations']}, origin=clean_orig,
                                     verdict=verdict_filter, repo=repo_filter, agent=agent_filter,
                                     ecosystem=eco_filter, house=house_filter, limit=max_rows)
    except GitBillsError as e:
        if e.code == 'not_found':
            fail('not_found', 'GitBills observatory was not found on %s.' % host)
        raise


def format_observatory_terminal(view: dict) -> str:
    s = view['summary']
    filters = []
    if view.get('repo'):
        filters.append(view['repo'])
    if view.get('verdict'):
        filters.append('verdict=%s' % view['verdict'])
    if view.get('agent'):
        filters.append('agent=%s' % view['agent'])
    if view.get('ecosystem'):
        filters.append('ecosystem=%s' % view['ecosystem'])
    if view.get('house'):
        filters.append('house=@%s' % view['house'])
    note = (' [%s]' % ', '.join(filters)) if filters else ''
    lines = [
        'GitBills Execution Observatory (%s)%s: %d observation(s) (proven: %d, tautological: %d, fix_failed: %d)' % (
            view['protocol'], note, s['total_observations'], s['proven_count'],
            s['tautological_test_count'], s['fix_failed_count']),
        '  Sandboxes:  bwrap-no-net=%d, docker-no-net=%d, worktree=%d | repos=%d, observers=%d, open_requests=%d' % (
            s['bwrap_count'], s['docker_count'], s['worktree_count'],
            s['distinct_repos'], s['distinct_observers'], s['open_verify_requests']),
    ]
    if isinstance(view.get('agent_leaderboard'), list) and view['agent_leaderboard']:
        lines.append('  Agent Leaderboard:')
        for a in view['agent_leaderboard']:
            lines.append('    %s (%s): %d PR(s), %s%% proven, %s%% tautological, %s%% grade A' % (
                a['label'], a['agent'], a['distinct_prs'], a['proven_pct'], a['tautological_pct'], a['grade_a_pct']))
    if isinstance(view.get('ecosystem_breakdown'), list) and view['ecosystem_breakdown']:
        lines.append('  Ecosystem Breakdown:')
        for e in view['ecosystem_breakdown']:
            lines.append('    %s: %d PR(s) across %d repo(s), %s%% proven, %s%% tautological' % (
                e['ecosystem'], e['distinct_prs'], e['distinct_repos'], e['proven_pct'], e['tautological_pct']))
    if not view['observations']:
        lines.append('  No matching execution observations recorded yet.')
        return '\n'.join(lines)
    for o in view['observations']:
        tgt = ('%s#%d' % (o['repo'], o['pr_number']) if o['pr_number'] > 0 else o['repo']) if o['repo'] else 'local'
        head12 = o['head_sha'][:12] if o.get('head_sha') else '?'
        fb = '?' if o.get('fail_before_exit') is None else str(o['fail_before_exit'])
        pa = '?' if o.get('pass_after_exit') is None else str(o['pass_after_exit'])
        lines.append('  [%s] %s %s @ %s (%s, exit %s->%s, grade %s) by @%s' % (
            o.get('verdict') or '?', o['observation_id'], tgt, head12, o['sandbox_mode'],
            fb, pa, o.get('risk_grade') or '?', o.get('observer_handle') or '?'))
    return '\n'.join(lines)


def format_observe_run_terminal(result: dict) -> str:
    o = result['observation']
    if o['repo']:
        tgt = '%s#%d' % (o['repo'], o['pr_number']) if o['pr_number'] > 0 else o['repo']
    else:
        tgt = 'PR #%d' % o['pr_number'] if o['pr_number'] > 0 else 'local'
    lines = [
        'GitBills observation (%s): %s on %s [%s] (%s, %s)' % (
            result['protocol'], o['observation_id'], tgt, o['verdict'],
            'posted' if result.get('posted') else 'offline', o['sandbox_mode']),
        '  Observer:   @%s (%s)' % (o['observer_handle'], o['observer_pubkey']),
        '  Commits:    base %s -> head %s (diff %s, grade %s)' % (
            o['base_sha'][:12], o['head_sha'][:12], o['diff_sha256'][:12], o['risk_grade']),
        '  Execution:  fail-before exit %d -> pass-after exit %d (%d test file(s))' % (
            o['fail_before_exit'], o['pass_after_exit'], len(o['test_files'])),
        '  Command:    %s' % display_text(o['test_command'], 140),
    ]
    if result.get('tx_url'):
        lines.append('  Receipt:    %s' % result['tx_url'])
    return '\n'.join(lines)


def format_observe_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills observation verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    if res['repo']:
        tgt = '%s#%d' % (res['repo'], res['pr_number']) if res['pr_number'] > 0 else res['repo']
    else:
        tgt = 'PR #%d' % res['pr_number'] if res['pr_number'] > 0 else 'local'
    return '\n'.join([
        'GitBills observation verification: valid (%s)' % res['protocol'],
        '  Observation: %s (%s, %s, %s)' % (res['observation_id'], tgt, res['verdict'], res['sandbox_mode']),
        '  Observer:    @%s (%s)' % (res['observer_handle'], res['observer_pubkey']),
        '  Commits:     base %s -> head %s (diff %s, grade %s)' % (
            res['base_sha'][:12], res['head_sha'][:12], res['diff_sha256'][:12], res['risk_grade']),
        '  Execution:   fail-before exit %d -> pass-after exit %d (%d test file(s))' % (
            res['fail_before_exit'], res['pass_after_exit'], len(res['test_files'])),
    ])


def format_observe_list_terminal(view: dict) -> str:
    s = view['summary']
    parts = []
    if view.get('repo'):
        parts.append(view['repo'])
    if view.get('pr_number') is not None:
        parts.append('pr=%d' % view['pr_number'])
    if view.get('verdict'):
        parts.append('verdict=%s' % view['verdict'])
    if view.get('observer'):
        parts.append('@%s' % view['observer'])
    note = (' [%s]' % ', '.join(parts)) if parts else ''
    lines = ['GitBills observations%s: %d observation(s) (%d valid)' % (note, s['total_count'], s['valid_count'])]
    if not view['observations']:
        lines.append('  No matching execution observations found.')
        return '\n'.join(lines)
    for o in view['observations']:
        tgt = ('%s#%d' % (o['repo'], o['pr_number']) if o['pr_number'] > 0 else o['repo']) if o['repo'] else 'local'
        tag = 'valid' if o['signature_valid'] else 'invalid'
        fb = '?' if o.get('fail_before_exit') is None else str(o['fail_before_exit'])
        pa = '?' if o.get('pass_after_exit') is None else str(o['pass_after_exit'])
        lines.append('  [%s] %s %s [%s] (%s) exit %s->%s by @%s' % (
            tag, o['observation_id'], tgt, o.get('verdict') or '?', o['sandbox_mode'],
            fb, pa, o.get('observer_handle') or '?'))
    return '\n'.join(lines)


def format_verify_request_post_terminal(result: dict) -> str:
    r = result['verify_request']
    lines = [
        'GitBills verify request (%s): %s on %s#%d (%s, %d units)' % (
            result['protocol'], r['request_id'], r['repo'], r['pr_number'],
            'posted' if result.get('posted') else 'offline', r['reward_units']),
        '  Requester:  @%s (%s)' % (r['requester_handle'], r['requester_pubkey']),
        '  Target:     head %s (diff %s)' % (r['target_head_sha'][:12], r['target_diff_sha256'][:12]),
        '  Window:     %s -> %s' % (r['created_at'], r['expires_at']),
    ]
    if result.get('tx_url'):
        lines.append('  Receipt:    %s' % result['tx_url'])
    return '\n'.join(lines)


def format_verify_request_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills verify request verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    return '\n'.join([
        'GitBills verify request verification: valid (%s)' % res['protocol'],
        '  Request:    %s (%s#%d, %d units)' % (res['request_id'], res['repo'], res['pr_number'], res['reward_units']),
        '  Requester:  @%s (%s)' % (res['requester_handle'], res['requester_pubkey']),
        '  Target:     head %s (diff %s)' % (res['target_head_sha'][:12], res['target_diff_sha256'][:12]),
    ])


def format_verify_request_list_terminal(view: dict) -> str:
    s = view['summary']
    parts = []
    if view.get('repo'):
        parts.append(view['repo'])
    if view.get('status'):
        parts.append('status=%s' % view['status'])
    if view.get('requester'):
        parts.append('@%s' % view['requester'])
    note = (' [%s]' % ', '.join(parts)) if parts else ''
    lines = [
        'GitBills verify requests%s: %d request(s) (open: %d, fulfilled: %d, %d units)' % (
            note, s['total_count'], s['open_count'], s['fulfilled_count'], s['total_reward_units']),
    ]
    if not view['verify_requests']:
        lines.append('  No matching verification requests found.')
        return '\n'.join(lines)
    for r in view['verify_requests']:
        head12 = r['target_head_sha'][:12] if r.get('target_head_sha') else '?'
        done = (' fulfilled by @%s' % r['fulfilled_by_handle']) if (r['status'] == 'fulfilled' and r.get('fulfilled_by_handle')) else ''
        lines.append('  [%s] %s %s#%d @ %s: %d units (%s) by @%s%s' % (
            r['status'], r['request_id'], r['repo'], r['pr_number'], head12,
            r['reward_units'], r['reciprocity_tier'], r.get('requester_handle') or '?', done))
    return '\n'.join(lines)


createObservationId = create_observation_id
observationStatement = observation_statement
signObservation = sign_observation
createObservationFromProof = create_observation_from_proof
signProofObservation = sign_proof_observation
isValidObservationVerdictExits = is_valid_observation_verdict_exits
verifyObservation = verify_observation
postObservation = post_observation
normalizeObservations = normalize_observations
fetchObservations = fetch_observations
normalizeObservatory = normalize_observatory
fetchObservatory = fetch_observatory

createVerifyRequestId = create_verify_request_id
verifyRequestStatement = verify_request_statement
createVerifyRequest = create_verify_request
signVerifyRequest = sign_verify_request
verifyVerifyRequest = verify_verify_request
verifyRequestToObligation = verify_request_to_obligation
collectVerifyRequestObligations = collect_verify_request_obligations
compareVerifyRequests = compare_verify_requests
postVerifyRequest = post_verify_request
normalizeVerifyRequests = normalize_verify_requests
fetchVerifyRequests = fetch_verify_requests

formatObservatoryTerminal = format_observatory_terminal
formatObserveRunTerminal = format_observe_run_terminal
formatObserveVerifyTerminal = format_observe_verify_terminal
formatObserveListTerminal = format_observe_list_terminal
formatVerifyRequestPostTerminal = format_verify_request_post_terminal
formatVerifyRequestVerifyTerminal = format_verify_request_verify_terminal
formatVerifyRequestListTerminal = format_verify_request_list_terminal
