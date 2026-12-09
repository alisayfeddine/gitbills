"""1-command cold-start Scout Proof Miner (gitbills scout, src/scout.js):
discover open non-self Scout Verification Bills sorted by reward, run isolated two-worktree FAIL->PASS execution proofs
with caller-supplied --test-cmd (zero remote command auto-exec), sign gitbills-attestation/1, and claim par credit.
"""
from __future__ import annotations

import datetime
import os
import re
from urllib.parse import urlsplit

from .attest import compute_command_sha256, create_attestation_from_proof
from .observatory import create_observation_from_proof, post_observation
from .bill import (SCOUT_BILL_ID_RE, SCOUT_BILL_PROTOCOL, claim_scout_bill, clean_bill_repo, fetch_scout_bills,
                   verify_scout_bundle)
from .endorse import ZERO_HASH
from .identity import load_identity
from .preflight import DEFAULT_ORIGIN, clean_origin
from .prove import prove_pull_request
from .text import GitBillsError, fail, js_trim

_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _created_ms(iso) -> int:
    if not isinstance(iso, str) or not _ISO_UTC_RE.match(iso):
        return 0
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in iso else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(iso, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return 0
    delta = dt - _EPOCH_UTC
    return (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)


def _is_self_bill(bill: dict, ident) -> bool:
    if not ident:
        return False
    if isinstance(bill.get('issuer_handle'), str) and bill['issuer_handle'] == ident['handle']:
        return True
    if isinstance(bill.get('issuer_pubkey'), str) and bill['issuer_pubkey'].lower() == ident['pubkey'].lower():
        return True
    return False


def _scout_sort_key(b: dict):
    return (-b['amount_units'], -_created_ms(b.get('created_at')), b['scout_bill_id'])


def _try_load_optional_identity(cwd, env, identity_file):
    try:
        return load_identity(cwd, env, identity_file)['record']
    except GitBillsError as e:
        if identity_file is None and e.code == 'identity_missing':
            return None
        raise


def discover_scout_bills(repo=None, limit: int = 20, identity_file=None, cwd=None, env=None,
                         origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    if not (isinstance(limit, int) and not isinstance(limit, bool) and 1 <= limit <= 100):
        fail('invalid_field', 'limit must be a whole number from 1 to 100')
    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    ident = _try_load_optional_identity(cwd, env, identity_file)
    view = fetch_scout_bills(repo_filter, None, 'open', clean_orig, opener)

    filtered_self_count = 0
    eligible = []
    for b in view['scout_bills']:
        if b.get('status') != 'open':
            continue
        if b.get('signature') is not None and not b.get('signature_valid'):
            continue
        if _is_self_bill(b, ident):
            filtered_self_count += 1
            continue
        row = dict(b)
        row['tx_url'] = '%s/tx/%s' % (clean_orig, b['scout_bill_id'])
        eligible.append(row)

    eligible.sort(key=_scout_sort_key)
    rows = eligible[:limit]
    total_amount_units = sum(r['amount_units'] for r in rows)
    return {
        'protocol': SCOUT_BILL_PROTOCOL,
        'origin': clean_orig,
        'repo': repo_filter,
        'viewer_handle': ident['handle'] if ident else None,
        'summary': {
            'eligible_count': len(rows),
            'filtered_self_count': filtered_self_count,
            'total_amount_units': total_amount_units,
        },
        'scout_bills': rows,
    }


def verify_scout_claim_ready(bundle, options=None, *, now_ms=None) -> dict:
    res = verify_scout_bundle(bundle, options, now_ms=now_ms)
    if not res.get('ok'):
        out = dict(res)
        out['claim_ready'] = False
        return out
    if (res['issuer_pubkey'].lower() == res['attester_pubkey'].lower()
            or res['issuer_handle'] == res['attester_handle']):
        return {
            'protocol': SCOUT_BILL_PROTOCOL,
            'kind': 'scout_bundle',
            'ok': False,
            'claim_ready': False,
            'reason': 'self_dealing',
        }
    out = dict(res)
    out['claim_ready'] = True
    return out


def run_scout_miner(test_cmd, bill_id=None, repo=None, repo_dir=None, base=None, test_files=None,
                    timeout: int = 120, identity_file=None, network=None, origin: str = DEFAULT_ORIGIN,
                    claim: bool = True, cwd=None, env=None, opener=None,
                    sandbox: str = 'none', ro_binds=(), post_observations: bool = False,
                    house_handle=None) -> dict:
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    if not isinstance(test_cmd, str) or not js_trim(test_cmd):
        fail('usage', 'scout run requires explicit local --test-cmd "<COMMAND>"')
    compute_command_sha256(test_cmd)
    if bill_id is not None and (not isinstance(bill_id, str) or not SCOUT_BILL_ID_RE.match(bill_id)):
        fail('invalid_field', '--bill-id must match gbs_<16 lowercase hex>')
    if not (isinstance(timeout, int) and not isinstance(timeout, bool) and 1 <= timeout <= 600):
        fail('invalid_field', '--timeout must be 1 to 600 seconds')
    work_dir = os.path.abspath(os.path.join(cwd, repo_dir)) if repo_dir is not None else cwd
    if not os.path.isdir(work_dir):
        fail('invalid_field', '--repo-dir is not a folder')

    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    ident = load_identity(cwd, env, identity_file)['record']

    view = fetch_scout_bills(repo_filter, None, 'open', clean_orig, opener)
    target_bill = None
    if bill_id is not None:
        match = next((b for b in view['scout_bills'] if b['scout_bill_id'] == bill_id and b.get('status') == 'open'), None)
        if match is None:
            fail('not_found', 'open Scout Bill %s was not found on %s.' % (bill_id, host))
        if match.get('signature') is not None and not match.get('signature_valid'):
            fail('invalid_field', 'Scout Bill %s failed signature verification' % bill_id)
        if _is_self_bill(match, ident):
            fail('invalid_field', 'self-dealing refused: cannot claim a Scout Bill issued by your own identity')
        target_bill = match
    else:
        eligible = [
            b for b in view['scout_bills']
            if b.get('status') == 'open'
            and (b.get('signature') is None or b.get('signature_valid'))
            and not _is_self_bill(b, ident)
        ]
        eligible.sort(key=_scout_sort_key)
        if not eligible:
            fail('not_found', 'no eligible open Scout Bills found on %s.' % host)
        target_bill = eligible[0]

    target_head = target_bill.get('target_head_sha')
    if not isinstance(target_head, str) or not _SHA40_LOWER_RE.match(target_head):
        fail('invalid_sha', 'Scout Bill %s holds an invalid target_head_sha' % target_bill['scout_bill_id'])

    proof = prove_pull_request(
        cwd=work_dir,
        base=base,
        head=target_head,
        shell_command=test_cmd,
        test_files=test_files,
        timeout=timeout,
        repo=target_bill['repo'],
        env=env,
        sandbox=sandbox,
        ro_binds=ro_binds,
    )

    if proof.get('verdict') != 'proven':
        fail('proof_failed', 'Scout execution proof was not proven (%s)' % proof.get('verdict'))
    target_diff = target_bill.get('target_diff_sha256')
    if isinstance(target_diff, str) and target_diff != ZERO_HASH and proof.get('diff_sha256') != target_diff:
        fail('diff_mismatch', 'proven diff_sha256 does not match Scout Bill target_diff_sha256')

    attestation = create_attestation_from_proof(
        proof,
        ident,
        network=network or target_bill.get('network') or ident.get('network') or 'valun-testnet-1',
        repo=target_bill['repo'],
        pr_number=target_bill['pr_number'],
    )

    tx_url = '%s/tx/%s' % (clean_orig, target_bill['scout_bill_id'])
    attestation_tx_url = '%s/tx/%s' % (clean_orig, attestation['attestation_id'])

    if claim:
        claim_response = claim_scout_bill(
            {'scout_bill_id': target_bill['scout_bill_id'], 'attestation': attestation},
            clean_orig,
            opener,
        )
        out = {
            'ok': True,
            'settled': True,
            'scout_bill_id': target_bill['scout_bill_id'],
            'attestation_id': attestation['attestation_id'],
            'amount_units': target_bill['amount_units'],
            'tx_url': tx_url,
            'attestation_tx_url': attestation_tx_url,
            'claim_response': claim_response,
            'attestation': attestation,
        }
        if post_observations:
            obs_kw = {
                'network': attestation['network'],
                'repo': target_bill['repo'],
                'pr_number': target_bill['pr_number'],
                'sandbox_mode': proof.get('sandbox_mode'),
            }
            if house_handle:
                obs_kw['house_handle'] = house_handle
            obs = create_observation_from_proof(proof, ident, **obs_kw)
            post_observation(obs, clean_orig, opener)
            out['observation_id'] = obs['observation_id']
        return out

    return {
        'ok': True,
        'settled': False,
        'scout_bill_id': target_bill['scout_bill_id'],
        'attestation_id': attestation['attestation_id'],
        'amount_units': target_bill['amount_units'],
        'tx_url': tx_url,
        'attestation_tx_url': attestation_tx_url,
        'claim_response': None,
        'attestation': attestation,
    }


def format_scout_discover_terminal(view: dict) -> str:
    s = view['summary']
    filter_parts = []
    if view.get('repo'):
        filter_parts.append(view['repo'])
    if view.get('viewer_handle'):
        filter_parts.append('viewer=@%s' % view['viewer_handle'])
    filter_note = (' [%s]' % ', '.join(filter_parts)) if filter_parts else ''
    self_note = (', %d self-issued filtered' % s['filtered_self_count']) if s['filtered_self_count'] > 0 else ''
    lines = [
        'GitBills scout discover%s: %d eligible open bill(s) (%d units%s)' % (
            filter_note, s['eligible_count'], s['total_amount_units'], self_note),
    ]
    if not view['scout_bills']:
        lines.append('  No eligible open Scout Verification Bills found.')
        return '\n'.join(lines)
    for sb in view['scout_bills']:
        head12 = sb['target_head_sha'][:12] if sb.get('target_head_sha') else '?'
        issuer = (' by @%s' % sb['issuer_handle']) if sb.get('issuer_handle') else ''
        lines.append('  %s %s#%d @ %s: %d units (%s)%s -- %s' % (
            sb['scout_bill_id'], sb['repo'], sb['pr_number'], head12, sb['amount_units'],
            sb['backing_tier'], issuer, sb['tx_url']))
    return '\n'.join(lines)


def format_scout_run_terminal(result: dict) -> str:
    a = result['attestation'] if _is_obj(result.get('attestation')) else {}
    state = 'claimed & settled' if result.get('settled') else 'proven offline (--no-claim)'
    return '\n'.join([
        'GitBills scout miner: %s <- %s (%s, %d units)' % (
            result['scout_bill_id'], result['attestation_id'], state, result['amount_units']),
        '  Scout Tx:    %s' % result['tx_url'],
        '  Attest Tx:   %s' % result['attestation_tx_url'],
        '  Commits:     base %s -> head %s (grade %s)' % (
            (a.get('base_sha') or '')[:12], (a.get('head_sha') or '')[:12], a.get('risk_grade') or '?'),
        '  Attester:    @%s' % (a.get('attester_handle') or '?'),
    ])
