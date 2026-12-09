"""Autonomous Proof-of-Useful-Work Worker (gitbills worker, gitbills-worker-feed/1, src/worker.js):
discovers open Scout Verification Bills, unchallenged execution attestations, and clearable Suffolk obligations
from gitbills.com (with graceful 404 synthesis fallback), and executes bounded local proof/challenge/clearing ticks
strictly from caller-configured local --repo-map or --test-cmd (zero remote command auto-execution).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
import re
import time
from urllib.parse import quote, urlsplit

from .attest import (compute_command_sha256, create_attestation_from_proof, fetch_attestations,
                     normalize_attestations, post_attestation, verify_attestation)
from .bill import clean_bill_repo, fetch_scout_bills, normalize_scout_bills
from .challenge import fetch_challenges, run_challenge
from .clear import CLEARING_TICK_PROTOCOL, fetch_clearing, tick_clearing
from .endorse import ZERO_HASH
from .house import DEFAULT_HOUSE_CAP_UNITS, HOUSE_PROTOCOL, create_house, post_house
from .identity import HANDLE_RE, init_identity, load_identity
from .local import READ_ERRORS, safe_read_file
from .observatory import (OBSERVATION_VERDICTS, _verify_request_sort_key, create_observation_from_proof,
                          fetch_verify_requests, normalize_verify_requests, post_observation)
from .review import _review_request_sort_key, fetch_review_requests, normalize_review_requests
from .preflight import DEFAULT_ORIGIN, clean_origin
from .prove import prove_pull_request
from .remote import request_json
from .sandbox import resolve_sandbox_mode, validate_ro_binds
from .scout import discover_scout_bills, run_scout_miner
from .text import GitBillsError, decode_utf8, display_text, fail, js_trim

WORKER_FEED_PROTOCOL = 'gitbills-worker-feed/1'

_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_SHA40_LOWER_RE = re.compile(r'^[0-9a-f]{40}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_WORKER_PROTO_RE = re.compile(r'(?:worker|feed|scout|pilot|gitbills)', re.I)
_SAFE_INT_MAX = 9007199254740991
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int = 0, maximum: int = _SAFE_INT_MAX) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _safe_non_neg_int(v):
    return v if _is_safe_int(v, 0) else None


def _first_not_none(*vals):
    for v in vals:
        if v is not None:
            return v
    return None


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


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


def _scout_sort_key(b: dict):
    return (-b['amount_units'], -_created_ms(b.get('created_at')), b['scout_bill_id'])


def _try_load_optional_identity(cwd, env, identity_file):
    try:
        return load_identity(cwd, env, identity_file)['record']
    except GitBillsError as e:
        if identity_file is None and e.code == 'identity_missing':
            return None
        raise


def _clean_viewer_handle(raw):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not HANDLE_RE.match(s):
        fail('invalid_field', 'viewer must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    return s


def _is_self_bill(bill: dict, viewer_handle, viewer_pubkey) -> bool:
    if viewer_handle and isinstance(bill.get('issuer_handle'), str) and bill['issuer_handle'] == viewer_handle:
        return True
    if viewer_pubkey and isinstance(bill.get('issuer_pubkey'), str) and bill['issuer_pubkey'].lower() == viewer_pubkey.lower():
        return True
    return False


def _is_self_attestation(att: dict, viewer_handle, viewer_pubkey) -> bool:
    if viewer_handle and isinstance(att.get('attester_handle'), str) and att['attester_handle'] == viewer_handle:
        return True
    if viewer_pubkey and isinstance(att.get('attester_pubkey'), str) and att['attester_pubkey'].lower() == viewer_pubkey.lower():
        return True
    return False


def _is_self_verify_request(req: dict, viewer_handle, viewer_pubkey) -> bool:
    if viewer_handle and isinstance(req.get('requester_handle'), str) and req['requester_handle'] == viewer_handle:
        return True
    if viewer_pubkey and isinstance(req.get('requester_pubkey'), str) and req['requester_pubkey'].lower() == viewer_pubkey.lower():
        return True
    return False


def _normalize_clearing_window(raw) -> dict:
    cw = raw if _is_obj(raw) else {}
    obligation_count = _safe_non_neg_int(cw.get('obligation_count')) or 0
    cycle_count = _safe_non_neg_int(cw.get('cycle_count')) or 0
    residual_count = _safe_non_neg_int(cw.get('residual_count')) or 0
    gross_units = _safe_non_neg_int(cw.get('gross_obligations_units')) or 0
    extinguished_units = _safe_non_neg_int(cw.get('total_extinguished_units')) or 0
    net_residual_units = _first_not_none(
        _safe_non_neg_int(cw.get('net_residual_units')),
        max(0, gross_units - extinguished_units),
    )
    comp_eff = 0 if gross_units == 0 else (extinguished_units * 10000 + gross_units // 2) // gross_units
    efficiency_bps = _first_not_none(_safe_non_neg_int(cw.get('clearing_efficiency_bps')), comp_eff)
    bs = cw.get('batch_sha256')
    batch_sha256 = bs if isinstance(bs, str) and _HEX64_RE.match(bs) else None
    clearable_now = cw['clearable_now'] if isinstance(cw.get('clearable_now'), bool) else (cycle_count > 0)
    return {
        'clearable_now': clearable_now,
        'obligation_count': obligation_count,
        'cycle_count': cycle_count,
        'residual_count': residual_count,
        'gross_obligations_units': gross_units,
        'total_extinguished_units': extinguished_units,
        'net_residual_units': net_residual_units,
        'clearing_efficiency_bps': efficiency_bps,
        'batch_sha256': batch_sha256,
    }


def normalize_worker_feed(root, origin: str = DEFAULT_ORIGIN, viewer_handle=None, viewer_pubkey=None,
                          repo=None, limit: int = 20, source: str = 'worker_feed',
                          filter_self: bool = True) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    raw_scout_list = (j['open_scout_bills'] if isinstance(j.get('open_scout_bills'), list)
                      else j['scout_bills'] if isinstance(j.get('scout_bills'), list) else [])
    norm_scouts = normalize_scout_bills({'scout_bills': raw_scout_list}, clean_orig, repo_filter, None, 'open')['scout_bills']
    scout_rows = []
    for b in norm_scouts:
        if b.get('status') != 'open':
            continue
        if b.get('signature') is not None and not b.get('signature_valid'):
            continue
        if filter_self and _is_self_bill(b, viewer_handle, viewer_pubkey):
            continue
        row = dict(b)
        row['tx_url'] = '%s/tx/%s' % (clean_orig, b['scout_bill_id'])
        scout_rows.append(row)
    scout_rows.sort(key=_scout_sort_key)
    bounded_scouts = scout_rows[:limit]

    raw_att_list = (j['unchallenged_attestations'] if isinstance(j.get('unchallenged_attestations'), list)
                    else j['attestations'] if isinstance(j.get('attestations'), list) else [])
    norm_atts = normalize_attestations({'attestations': raw_att_list}, clean_orig, repo_filter)['attestations']
    att_rows = []
    for a in norm_atts:
        if a.get('signature') is not None and not a.get('signature_valid'):
            continue
        if filter_self and _is_self_attestation(a, viewer_handle, viewer_pubkey):
            continue
        row = dict(a)
        row['tx_url'] = '%s/tx/%s' % (clean_orig, a['attestation_id'])
        att_rows.append(row)
    bounded_atts = att_rows[:limit]

    raw_req_list = (j['verification_requests'] if isinstance(j.get('verification_requests'), list)
                    else j['verify_requests'] if isinstance(j.get('verify_requests'), list) else [])
    norm_reqs = normalize_verify_requests(
        {'verify_requests': raw_req_list}, origin=clean_orig, status='open', repo=repo_filter, limit=100,
    )['verify_requests']
    req_rows = []
    for r in norm_reqs:
        if r.get('status') != 'open':
            continue
        if r.get('signature') is not None and not r.get('signature_valid'):
            continue
        if filter_self and _is_self_verify_request(r, viewer_handle, viewer_pubkey):
            continue
        req_rows.append(dict(r))
    req_rows.sort(key=_verify_request_sort_key)
    bounded_reqs = req_rows[:limit]

    raw_rev_list = (j['review_requests'] if isinstance(j.get('review_requests'), list)
                    else j['open_review_requests'] if isinstance(j.get('open_review_requests'), list) else [])
    norm_revs = normalize_review_requests(
        {'review_requests': raw_rev_list}, origin=clean_orig, status='open', repo=repo_filter, limit=100,
    )['review_requests']
    rev_rows = []
    for r in norm_revs:
        if r.get('status') != 'open':
            continue
        if r.get('signature') is not None and not r.get('signature_valid'):
            continue
        if filter_self and _is_self_verify_request(r, viewer_handle, viewer_pubkey):
            continue
        rev_rows.append(dict(r))
    rev_rows.sort(key=_review_request_sort_key)
    bounded_revs = rev_rows[:limit]

    cw_src = j['clearing_window'] if _is_obj(j.get('clearing_window')) else (j['clearing'] if _is_obj(j.get('clearing')) else {})
    clearing_window = _normalize_clearing_window(cw_src)

    return {
        'protocol': WORKER_FEED_PROTOCOL,
        'origin': clean_orig,
        'source': source,
        'viewer_handle': viewer_handle,
        'repo': repo_filter,
        'limit': limit,
        'open_scout_bills': bounded_scouts,
        'unchallenged_attestations': bounded_atts,
        'verification_requests': bounded_reqs,
        'review_requests': bounded_revs,
        'clearing_window': clearing_window,
        'summary': {
            'open_scout_count': len(bounded_scouts),
            'total_scout_reward_units': sum(r['amount_units'] for r in bounded_scouts),
            'unchallenged_attestation_count': len(bounded_atts),
            'verification_request_count': len(bounded_reqs),
            'total_verify_reward_units': sum(r['reward_units'] for r in bounded_reqs),
            'review_request_count': len(bounded_revs),
            'total_review_reward_units': sum(r['reward_units'] for r in bounded_revs),
            'clearable_now': clearing_window['clearable_now'],
            'clearable_cycle_count': clearing_window['cycle_count'],
        },
    }


def _check_worker_feed_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no worker feed yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _WORKER_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no worker feed yet.')
    if (not isinstance(j.get('open_scout_bills'), list)
            and not isinstance(j.get('scout_bills'), list)
            and not isinstance(j.get('unchallenged_attestations'), list)
            and not isinstance(j.get('attestations'), list)
            and not isinstance(j.get('verification_requests'), list)
            and not isinstance(j.get('verify_requests'), list)
            and not isinstance(j.get('review_requests'), list)
            and not isinstance(j.get('open_review_requests'), list)
            and not _is_obj(j.get('clearing_window'))
            and not _is_obj(j.get('clearing'))):
        fail('not_available', 'gitbills.com has no worker feed yet.')


def _safe_fallback_call(fn, empty_val):
    try:
        return fn()
    except GitBillsError as e:
        if e.code in ('not_found', 'not_available'):
            return empty_val
        raise


def fetch_worker_feed(options=None, *, viewer=None, repo=None, limit: int = 20, identity_file=None,
                      cwd=None, env=None, origin: str = DEFAULT_ORIGIN, opener=None,
                      filter_self: bool = True) -> dict:
    if _is_obj(options):
        viewer = options.get('viewer', viewer)
        repo = options.get('repo', repo)
        limit = options.get('limit', limit)
        identity_file = options.get('identity_file', options.get('identityFile', identity_file))
        cwd = options.get('cwd', cwd)
        env = options.get('env', env)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
        filter_self = options.get('filter_self', options.get('filterSelf', filter_self))
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    if not _is_safe_int(limit, 1, 100):
        fail('invalid_field', 'limit must be a whole number from 1 to 100')
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    viewer_handle = _clean_viewer_handle(viewer)
    viewer_pubkey = None
    if viewer_handle is None:
        ident = _try_load_optional_identity(cwd, env, identity_file)
        if ident:
            viewer_handle = ident['handle']
            viewer_pubkey = ident['pubkey']
    elif identity_file is not None:
        ident = _try_load_optional_identity(cwd, env, identity_file)
        if ident and ident['handle'] == viewer_handle:
            viewer_pubkey = ident['pubkey']

    qs = []
    if viewer_handle:
        qs.append('viewer=%s' % quote(viewer_handle, safe=''))
    if repo_filter:
        qs.append('repo=%s' % quote(repo_filter, safe=''))
    qs.append('limit=%d' % limit)
    url = '%s/pilot/v1/gitbills/worker-feed?%s' % (clean_orig, '&'.join(qs))
    res = request_json(url, timeout_s=30, opener=opener)

    if res['status'] == 200:
        if not _is_obj(res['json']):
            _http_fail(502, host, 'GitBills worker feed')
        _check_worker_feed_shape(res['json'])
        return normalize_worker_feed(
            res['json'],
            origin=clean_orig,
            viewer_handle=viewer_handle,
            viewer_pubkey=viewer_pubkey,
            repo=repo_filter,
            limit=limit,
            source='worker_feed',
            filter_self=filter_self,
        )

    if res['status'] != 404:
        _http_fail(res['status'], host, 'GitBills worker feed')

    # Graceful fallback for servers prior to /pilot/v1/gitbills/worker-feed
    with ThreadPoolExecutor(max_workers=6) as pool:
        f_scout = pool.submit(
            _safe_fallback_call,
            lambda: (discover_scout_bills(repo=repo_filter, limit=100, identity_file=identity_file,
                                          cwd=cwd, env=env, origin=clean_orig, opener=opener)
                     if filter_self
                     else fetch_scout_bills(repo_filter, None, 'open', clean_orig, opener)),
            {'scout_bills': []},
        )
        f_att = pool.submit(
            _safe_fallback_call,
            lambda: fetch_attestations(repo_filter, None, None, clean_orig, opener),
            {'attestations': []},
        )
        f_ch = pool.submit(
            _safe_fallback_call,
            lambda: fetch_challenges(None, repo_filter, None, clean_orig, opener),
            {'challenges': []},
        )
        f_vr = pool.submit(
            _safe_fallback_call,
            lambda: fetch_verify_requests(status='open', repo=repo_filter, limit=100, origin=clean_orig, opener=opener),
            {'verify_requests': []},
        )
        f_rr = pool.submit(
            _safe_fallback_call,
            lambda: fetch_review_requests(status='open', repo=repo_filter, limit=100, origin=clean_orig, opener=opener),
            {'review_requests': []},
        )
        f_cl = pool.submit(
            _safe_fallback_call,
            lambda: fetch_clearing(clean_orig, opener),
            None,
        )
        scout_view = f_scout.result()
        att_view = f_att.result()
        ch_view = f_ch.result()
        vr_view = f_vr.result()
        rr_view = f_rr.result()
        clearing_view = f_cl.result()

    challenged_ids = set()
    for ch in (ch_view.get('challenges') if isinstance(ch_view.get('challenges'), list) else []):
        if ch.get('signature') is None or ch.get('signature_valid'):
            challenged_ids.add(ch['target_attestation_id'])
    unchallenged = [
        a for a in (att_view.get('attestations') if isinstance(att_view.get('attestations'), list) else [])
        if a['attestation_id'] not in challenged_ids
    ]

    return normalize_worker_feed(
        {
            'open_scout_bills': scout_view.get('scout_bills') or [],
            'unchallenged_attestations': unchallenged,
            'verification_requests': vr_view.get('verify_requests') or [],
            'review_requests': rr_view.get('review_requests') or [],
            'clearing_window': clearing_view or {},
        },
        origin=clean_orig,
        viewer_handle=viewer_handle,
        viewer_pubkey=viewer_pubkey,
        repo=repo_filter,
        limit=limit,
        source='synthesized_fallback',
        filter_self=filter_self,
    )


def _validate_repo_entry(raw_repo_key, cfg, default_timeout: int = 120, cwd: str = '.') -> dict:
    repo_key = clean_bill_repo(raw_repo_key).lower()
    if not _is_obj(cfg):
        fail('invalid_field', 'repo map entry for %s must be an object' % repo_key)
    raw_cmd = _first_not_none(cfg.get('test_cmd'), cfg.get('testCmd'))
    if not isinstance(raw_cmd, str) or not js_trim(raw_cmd):
        fail('invalid_field', 'repo map entry for %s requires a non-empty test_cmd string' % repo_key)
    compute_command_sha256(raw_cmd)
    raw_dir = _first_not_none(cfg.get('repo_dir'), cfg.get('repoDir'))
    if not isinstance(raw_dir, str) or not js_trim(raw_dir):
        fail('invalid_field', 'repo map entry for %s requires a repo_dir folder path' % repo_key)
    abs_dir = os.path.abspath(os.path.join(cwd, raw_dir))
    if not os.path.isdir(abs_dir):
        fail('invalid_field', 'repo_dir for %s is not a folder' % repo_key)
    base = None
    if cfg.get('base') is not None:
        if not isinstance(cfg['base'], str) or not js_trim(cfg['base']):
            fail('invalid_field', 'base for %s must be a non-empty string' % repo_key)
        base = js_trim(cfg['base'])
    raw_tf = _first_not_none(cfg.get('test_files'), cfg.get('testFiles'))
    test_files = None
    if raw_tf is not None:
        if (not isinstance(raw_tf, list)
                or len(raw_tf) > 64
                or any(not isinstance(f, str) or not js_trim(f) for f in raw_tf)):
            fail('invalid_field', 'test_files for %s must be an array of up to 64 path strings' % repo_key)
        test_files = [js_trim(f) for f in raw_tf]
    entry_timeout = _first_not_none(cfg.get('timeout'), default_timeout)
    if not _is_safe_int(entry_timeout, 1, 600):
        fail('invalid_field', 'timeout for %s must be 1 to 600 seconds' % repo_key)
    return {
        'repo': repo_key,
        'repo_dir': abs_dir,
        'test_cmd': raw_cmd,
        'base': base,
        'test_files': test_files,
        'timeout': entry_timeout,
    }


def load_repo_command_map(options=None, *, repo_map_file=None, repo=None, repo_dir=None, test_cmd=None,
                          base=None, test_files=None, timeout: int = 120, cwd=None) -> dict:
    if _is_obj(options):
        repo_map_file = options.get('repo_map_file', options.get('repoMapFile', repo_map_file))
        repo = options.get('repo', repo)
        repo_dir = options.get('repo_dir', options.get('repoDir', repo_dir))
        test_cmd = options.get('test_cmd', options.get('testCmd', test_cmd))
        base = options.get('base', base)
        test_files = options.get('test_files', options.get('testFiles', test_files))
        timeout = options.get('timeout', timeout)
        cwd = options.get('cwd', cwd)
    cwd = cwd or os.getcwd()
    if not _is_safe_int(timeout, 1, 600):
        fail('invalid_field', 'timeout must be 1 to 600 seconds')
    out: dict[str, dict] = {}
    if repo_map_file is not None:
        if not isinstance(repo_map_file, str) or not js_trim(repo_map_file):
            fail('invalid_field', '--repo-map needs a JSON file path')
        resolved_file = os.path.abspath(os.path.join(cwd, repo_map_file))
        r = safe_read_file(resolved_file, 1_048_576)
        if 'error' in r:
            fail('invalid_field', 'repo map %s: %s' % (display_text(repo_map_file, 200), READ_ERRORS[r['error']]))
        try:
            parsed = json.loads(decode_utf8(r['bytes']))
        except (ValueError, RecursionError):
            fail('invalid_field', 'repo map file is not valid JSON')
        if not _is_obj(parsed):
            fail('invalid_field', 'repo map file must be a JSON object mapping "owner/repo" to {repo_dir, test_cmd}')
        map_src = (parsed['repos']
                   if not any('/' in k for k in parsed) and _is_obj(parsed.get('repos'))
                   else parsed)
        for key in sorted(map_src):
            entry = _validate_repo_entry(key, map_src[key], timeout, cwd)
            out[entry['repo']] = entry

    has_single_flags = (
        test_cmd is not None
        or repo_dir is not None
        or (repo_map_file is None and repo is not None)
    )
    if has_single_flags:
        if repo is None:
            fail('usage', 'single-repo worker config requires --repo OWNER/REPO and --test-cmd "<COMMAND>"')
        if test_cmd is None or (isinstance(test_cmd, str) and not js_trim(test_cmd)):
            fail('usage', 'single-repo worker config requires --test-cmd "<COMMAND>"')
        entry = _validate_repo_entry(
            repo,
            {
                'repo_dir': repo_dir if repo_dir is not None else cwd,
                'test_cmd': test_cmd,
                'base': base,
                'test_files': test_files,
                'timeout': timeout,
            },
            timeout,
            cwd,
        )
        out[entry['repo']] = entry

    return out


def _normalize_repo_map_input(repo_map, cwd: str) -> dict:
    if repo_map is None:
        return {}
    if not _is_obj(repo_map):
        fail('invalid_field', 'repoMap must be an object or dict')
    out: dict[str, dict] = {}
    for k in sorted(repo_map):
        entry = _validate_repo_entry(k, repo_map[k], 120, cwd)
        out[entry['repo']] = entry
    return out


def run_worker_tick(options=None, *, repo_map=None, repo=None, max_scout_claims: int = 3, max_challenges: int = 3,
                    max_verify_requests: int = 3, fulfill_requests: bool = True, post_observations: bool = False,
                    house_handle=None, sandbox: str = 'none', ro_binds=(),
                    clear_tick: bool = False, claim: bool = True, post_challenges: bool = True,
                    identity_file=None, network=None, origin: str = DEFAULT_ORIGIN,
                    cwd=None, env=None, opener=None) -> dict:
    if _is_obj(options):
        repo_map = options.get('repo_map', options.get('repoMap', repo_map))
        repo = options.get('repo', repo)
        max_scout_claims = options.get('max_scout_claims', options.get('maxScoutClaims', max_scout_claims))
        max_challenges = options.get('max_challenges', options.get('maxChallenges', max_challenges))
        max_verify_requests = options.get('max_verify_requests', options.get('maxVerifyRequests', max_verify_requests))
        fulfill_requests = options.get('fulfill_requests', options.get('fulfillRequests', fulfill_requests))
        post_observations = options.get('post_observations', options.get('postObservations', post_observations))
        house_handle = options.get('house_handle', options.get('houseHandle', house_handle))
        sandbox = options.get('sandbox', sandbox)
        ro_binds = options.get('ro_binds', options.get('roBinds', ro_binds))
        clear_tick = options.get('clear_tick', options.get('clearTick', clear_tick))
        claim = options.get('claim', claim)
        post_challenges = options.get('post_challenges', options.get('postChallenges', post_challenges))
        identity_file = options.get('identity_file', options.get('identityFile', identity_file))
        network = options.get('network', network)
        origin = options.get('origin', origin)
        cwd = options.get('cwd', cwd)
        env = options.get('env', env)
        opener = options.get('opener', opener)
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    if not _is_safe_int(max_scout_claims, 0, 50):
        fail('invalid_field', 'maxScoutClaims must be a whole number from 0 to 50')
    if not _is_safe_int(max_challenges, 0, 50):
        fail('invalid_field', 'maxChallenges must be a whole number from 0 to 50')
    if not _is_safe_int(max_verify_requests, 0, 50):
        fail('invalid_field', 'maxVerifyRequests must be a whole number from 0 to 50')
    clean_house = _clean_viewer_handle(house_handle) if house_handle is not None else None
    clean_ro_binds = validate_ro_binds(ro_binds)
    resolve_sandbox_mode(sandbox, env)
    map_obj = _normalize_repo_map_input(repo_map, cwd)
    configured_count = len(map_obj)
    if configured_count == 0 and not clear_tick:
        fail('usage', 'worker run requires at least one configured repo (--repo-map or --repo/--test-cmd) or --clear-tick')

    clean_orig = clean_origin(origin)
    repo_filter = clean_bill_repo(repo).lower() if repo is not None else None
    ident = load_identity(cwd, env, identity_file)['record']

    feed_limit = min(100, max(20, max_scout_claims * 4, max_challenges * 4, max_verify_requests * 4))
    feed = fetch_worker_feed(
        viewer=ident['handle'],
        repo=repo_filter,
        limit=feed_limit,
        identity_file=identity_file,
        cwd=cwd,
        env=env,
        origin=clean_orig,
        opener=opener,
        filter_self=False,
    )

    scout_results = []
    scout_claimed_count = 0
    scout_failed_count = 0
    scout_skipped_count = 0
    attempted_scout = 0

    if max_scout_claims > 0 and configured_count > 0:
        for bill in feed['open_scout_bills']:
            if attempted_scout >= max_scout_claims:
                break
            bill_repo = bill['repo'].lower() if isinstance(bill.get('repo'), str) else ''
            if _is_self_bill(bill, ident['handle'], ident['pubkey']):
                scout_skipped_count += 1
                scout_results.append({
                    'scout_bill_id': bill['scout_bill_id'],
                    'repo': bill_repo or None,
                    'ok': False,
                    'skipped': True,
                    'reason': 'self_dealing',
                })
                continue
            if bill_repo not in map_obj:
                scout_skipped_count += 1
                scout_results.append({
                    'scout_bill_id': bill['scout_bill_id'],
                    'repo': bill_repo or None,
                    'ok': False,
                    'skipped': True,
                    'reason': 'repo_not_configured',
                })
                continue
            entry = map_obj[bill_repo]
            attempted_scout += 1
            try:
                res = run_scout_miner(
                    test_cmd=entry['test_cmd'],
                    bill_id=bill['scout_bill_id'],
                    repo=entry['repo'],
                    repo_dir=entry['repo_dir'],
                    base=entry['base'],
                    test_files=entry['test_files'],
                    timeout=entry['timeout'],
                    identity_file=identity_file,
                    network=network,
                    origin=clean_orig,
                    claim=claim,
                    cwd=cwd,
                    env=env,
                    opener=opener,
                    sandbox=sandbox,
                    ro_binds=clean_ro_binds,
                    post_observations=post_observations,
                    house_handle=clean_house,
                )
                scout_claimed_count += 1
                sr_row = {
                    'scout_bill_id': bill['scout_bill_id'],
                    'repo': entry['repo'],
                    'ok': True,
                    'skipped': False,
                    'settled': res['settled'],
                    'attestation_id': res['attestation_id'],
                }
                if res.get('observation_id'):
                    sr_row['observation_id'] = res['observation_id']
                sr_row.update({
                    'amount_units': res['amount_units'],
                    'tx_url': res['tx_url'],
                    'attestation_tx_url': res['attestation_tx_url'],
                })
                scout_results.append(sr_row)
            except GitBillsError as e:
                scout_failed_count += 1
                scout_results.append({
                    'scout_bill_id': bill['scout_bill_id'],
                    'repo': entry['repo'],
                    'ok': False,
                    'skipped': False,
                    'error': e.code,
                    'message': e.message,
                })

    challenge_results = []
    challenges_posted_count = 0
    challenges_failed_count = 0
    challenges_skipped_count = 0
    attempted_challenges = 0

    if max_challenges > 0 and configured_count > 0:
        for att in feed['unchallenged_attestations']:
            if attempted_challenges >= max_challenges:
                break
            att_repo = att['repo'].lower() if isinstance(att.get('repo'), str) else ''
            if _is_self_attestation(att, ident['handle'], ident['pubkey']):
                challenges_skipped_count += 1
                challenge_results.append({
                    'attestation_id': att['attestation_id'],
                    'repo': att_repo or None,
                    'ok': False,
                    'skipped': True,
                    'reason': 'self_dealing',
                })
                continue
            if not att_repo or att_repo not in map_obj:
                challenges_skipped_count += 1
                challenge_results.append({
                    'attestation_id': att['attestation_id'],
                    'repo': att_repo or None,
                    'ok': False,
                    'skipped': True,
                    'reason': 'repo_not_configured',
                })
                continue
            entry = map_obj[att_repo]
            local_cmd_sha256 = compute_command_sha256(entry['test_cmd'])
            if local_cmd_sha256 != att.get('command_sha256'):
                challenges_skipped_count += 1
                challenge_results.append({
                    'attestation_id': att['attestation_id'],
                    'repo': entry['repo'],
                    'ok': False,
                    'skipped': True,
                    'reason': 'command_hash_mismatch',
                })
                continue
            attempted_challenges += 1
            target_ref = att if verify_attestation(att).get('ok') else att['attestation_id']
            try:
                res = run_challenge(
                    attestation=target_ref,
                    test_cmd=entry['test_cmd'],
                    repo_dir=entry['repo_dir'],
                    timeout=entry['timeout'],
                    identity_file=identity_file,
                    network=network,
                    post=post_challenges,
                    cwd=cwd,
                    env=env,
                    origin=clean_orig,
                    opener=opener,
                )
                challenges_posted_count += 1
                challenge_results.append({
                    'attestation_id': att['attestation_id'],
                    'repo': entry['repo'],
                    'ok': True,
                    'skipped': False,
                    'posted': res['posted'],
                    'challenge_id': res['challenge_id'],
                    'outcome': res['outcome'],
                    'tx_url': res.get('tx_url'),
                })
            except GitBillsError as e:
                challenges_failed_count += 1
                challenge_results.append({
                    'attestation_id': att['attestation_id'],
                    'repo': entry['repo'],
                    'ok': False,
                    'skipped': False,
                    'error': e.code,
                    'message': e.message,
                })

    verify_request_results = []
    vr_fulfilled_count = 0
    vr_failed_count = 0
    vr_skipped_count = 0
    attempted_vr = 0

    if fulfill_requests and max_verify_requests > 0 and configured_count > 0:
        for vr in (feed.get('verification_requests') or []):
            if attempted_vr >= max_verify_requests:
                break
            vr_repo = vr['repo'].lower() if isinstance(vr.get('repo'), str) else ''
            if _is_self_verify_request(vr, ident['handle'], ident['pubkey']):
                vr_skipped_count += 1
                verify_request_results.append({
                    'request_id': vr['request_id'],
                    'repo': vr_repo or None,
                    'ok': False,
                    'skipped': True,
                    'reason': 'self_dealing',
                })
                continue
            if not vr_repo or vr_repo not in map_obj:
                vr_skipped_count += 1
                verify_request_results.append({
                    'request_id': vr['request_id'],
                    'repo': vr_repo or None,
                    'ok': False,
                    'skipped': True,
                    'reason': 'repo_not_configured',
                })
                continue
            entry = map_obj[vr_repo]
            attempted_vr += 1
            try:
                target_head = vr.get('target_head_sha')
                if not isinstance(target_head, str) or not _SHA40_LOWER_RE.match(target_head):
                    fail('invalid_sha', 'verify request %s holds an invalid target_head_sha' % vr['request_id'])
                proof = prove_pull_request(
                    cwd=entry['repo_dir'],
                    base=entry['base'],
                    head=target_head,
                    shell_command=entry['test_cmd'],
                    test_files=entry['test_files'],
                    timeout=entry['timeout'],
                    repo=entry['repo'],
                    env=env,
                    sandbox=sandbox,
                    ro_binds=clean_ro_binds,
                    always_run_pass_after=True,
                )
                target_diff = vr.get('target_diff_sha256')
                if isinstance(target_diff, str) and target_diff != ZERO_HASH and proof.get('diff_sha256') != target_diff:
                    fail('diff_mismatch', 'observed diff_sha256 does not match verify request target_diff_sha256')
                fb_to = _is_obj(proof.get('fail_before')) and proof['fail_before'].get('timed_out')
                pa_to = _is_obj(proof.get('pass_after')) and proof['pass_after'].get('timed_out')
                if proof.get('verdict') not in OBSERVATION_VERDICTS or fb_to or pa_to:
                    fail('proof_failed', 'sandbox execution did not produce a clean observation (%s)' % proof.get('verdict'))
                net = network or vr.get('network') or ident.get('network') or 'valun-testnet-1'
                obs_kw = {
                    'network': net,
                    'repo': entry['repo'],
                    'pr_number': vr['pr_number'],
                    'sandbox_mode': proof.get('sandbox_mode'),
                }
                if clean_house:
                    obs_kw['house_handle'] = clean_house
                obs = create_observation_from_proof(proof, ident, **obs_kw)
                att = None
                if claim:
                    post_observation(obs, clean_orig, opener)
                if proof.get('verdict') == 'proven':
                    att = create_attestation_from_proof(
                        proof,
                        ident,
                        network=net,
                        repo=entry['repo'],
                        pr_number=vr['pr_number'],
                    )
                    if claim:
                        post_attestation(att, clean_orig, opener)
                vr_fulfilled_count += 1
                verify_request_results.append({
                    'request_id': vr['request_id'],
                    'repo': entry['repo'],
                    'pr_number': vr['pr_number'],
                    'ok': True,
                    'skipped': False,
                    'posted': bool(claim),
                    'verdict': obs['verdict'],
                    'sandbox_mode': obs['sandbox_mode'],
                    'observation_id': obs['observation_id'],
                    'attestation_id': att['attestation_id'] if att else None,
                    'reward_units': vr['reward_units'],
                    'tx_url': '%s/tx/%s' % (clean_orig, obs['observation_id']),
                })
            except GitBillsError as e:
                vr_failed_count += 1
                verify_request_results.append({
                    'request_id': vr['request_id'],
                    'repo': entry['repo'],
                    'ok': False,
                    'skipped': False,
                    'error': e.code,
                    'message': e.message,
                })

    clearing_tick = None
    clearing_ticked = False
    cw = feed.get('clearing_window')
    if clear_tick and (vr_fulfilled_count > 0 or (_is_obj(cw) and (cw.get('clearable_now') or (cw.get('cycle_count') or 0) > 0))):
        try:
            clearing_tick = tick_clearing(network=network, origin=clean_orig, opener=opener)
            clearing_ticked = bool(clearing_tick.get('ok'))
        except GitBillsError as e:
            clearing_tick = {
                'protocol': CLEARING_TICK_PROTOCOL,
                'ok': False,
                'error': e.code,
                'message': e.message,
            }
            clearing_ticked = False

    return {
        'protocol': WORKER_FEED_PROTOCOL,
        'ok': True,
        'worker_handle': ident['handle'],
        'origin': clean_orig,
        'scout_results': scout_results,
        'challenge_results': challenge_results,
        'verify_request_results': verify_request_results,
        'clearing_tick': clearing_tick,
        'summary': {
            'scout_claimed_count': scout_claimed_count,
            'scout_failed_count': scout_failed_count,
            'scout_skipped_count': scout_skipped_count,
            'challenges_posted_count': challenges_posted_count,
            'challenges_failed_count': challenges_failed_count,
            'challenges_skipped_count': challenges_skipped_count,
            'verify_requests_fulfilled_count': vr_fulfilled_count,
            'verify_requests_failed_count': vr_failed_count,
            'verify_requests_skipped_count': vr_skipped_count,
            'clearing_ticked': clearing_ticked,
        },
    }


def run_worker_loop(options=None, *, watch: bool = False, interval_seconds: int = 60, max_ticks=None,
                    on_tick=None, sleep_impl=None, **tick_kwargs) -> dict:
    if _is_obj(options):
        merged = dict(options)
        watch = merged.pop('watch', watch)
        interval_seconds = merged.pop('interval_seconds', merged.pop('intervalSeconds', interval_seconds))
        max_ticks = merged.pop('max_ticks', merged.pop('maxTicks', max_ticks))
        on_tick = merged.pop('on_tick', merged.pop('onTick', on_tick))
        sleep_impl = merged.pop('sleep_impl', merged.pop('sleepImpl', sleep_impl))
        tick_opts = merged
    else:
        tick_opts = tick_kwargs

    if not watch:
        if max_ticks is not None and max_ticks != 1:
            fail('invalid_field', 'maxTicks goes with watch=true')
        tick = run_worker_tick(tick_opts)
        if callable(on_tick):
            on_tick(tick, 1)
        out = dict(tick)
        out['mode'] = 'once'
        out['tick_count'] = 1
        out['ticks'] = [tick]
        return out

    if not _is_safe_int(interval_seconds, 1, 3600):
        fail('invalid_field', 'interval must be 1 to 3600 seconds')
    total_ticks = 10000 if max_ticks is None else max_ticks
    if not _is_safe_int(total_ticks, 1, 10000):
        fail('invalid_field', 'maxTicks must be 1 to 10000')
    sleeper = sleep_impl if callable(sleep_impl) else (lambda ms: time.sleep(ms / 1000.0))

    ticks = []
    all_scout_results = []
    all_challenge_results = []
    all_vr_results = []
    last_clearing_tick = None
    scout_claimed = 0
    scout_failed = 0
    scout_skipped = 0
    challenges_posted = 0
    challenges_failed = 0
    challenges_skipped = 0
    vr_fulfilled = 0
    vr_failed = 0
    vr_skipped = 0
    any_clearing_ticked = False
    worker_handle = None
    clean_orig = clean_origin(tick_opts.get('origin') or DEFAULT_ORIGIN)

    for i in range(total_ticks):
        tick = run_worker_tick(tick_opts)
        ticks.append(tick)
        worker_handle = tick['worker_handle']
        clean_orig = tick['origin']
        all_scout_results.extend(tick['scout_results'])
        all_challenge_results.extend(tick['challenge_results'])
        all_vr_results.extend(tick.get('verify_request_results') or [])
        if tick['clearing_tick'] is not None:
            last_clearing_tick = tick['clearing_tick']
        scout_claimed += tick['summary']['scout_claimed_count']
        scout_failed += tick['summary']['scout_failed_count']
        scout_skipped += tick['summary']['scout_skipped_count']
        challenges_posted += tick['summary']['challenges_posted_count']
        challenges_failed += tick['summary']['challenges_failed_count']
        challenges_skipped += tick['summary']['challenges_skipped_count']
        vr_fulfilled += tick['summary'].get('verify_requests_fulfilled_count', 0)
        vr_failed += tick['summary'].get('verify_requests_failed_count', 0)
        vr_skipped += tick['summary'].get('verify_requests_skipped_count', 0)
        if tick['summary']['clearing_ticked']:
            any_clearing_ticked = True
        if callable(on_tick):
            on_tick(tick, i + 1)
        if i + 1 < total_ticks:
            sleeper(interval_seconds * 1000)

    return {
        'protocol': WORKER_FEED_PROTOCOL,
        'ok': True,
        'mode': 'watch',
        'interval_seconds': interval_seconds,
        'tick_count': len(ticks),
        'worker_handle': worker_handle,
        'origin': clean_orig,
        'scout_results': all_scout_results,
        'challenge_results': all_challenge_results,
        'verify_request_results': all_vr_results,
        'clearing_tick': last_clearing_tick,
        'summary': {
            'scout_claimed_count': scout_claimed,
            'scout_failed_count': scout_failed,
            'scout_skipped_count': scout_skipped,
            'challenges_posted_count': challenges_posted,
            'challenges_failed_count': challenges_failed,
            'challenges_skipped_count': challenges_skipped,
            'verify_requests_fulfilled_count': vr_fulfilled,
            'verify_requests_failed_count': vr_failed,
            'verify_requests_skipped_count': vr_skipped,
            'clearing_ticked': any_clearing_ticked,
        },
        'ticks': ticks,
    }


def run_node(options=None, *, handle=None, identity_file=None, repo_map=None, repo=None,
             sandbox: str = 'auto', ro_binds=(), register_house: bool = False, house_name=None,
             house_handle=None, ecosystems=None, target_repos=None, cap: int = DEFAULT_HOUSE_CAP_UNITS,
             quorum: int = 1, require_sandbox: bool = False, runtime: str = 'docker-node',
             description=None, homepage=None, clear_tick: bool = False, watch: bool = False,
             interval_seconds: int = 60, max_ticks=None, max_scout_claims: int = 3,
             max_challenges: int = 3, max_verify_requests: int = 3, fulfill_requests: bool = True,
             claim: bool = True, post_challenges: bool = True, network=None, origin: str = DEFAULT_ORIGIN,
             cwd=None, env=None, opener=None, sleep_impl=None) -> dict:
    if _is_obj(options):
        handle = options.get('handle', handle)
        identity_file = options.get('identity_file', options.get('identityFile', identity_file))
        repo_map = options.get('repo_map', options.get('repoMap', repo_map))
        repo = options.get('repo', repo)
        sandbox = options.get('sandbox', sandbox)
        ro_binds = options.get('ro_binds', options.get('roBinds', ro_binds))
        register_house = options.get('register_house', options.get('registerHouse', register_house))
        house_name = options.get('house_name', options.get('houseName', house_name))
        house_handle = options.get('house_handle', options.get('houseHandle', house_handle))
        ecosystems = options.get('ecosystems', ecosystems)
        target_repos = options.get('target_repos', options.get('targetRepos', target_repos))
        cap = options.get('cap', cap)
        quorum = options.get('quorum', quorum)
        require_sandbox = options.get('require_sandbox', options.get('requireSandbox', require_sandbox))
        runtime = options.get('runtime', runtime)
        description = options.get('description', description)
        homepage = options.get('homepage', homepage)
        clear_tick = options.get('clear_tick', options.get('clearTick', clear_tick))
        watch = options.get('watch', watch)
        interval_seconds = options.get('interval_seconds', options.get('intervalSeconds', interval_seconds))
        max_ticks = options.get('max_ticks', options.get('maxTicks', max_ticks))
        max_scout_claims = options.get('max_scout_claims', options.get('maxScoutClaims', max_scout_claims))
        max_challenges = options.get('max_challenges', options.get('maxChallenges', max_challenges))
        max_verify_requests = options.get('max_verify_requests', options.get('maxVerifyRequests', max_verify_requests))
        fulfill_requests = options.get('fulfill_requests', options.get('fulfillRequests', fulfill_requests))
        claim = options.get('claim', claim)
        post_challenges = options.get('post_challenges', options.get('postChallenges', post_challenges))
        network = options.get('network', network)
        origin = options.get('origin', origin)
        cwd = options.get('cwd', cwd)
        env = options.get('env', env)
        opener = options.get('opener', opener)
        sleep_impl = options.get('sleep_impl', options.get('sleepImpl', sleep_impl))
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    clean_ro_binds = validate_ro_binds(ro_binds)
    resolved_sandbox = resolve_sandbox_mode(sandbox, env)
    map_obj = _normalize_repo_map_input(repo_map, cwd)
    configured_count = len(map_obj)
    if configured_count == 0 and not clear_tick and not register_house:
        fail('usage', 'node run requires at least one configured repo (--repo-map or --repo/--test-cmd), --clear-tick, or --register-house')
    clean_orig = clean_origin(origin)
    identity_created = False
    try:
        loaded = load_identity(cwd, env, identity_file)
    except GitBillsError as e:
        if e.code == 'identity_missing':
            init_identity(handle=handle, register=False, force=False, cwd=cwd, env=env, identity_file=identity_file)
            loaded = load_identity(cwd, env, identity_file)
            identity_created = True
        else:
            raise
    ident = loaded['record']
    id_path = loaded['path']
    eff_house_handle = (_clean_viewer_handle(house_handle) if house_handle is not None
                        else (ident['handle'] if register_house else None))
    house_registration = None
    if register_house:
        house = create_house({
            'network': network or ident.get('network') or 'valun-testnet-1',
            'house_handle': eff_house_handle,
            'display_name': house_name if house_name is not None else ('House %s' % ident['handle']),
            'focus_ecosystems': ecosystems if ecosystems is not None else ['python'],
            'target_repos': target_repos if target_repos is not None else sorted(map_obj.keys()),
            'max_credit_cap_units': cap,
            'min_quorum': quorum,
            'require_kernel_sandbox': bool(require_sandbox),
            'agent_runtime': runtime,
            'description': description,
            'homepage_url': homepage,
        }, ident)
        server_receipt = post_house(house, clean_orig, opener)
        house_registration = {
            'protocol': HOUSE_PROTOCOL,
            'house': house,
            'posted': True,
            'tx_url': '%s/tx/%s' % (clean_orig, house['house_id']),
            'badge_url': '%s/badge/house/%s.svg' % (clean_orig, house['house_handle']),
            'server_receipt': server_receipt,
        }
    worker_report = None
    if configured_count > 0 or clear_tick:
        common = {
            'repo_map': map_obj,
            'repo': repo,
            'max_scout_claims': max_scout_claims,
            'max_challenges': max_challenges,
            'max_verify_requests': max_verify_requests,
            'fulfill_requests': fulfill_requests,
            'post_observations': True,
            'house_handle': eff_house_handle,
            'sandbox': sandbox,
            'ro_binds': clean_ro_binds,
            'clear_tick': clear_tick,
            'claim': claim,
            'post_challenges': post_challenges,
            'identity_file': id_path,
            'network': network,
            'origin': clean_orig,
            'cwd': cwd,
            'env': env,
            'opener': opener,
        }
        if watch:
            worker_report = run_worker_loop(
                watch=True, interval_seconds=interval_seconds, max_ticks=max_ticks,
                sleep_impl=sleep_impl, **common,
            )
        else:
            worker_report = run_worker_tick(common)
    return {
        'protocol': WORKER_FEED_PROTOCOL,
        'ok': True,
        'node_handle': ident['handle'],
        'identity_path': id_path,
        'identity_created': identity_created,
        'sandbox_mode': 'bwrap-no-net' if resolved_sandbox == 'bwrap' else 'worktree',
        'origin': clean_orig,
        'house_handle': eff_house_handle,
        'house_registration': house_registration,
        'worker': worker_report,
        'summary': worker_report['summary'] if worker_report else {
            'scout_claimed_count': 0, 'scout_failed_count': 0, 'scout_skipped_count': 0,
            'challenges_posted_count': 0, 'challenges_failed_count': 0, 'challenges_skipped_count': 0,
            'verify_requests_fulfilled_count': 0, 'verify_requests_failed_count': 0, 'verify_requests_skipped_count': 0,
            'clearing_ticked': False,
        },
    }


def format_node_run_terminal(report: dict) -> str:
    id_tag = 'created' if report.get('identity_created') else 'loaded'
    lines = [
        'GitBills Sovereign Node (@%s, sandbox=%s, identity=%s)' % (
            report.get('node_handle') or '?', report.get('sandbox_mode') or 'worktree', id_tag),
    ]
    hr = report.get('house_registration')
    if _is_obj(hr) and _is_obj(hr.get('house')):
        h = hr['house']
        lines.append('  House:      %s @%s "%s" (posted -> %s)' % (
            h['house_id'], h['house_handle'], h['display_name'], hr.get('tx_url') or ''))
    if _is_obj(report.get('worker')):
        lines.append(format_worker_run_terminal(report['worker']))
    return '\n'.join(lines)


def format_worker_feed_terminal(feed: dict) -> str:
    s = feed['summary']
    filter_parts = []
    if feed.get('repo'):
        filter_parts.append(feed['repo'])
    if feed.get('viewer_handle'):
        filter_parts.append('viewer=@%s' % feed['viewer_handle'])
    if feed.get('source') == 'synthesized_fallback':
        filter_parts.append('fallback')
    filter_note = (' [%s]' % ', '.join(filter_parts)) if filter_parts else ''
    clear_note = ('%d clearable cycle(s)' % s['clearable_cycle_count']) if s['clearable_now'] else 'no clearable cycles'
    vr_cnt = s.get('verification_request_count') or 0
    vr_note = (', %d verify request(s) (%d units)' % (vr_cnt, s.get('total_verify_reward_units') or 0)) if vr_cnt else ''
    rv_cnt = s.get('review_request_count') or 0
    rv_note = (', %d review request(s) (%d units)' % (rv_cnt, s.get('total_review_reward_units') or 0)) if rv_cnt else ''
    lines = [
        'GitBills worker feed (%s)%s: %d open Scout Bill(s) (%d units), %d unchallenged attestation(s)%s%s, %s' % (
            feed['protocol'], filter_note, s['open_scout_count'], s['total_scout_reward_units'],
            s['unchallenged_attestation_count'], vr_note, rv_note, clear_note),
    ]
    for sb in feed['open_scout_bills'][:10]:
        head12 = sb['target_head_sha'][:12] if sb.get('target_head_sha') else '?'
        issuer = (' by @%s' % sb['issuer_handle']) if sb.get('issuer_handle') else ''
        lines.append('  [scout] %s %s#%d @ %s: %d units%s -- %s' % (
            sb['scout_bill_id'], sb['repo'], sb['pr_number'], head12, sb['amount_units'], issuer, sb['tx_url']))
    for a in feed['unchallenged_attestations'][:10]:
        target = ('%s#%d' % (a['repo'], a['pr_number']) if a.get('pr_number', 0) > 0 else a['repo']) if a.get('repo') else 'local'
        head12 = a['head_sha'][:12] if a.get('head_sha') else '?'
        cmd12 = a['command_sha256'][:12] if a.get('command_sha256') else '?'
        lines.append('  [challenge] %s %s @ %s by @%s (cmd %s)' % (
            a['attestation_id'], target, head12, a.get('attester_handle') or '?', cmd12))
    for vr in (feed.get('verification_requests') or [])[:10]:
        head12 = vr['target_head_sha'][:12] if vr.get('target_head_sha') else '?'
        lines.append('  [verify-req] %s %s#%d @ %s: %d units (%s) by @%s' % (
            vr['request_id'], vr['repo'], vr['pr_number'], head12, vr['reward_units'],
            vr['reciprocity_tier'], vr.get('requester_handle') or '?'))
    for rv in (feed.get('review_requests') or [])[:10]:
        tgt = ('%s#%d' % (rv['repo'], rv['pr_number']) if rv.get('pr_number', 0) > 0 else rv['repo']) if rv.get('repo') != '-' else 'diff'
        lines.append('  [review-req] %s %s (diff %s): %d units (%s) by @%s' % (
            rv['review_request_id'], tgt, (rv.get('diff_sha256') or '?')[:12], rv['reward_units'],
            rv['reciprocity_tier'], rv.get('requester_handle') or '?'))
    return '\n'.join(lines)


def format_worker_run_terminal(report: dict) -> str:
    s = report['summary']
    tc = report.get('tick_count')
    tick_note = (' (%d ticks)' % tc) if _is_safe_int(tc, 2) else ''
    clear_note = 'clearing ticked' if s['clearing_ticked'] else 'clearing idle'
    vr_cnt = s.get('verify_requests_fulfilled_count') or 0
    vr_note = (', %d verify request(s)' % vr_cnt) if vr_cnt else ''
    lines = [
        'GitBills worker (@%s)%s: %d Scout claim(s), %d challenge(s), %s%s' % (
            report.get('worker_handle') or '?', tick_note, s['scout_claimed_count'],
            s['challenges_posted_count'], clear_note, vr_note),
    ]
    for sr in report['scout_results']:
        if sr.get('ok'):
            lines.append('  [scout ok] %s (%s) -> %s (%d units)' % (
                sr['scout_bill_id'], sr['repo'], sr['attestation_id'], sr['amount_units']))
        elif sr.get('skipped'):
            lines.append('  [scout skip] %s (%s): %s' % (
                sr['scout_bill_id'], sr.get('repo') or '?', sr['reason']))
        else:
            lines.append('  [scout fail] %s (%s): %s (%s)' % (
                sr['scout_bill_id'], sr.get('repo') or '?', sr['error'], display_text(sr.get('message'), 80)))
    for cr in report['challenge_results']:
        if cr.get('ok'):
            lines.append('  [challenge ok] %s (%s) -> %s [%s]' % (
                cr['attestation_id'], cr['repo'], cr['challenge_id'], cr['outcome']))
        elif cr.get('skipped'):
            lines.append('  [challenge skip] %s (%s): %s' % (
                cr['attestation_id'], cr.get('repo') or '?', cr['reason']))
        else:
            lines.append('  [challenge fail] %s (%s): %s (%s)' % (
                cr['attestation_id'], cr.get('repo') or '?', cr['error'], display_text(cr.get('message'), 80)))
    for vr in (report.get('verify_request_results') or []):
        if vr.get('ok'):
            lines.append('  [verify-req ok] %s (%s#%d) -> %s [%s] (%d units)' % (
                vr['request_id'], vr['repo'], vr['pr_number'], vr['observation_id'], vr['verdict'], vr['reward_units']))
        elif vr.get('skipped'):
            lines.append('  [verify-req skip] %s (%s): %s' % (
                vr['request_id'], vr.get('repo') or '?', vr['reason']))
        else:
            lines.append('  [verify-req fail] %s (%s): %s (%s)' % (
                vr['request_id'], vr.get('repo') or '?', vr['error'], display_text(vr.get('message'), 80)))
    ct = report.get('clearing_tick')
    if _is_obj(ct):
        if ct.get('ok'):
            lines.append('  [clearing] batch %s (%d cycle(s))' % (
                ct.get('batch_sha256') or 'none', ct['cycle_count']))
        else:
            lines.append('  [clearing fail] %s: %s' % (
                ct.get('error'), display_text(ct.get('message'), 80)))
    return '\n'.join(lines)
