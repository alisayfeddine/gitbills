"""Live credit, circulating signed GitBills, closed par set-off loops, Acceptance House underwriting (22% circuit
breaker), and Proof-of-Work reserve locks from gitbills.com (src/credit.js).
"""
from __future__ import annotations

import math
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit

from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import BREAKER, request_json
from .text import GitBillsError, display_text, fail, js_num

CREDIT_PROTOCOL = 'gitbills-credit/1'
SCORECARD_GROUPS = ('independent', 'operator_and_team', 'unknown')

_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_CHAIN_ID_RE = re.compile(r'^vend_[0-9a-f]{16}\Z', re.ASCII)
_REF_RE = re.compile(r'^[A-Za-z0-9_./#:-]{2,120}\Z', re.ASCII)
_SAFE_CODE_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,64}\Z', re.ASCII)
_CREDIT_PROTO_RE = re.compile(r'(?:credit|endorse|scorecard|circulation|loop)')
_EXPECTED_KEYS = (
    'circulation', 'endorsements', 'chains', 'recent_chains',
    'acceptance_houses', 'scorecard', 'houses', 'summary', 'independent',
    'pow_reserves', 'reserves', 'proof_of_work_reserves', 'reserve',
)
_SAFE_INT_MAX = 9007199254740991


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _safe_int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _SAFE_INT_MAX else None


def _finite_num(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if not math.isfinite(float(v)):
        return None
    return int(v) if isinstance(v, float) and v.is_integer() and abs(v) <= _SAFE_INT_MAX else v


def _safe_code(v, fallback=None):
    return v if isinstance(v, str) and _SAFE_CODE_RE.match(v) else fallback


def _first_not_none(*vals):
    for v in vals:
        if v is not None:
            return v
    return None


def clean_credit_handle(raw):
    if raw is None:
        return None
    s = raw.strip() if isinstance(raw, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _HANDLE_RE.match(s):
        fail('invalid_field', 'HANDLE must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    return s


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def _extract_chain_list(src) -> list:
    if not _is_obj(src):
        return []
    if isinstance(src.get('chains'), list):
        return src['chains']
    if isinstance(src.get('recent_chains'), list):
        return src['recent_chains']
    out = []
    for g in SCORECARD_GROUPS:
        bucket = src.get(g)
        if _is_obj(bucket) and isinstance(bucket.get('chains'), list):
            out.extend(bucket['chains'])
    return out


def _round_vel(gross: int, face: int):
    if face <= 0:
        return 0
    hundredths = math.floor((gross / face) * 100 + 0.5)
    return hundredths // 100 if hundredths % 100 == 0 else hundredths / 100


def _normalize_chain_row(c):
    if not _is_obj(c):
        return None
    chain_id = c.get('chain_id') if isinstance(c.get('chain_id'), str) and _CHAIN_ID_RE.match(c['chain_id']) else None
    if not chain_id:
        return None
    origin_ref = c.get('origin_ref') if isinstance(c.get('origin_ref'), str) and _REF_RE.match(c['origin_ref']) else None
    hops = [h for h in c['hops'] if _is_obj(h)] if isinstance(c.get('hops'), list) else []
    hop_count = _first_not_none(_safe_int(c.get('hop_count')), len(hops))
    parties = ([p for p in c['parties'] if isinstance(p, str) and _HANDLE_RE.match(p)][:33]
               if isinstance(c.get('parties'), list) else [])
    if not parties and hops:
        eh0 = hops[0].get('endorser_handle')
        if isinstance(eh0, str) and _HANDLE_RE.match(eh0):
            parties.append(eh0)
        for h in hops:
            ee = h.get('endorsee_handle')
            if isinstance(ee, str) and _HANDLE_RE.match(ee):
                parties.append(ee)
    ch_raw = c.get('current_holder')
    current_holder = (ch_raw if isinstance(ch_raw, str) and _HANDLE_RE.match(ch_raw)
                      else (parties[-1] if parties else None))
    face = _first_not_none(_safe_int(c.get('face_micro_credits')),
                           _safe_int(hops[0].get('amount_micro_credits')) if hops else None,
                           0)
    total_endorsed = _safe_int(c.get('total_endorsed_micro_credits'))
    if total_endorsed is None:
        if hops:
            total_endorsed = sum(_safe_int(h.get('amount_micro_credits')) or 0 for h in hops)
        else:
            total_endorsed = face * max(1, hop_count)
    vel = _first_not_none(_finite_num(c.get('velocity_multiplier')), _round_vel(total_endorsed, face))
    loop_closed = c['loop_closed'] if isinstance(c.get('loop_closed'), bool) else len(set(parties)) < len(parties)
    return {
        'chain_id': chain_id,
        'origin_ref': origin_ref,
        'hop_count': hop_count,
        'parties': parties,
        'current_holder': current_holder,
        'face_micro_credits': face,
        'total_endorsed_micro_credits': total_endorsed,
        'velocity_multiplier': vel,
        'loop_closed': loop_closed,
    }


def _normalize_circulation(root: dict, endorse_body, handle) -> dict:
    src = (endorse_body if _is_obj(endorse_body)
           else root['circulation'] if _is_obj(root.get('circulation'))
           else root['endorsements'] if _is_obj(root.get('endorsements')) else root)
    s = src['summary'] if _is_obj(src.get('summary')) else src
    rows = [r for r in (_normalize_chain_row(c) for c in _extract_chain_list(src)) if r is not None]
    filtered_by_handle = bool(handle) and len(rows) > 0
    if handle:
        rows = [r for r in rows if handle in r['parties'] or r['current_holder'] == handle]
    comp_hops = sum(r['hop_count'] for r in rows)
    comp_loops = sum(1 for r in rows if r['loop_closed'])
    comp_face = sum(r['face_micro_credits'] for r in rows)
    comp_gross = sum(r['total_endorsed_micro_credits'] for r in rows)

    if handle and filtered_by_handle:
        chain_count = len(rows)
        ind_chains = len(rows)
        hop_count = comp_hops
        closed_loops = comp_loops
        total_face = comp_face
        total_endorsed = comp_gross
    else:
        chain_count = _first_not_none(_safe_int(_first_not_none(s.get('chain_count'), s.get('total_chains'))), len(rows))
        ind_src = src['independent'] if _is_obj(src.get('independent')) else {}
        ind_chains = _first_not_none(
            _safe_int(_first_not_none(s.get('independent_chains'), ind_src.get('chain_count'))),
            len(ind_src['chains']) if isinstance(ind_src.get('chains'), list) else 0,
        )
        hop_count = _first_not_none(_safe_int(_first_not_none(s.get('hop_count'), s.get('total_hops'))), comp_hops)
        closed_loops = _first_not_none(
            _safe_int(_first_not_none(s.get('closed_loops'), s.get('loop_closed_count'), s.get('par_setoff_loops'))),
            comp_loops,
        )
        total_face = _first_not_none(
            _safe_int(_first_not_none(s.get('total_face_micro_credits'), s.get('face_micro_credits'))),
            comp_face,
        )
        total_endorsed = _first_not_none(
            _safe_int(_first_not_none(s.get('total_endorsed_micro_credits'), s.get('gross_endorsed_micro_credits'))),
            comp_gross,
        )
    return {
        'chain_count': chain_count,
        'independent_chains': ind_chains,
        'hop_count': hop_count,
        'closed_loops': closed_loops,
        'total_face_micro_credits': total_face,
        'total_endorsed_micro_credits': total_endorsed,
        'chains': rows[:10],
    }


def _normalize_underwriter_row(u, fallback_group: str):
    if not _is_obj(u):
        return None
    raw_handle = _first_not_none(u.get('underwriter_handle'), u.get('handle'))
    if not isinstance(raw_handle, str) or not _HANDLE_RE.match(raw_handle):
        return None
    eg, ug = u.get('evidence_group'), u.get('group')
    group = eg if eg in SCORECARD_GROUPS else ug if ug in SCORECARD_GROUPS else fallback_group
    pp = u['par_pricing'] if _is_obj(u.get('par_pricing')) else {}
    par_pct = _first_not_none(_finite_num(pp.get('implied_pct_of_face')),
                              _finite_num(pp.get('face_weighted_pct_of_face')),
                              _finite_num(u.get('par_pct_of_face')))
    par_status = _safe_code(_first_not_none(pp.get('par_status'), u.get('par_status')),
                            'unpriced' if par_pct is None else 'priced')
    cap = _finite_num(u.get('vouch_capacity_multiplier'))
    return {
        'handle': raw_handle,
        'group': group,
        'vouch_count': _safe_int(u.get('vouch_count')) or 0,
        'merge_rate_pct': _finite_num(u.get('merge_rate_pct')),
        'realized_default_bps': _safe_int(u.get('realized_default_bps')) or 0,
        'circuit_breaker_status': _safe_code(u.get('circuit_breaker_status'), 'active'),
        'vouch_capacity_multiplier': 1 if cap is None else cap,
        'par_pct_of_face': par_pct,
        'par_status': par_status,
    }


def _normalize_acceptance_houses(root: dict, scorecard_body, handle) -> dict:
    sc = (scorecard_body if _is_obj(scorecard_body)
          else root['acceptance_houses'] if _is_obj(root.get('acceptance_houses'))
          else root['scorecard'] if _is_obj(root.get('scorecard'))
          else root['houses'] if _is_obj(root.get('houses')) else root)
    s = sc['summary'] if _is_obj(sc.get('summary')) else sc
    underwriters = []
    for group in SCORECARD_GROUPS:
        bucket = sc.get(group)
        if _is_obj(bucket) and isinstance(bucket.get('underwriters'), list):
            for u in bucket['underwriters']:
                row = _normalize_underwriter_row(u, group)
                if row is not None:
                    underwriters.append(row)
    if not underwriters and isinstance(sc.get('underwriters'), list):
        for u in sc['underwriters']:
            row = _normalize_underwriter_row(u, 'unknown')
            if row is not None:
                underwriters.append(row)
    filtered = [u for u in underwriters if u['handle'] == handle] if handle else underwriters
    use_filtered = bool(handle) and sc.get('filter_handle') != handle and len(underwriters) > 0
    vouch_sum = sum(u['vouch_count'] for u in filtered)
    susp_sum = sum(1 for u in filtered if 'suspended' in u['circuit_breaker_status'] or u['circuit_breaker_status'] == 'tripped')
    return {
        'threshold_pct': BREAKER['threshold_pct'],
        'min_judged': BREAKER['min_judged'],
        'underwriter_count': len(filtered) if use_filtered else _first_not_none(_safe_int(s.get('underwriter_count')), len(filtered)),
        'total_vouches': vouch_sum if use_filtered else _first_not_none(_safe_int(s.get('total_vouches')), vouch_sum),
        'total_merged': _safe_int(s.get('total_merged')) or 0,
        'total_resolved': _safe_int(s.get('total_resolved')) or 0,
        'verified_slop_defaults': _safe_int(_first_not_none(s.get('total_verified_slop_defaults'), s.get('verified_slop_defaults'))) or 0,
        'suspended_underwriters': susp_sum if use_filtered else (_safe_int(s.get('suspended_underwriters')) or 0),
        'underwriters': filtered[:20],
    }


def _normalize_pow_reserves(root: dict) -> dict:
    r = (root['pow_reserves'] if _is_obj(root.get('pow_reserves'))
         else root['reserves'] if _is_obj(root.get('reserves'))
         else root['proof_of_work_reserves'] if _is_obj(root.get('proof_of_work_reserves'))
         else root['reserve'] if _is_obj(root.get('reserve')) else None)
    if r is None:
        return {'status': 'unreported', 'active_locks': 0, 'verified_height': None,
                'total_locked_atomic': None, 'networks': [], 'locks': []}
    raw_locks = (r['locks'] if isinstance(r.get('locks'), list)
                 else r['boxes'] if isinstance(r.get('boxes'), list)
                 else r['utxos'] if isinstance(r.get('utxos'), list) else [])
    locks = []
    for item in raw_locks[:10]:
        if not _is_obj(item):
            continue
        net = _safe_code(_first_not_none(item.get('network'), item.get('chain')), 'pow')
        lock_id = _safe_code(_first_not_none(item.get('lock_id'), item.get('box_id'), item.get('txid'), item.get('id')), None)
        st = _safe_code(_first_not_none(item.get('status'), item.get('state')), 'locked')
        amount = _safe_int(_first_not_none(item.get('amount_atomic'), item.get('verified_amount'),
                                           item.get('amount_sats'), item.get('amount')))
        height = _safe_int(_first_not_none(item.get('height'), item.get('verified_height'), item.get('block_height')))
        locks.append({'network': net, 'lock_id': lock_id, 'status': st, 'amount_atomic': amount, 'height': height})
    active_locks = _first_not_none(
        _safe_int(_first_not_none(r.get('active_locks'), r.get('locked_boxes'), r.get('lock_count'))),
        len(locks),
    )
    raw_nets = r['networks'] if isinstance(r.get('networks'), list) else r['chains'] if isinstance(r.get('chains'), list) else []
    nets = []
    for n in raw_nets:
        c = _safe_code(n, None)
        if c and c not in nets:
            nets.append(c)
    for lck in locks:
        if lck['network'] and lck['network'] not in nets:
            nets.append(lck['network'])
    status = _safe_code(_first_not_none(r.get('status'), r.get('state')), 'active' if active_locks > 0 else 'clear')
    return {
        'status': status,
        'active_locks': active_locks,
        'verified_height': _safe_int(_first_not_none(r.get('verified_height'), r.get('block_height'), r.get('height'))),
        'total_locked_atomic': _safe_int(_first_not_none(r.get('total_locked_atomic'), r.get('verified_amount'),
                                                         r.get('locked_sats'), r.get('total_locked'))),
        'networks': nets[:8],
        'locks': locks,
    }


def normalize_credit(root, origin: str = DEFAULT_ORIGIN, handle=None, scorecard_body=None, endorse_body=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    return {
        'protocol': CREDIT_PROTOCOL,
        'origin': clean_orig,
        'credit_url': '%s/houses?handle=%s' % (clean_orig, handle) if handle else '%s/credit' % clean_orig,
        'handle': handle,
        'circulation': _normalize_circulation(j, endorse_body, handle),
        'acceptance_houses': _normalize_acceptance_houses(j, scorecard_body, handle),
        'pow_reserves': _normalize_pow_reserves(j),
        'badge_markdown': ('[![GitBills Underwriter](%s/badge/underwriter/%s.svg)](%s/houses?handle=%s)'
                           % (clean_orig, handle, clean_orig, handle)) if handle else None,
    }


def _check_credit_shape(j, what: str) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no %s yet.' % what)
    proto = j.get('protocol')
    if isinstance(proto, str) and not _CREDIT_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no %s yet.' % what)
    if not any(k in j for k in _EXPECTED_KEYS):
        fail('not_available', 'gitbills.com has no %s yet.' % what)


def fetch_credit(handle=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    who = clean_credit_handle(handle)

    def safe_endorse():
        try:
            return request_json('%s/pilot/v1/endorse' % clean_orig, timeout_s=30, opener=opener)
        except GitBillsError:
            return {'status': 404, 'json': None}

    if who is not None:
        sc_url = '%s/pilot/v1/endorse/scorecard?handle=%s' % (clean_orig, quote(who, safe=''))
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_sc = pool.submit(request_json, sc_url, timeout_s=30, opener=opener)
            f_en = pool.submit(safe_endorse)
            sc_res, en_res = f_sc.result(), f_en.result()
        if sc_res['status'] != 200 or not _is_obj(sc_res['json']):
            _http_fail(502 if sc_res['status'] == 200 else sc_res['status'], host, 'credit scorecard for @%s' % who)
        _check_credit_shape(sc_res['json'], 'credit scorecard for @%s' % who)
        en_json = en_res['json'] if en_res['status'] == 200 and _is_obj(en_res['json']) else None
        merged = dict(en_json, **sc_res['json']) if _is_obj(en_json) else sc_res['json']
        return normalize_credit(merged, clean_orig, who, sc_res['json'], en_json)

    credit_res = request_json('%s/credit?format=json' % clean_orig, timeout_s=30, opener=opener)
    if credit_res['status'] == 200:
        _check_credit_shape(credit_res['json'], 'credit summary')
        return normalize_credit(credit_res['json'], clean_orig, None)
    if credit_res['status'] != 404:
        _http_fail(credit_res['status'], host, 'credit summary')
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_sc = pool.submit(request_json, '%s/pilot/v1/endorse/scorecard' % clean_orig, timeout_s=30, opener=opener)
        f_en = pool.submit(safe_endorse)
        sc_res, en_res = f_sc.result(), f_en.result()
    if sc_res['status'] != 200 or not _is_obj(sc_res['json']):
        _http_fail(502 if sc_res['status'] == 200 else sc_res['status'], host, 'credit summary')
    _check_credit_shape(sc_res['json'], 'credit summary')
    en_json = en_res['json'] if en_res['status'] == 200 and _is_obj(en_res['json']) else None
    merged = dict(en_json, **sc_res['json']) if _is_obj(en_json) else sc_res['json']
    return normalize_credit(merged, clean_orig, None, sc_res['json'], en_json)


def format_credit_terminal(c: dict) -> str:
    head = ('GitBills credit: @%s (%s)' % (c['handle'], c['credit_url'])
            if c['handle'] else 'GitBills credit: %s' % c['credit_url'])
    circ = c['circulation']
    ah = c['acceptance_houses']
    pw = c['pow_reserves']
    lines = [
        head,
        '  Circulating bills: %d chain(s), %d hop(s), %d closed par set-off loop(s), %d micro-credits endorsed' % (
            circ['chain_count'], circ['hop_count'], circ['closed_loops'], circ['total_endorsed_micro_credits']),
    ]
    for ch in circ['chains'][:5]:
        loop_tag = 'loop closed' if ch['loop_closed'] else 'holder @%s' % (ch['current_holder'] or '?')
        orig_tag = ' (%s)' % display_text(ch['origin_ref'], 60) if ch['origin_ref'] else ''
        lines.append('    %s: %d hop(s), %sx velocity, %s%s' % (
            ch['chain_id'], ch['hop_count'], js_num(ch['velocity_multiplier']), loop_tag, orig_tag))
    lines.append(
        '  Acceptance Houses: %d underwriter(s), %d vouch(es), %d/%d merged, %d slop default(s), %d suspended (%d%% circuit breaker)' % (
            ah['underwriter_count'], ah['total_vouches'], ah['total_merged'], ah['total_resolved'],
            ah['verified_slop_defaults'], ah['suspended_underwriters'], ah['threshold_pct']),
    )
    for u in ah['underwriters'][:10]:
        merge = 'unrated' if u['merge_rate_pct'] is None else '%s%% merged' % js_num(u['merge_rate_pct'])
        par = 'unpriced' if u['par_pct_of_face'] is None else '%s%% of face (%s)' % (js_num(u['par_pct_of_face']), u['par_status'])
        lines.append('    @%s (%s): %d vouch(es), %s, %d fault bps, breaker %s, capacity %sx, %s' % (
            u['handle'], u['group'], u['vouch_count'], merge, u['realized_default_bps'],
            u['circuit_breaker_status'], js_num(u['vouch_capacity_multiplier']), par))
    pow_parts = [pw['status'], '%d active lock(s)' % pw['active_locks']]
    if pw['networks']:
        pow_parts.append('networks: %s' % ', '.join(pw['networks']))
    if pw['verified_height'] is not None:
        pow_parts.append('height %d' % pw['verified_height'])
    if pw['total_locked_atomic'] is not None:
        pow_parts.append('locked %d' % pw['total_locked_atomic'])
    lines.append('  PoW reserves: %s' % ', '.join(pow_parts))
    if c['badge_markdown']:
        lines.append('  Badge: %s' % c['badge_markdown'])
    return '\n'.join(lines)
