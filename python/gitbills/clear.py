"""Deterministic multilateral graph cycle-canceling par set-off engine (gitbills-clearing-batch/1, src/clear.js):
bilateral 2-cycle netting, bounded canonical DFS elementary 3..8-cycle cancellation, net-equity conservation,
and offline deterministic verification.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import request_json
from .text import ascii_json, display_text, fail, js_trim, sha256_hex

CLEARING_BATCH_PROTOCOL = 'gitbills-clearing-batch/1'
OBLIGATION_KINDS = ('issue_bill', 'scout_bill', 'endorsement')
MAX_CLEARING_OBLIGATIONS = 4096
MAX_MULTILATERAL_CYCLES = 256
MAX_DFS_EXPANSIONS = 50_000

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_OB_ID_RE = re.compile(r'^[\x20-\x7e]{1,80}\Z', re.ASCII)
_REF_RE = re.compile(r'^[\x20-\x7e]{1,120}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_CLEAR_PROTO_RE = re.compile(r'(?:clear|batch|pilot|gitbills)', re.I)
_MAX_AMOUNT_UNITS = 1_000_000_000_000
_SAFE_INT_MAX = 9007199254740991


def _is_obj(v) -> bool:
    return isinstance(v, dict)


def _is_safe_int(v, minimum: int = 0, maximum: int = _SAFE_INT_MAX) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and minimum <= v <= maximum


def _validate_obligation(ob, seen_ids: set) -> dict:
    if not _is_obj(ob):
        fail('invalid_field', 'each obligation must be an object')
    oid = ob.get('obligation_id')
    if not isinstance(oid, str) or not _OB_ID_RE.match(oid) or js_trim(oid) == '':
        fail('invalid_field', 'obligation_id must be 1 to 80 printable ASCII characters')
    if oid in seen_ids:
        fail('invalid_field', 'duplicate obligation_id %s' % display_text(oid, 40))
    seen_ids.add(oid)
    kind = ob.get('kind')
    if kind not in OBLIGATION_KINDS:
        fail('invalid_field', 'kind must be one of %s' % ', '.join(OBLIGATION_KINDS))
    debtor = ob.get('debtor_handle')
    if not isinstance(debtor, str) or not _HANDLE_RE.match(debtor):
        fail('invalid_field', 'invalid debtor_handle')
    creditor = ob.get('creditor_handle')
    if not isinstance(creditor, str) or not _HANDLE_RE.match(creditor):
        fail('invalid_field', 'invalid creditor_handle')
    if debtor == creditor:
        fail('invalid_field', 'debtor_handle and creditor_handle must differ')
    amount = ob.get('amount_units')
    if not _is_safe_int(amount, 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000')
    ref = ob.get('ref')
    if not isinstance(ref, str) or not _REF_RE.match(ref) or js_trim(ref) == '':
        fail('invalid_field', 'ref must be 1 to 120 printable ASCII characters')
    return {
        'obligation_id': oid,
        'kind': kind,
        'debtor_handle': debtor,
        'creditor_handle': creditor,
        'amount_units': amount,
        'ref': ref,
    }


def clearing_batch_digest(network: str, obligations: list, cycles: list, residuals: list) -> str:
    canonical_obligations = [{
        'obligation_id': o['obligation_id'],
        'kind': o['kind'],
        'debtor_handle': o['debtor_handle'],
        'creditor_handle': o['creditor_handle'],
        'amount_units': o['amount_units'],
        'ref': o['ref'],
    } for o in obligations]
    canonical_cycles = [{
        'cycle_index': c['cycle_index'],
        'length': c['length'],
        'participants': list(c['participants']),
        'bottleneck_units': c['bottleneck_units'],
        'gross_extinguished_units': c['gross_extinguished_units'],
    } for c in cycles]
    canonical_residuals = [{
        'debtor_handle': r['debtor_handle'],
        'creditor_handle': r['creditor_handle'],
        'amount_units': r['amount_units'],
    } for r in residuals]
    payload = {
        'protocol': CLEARING_BATCH_PROTOCOL,
        'network': network,
        'obligations': canonical_obligations,
        'cycles': canonical_cycles,
        'residuals': canonical_residuals,
    }
    return sha256_hex(ascii_json(payload, 0))


def solve_multilateral_clearing(obligations, options=None, *, network: str = 'valun-testnet-1') -> dict:
    net = options.get('network', network) if _is_obj(options) else network
    if net is None:
        net = 'valun-testnet-1'
    if not isinstance(net, str) or not _NET_RE.match(net):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    if not isinstance(obligations, list) or len(obligations) > MAX_CLEARING_OBLIGATIONS:
        fail('invalid_field', 'obligations must be an array of 0 to %d obligation objects' % MAX_CLEARING_OBLIGATIONS)
    seen_ids: set = set()
    canonical_obligations = [_validate_obligation(ob, seen_ids) for ob in obligations]
    canonical_obligations.sort(key=lambda o: (o['obligation_id'], o['debtor_handle'], o['creditor_handle']))

    handle_set = set()
    gross_obligations_units = 0
    for ob in canonical_obligations:
        handle_set.add(ob['debtor_handle'])
        handle_set.add(ob['creditor_handle'])
        gross_obligations_units += ob['amount_units']
    handles = sorted(handle_set)
    h_count = len(handles)
    idx_of = {h: i for i, h in enumerate(handles)}
    edge = [[0] * h_count for _ in range(h_count)]
    for ob in canonical_obligations:
        edge[idx_of[ob['debtor_handle']]][idx_of[ob['creditor_handle']]] += ob['amount_units']

    cycles = []
    # Step A: Bilateral 2-Cycle Netting
    for i in range(h_count):
        for j in range(i + 1, h_count):
            if edge[i][j] > 0 and edge[j][i] > 0:
                d = edge[i][j] if edge[i][j] < edge[j][i] else edge[j][i]
                edge[i][j] -= d
                edge[j][i] -= d
                u, v = handles[i], handles[j]
                cycles.append({
                    'cycle_index': len(cycles) + 1,
                    'length': 2,
                    'participants': [u, v, u],
                    'bottleneck_units': d,
                    'gross_extinguished_units': d * 2,
                })

    # Step B: Multilateral Elementary Cycle Cancellation (lengths 3..8, max 256 iterations)
    inf_bn = _SAFE_INT_MAX * 8
    for _ in range(MAX_MULTILATERAL_CYCLES):
        adj = [[v for v in range(h_count) if edge[u][v] > 0] for u in range(h_count)]
        expansions = 0
        best = None
        in_path = [False] * h_count
        path_idx = [0]

        def dfs(s: int, u: int, depth: int, bottleneck: int) -> None:
            nonlocal expansions, best
            if expansions >= MAX_DFS_EXPANSIONS:
                return
            expansions += 1
            for w in adj[u]:
                if w == s:
                    if depth >= 3:
                        cand_bn = bottleneck if bottleneck < edge[u][s] else edge[u][s]
                        k = depth
                        cand_gross = cand_bn * k
                        cand_participants = [handles[idx] for idx in path_idx] + [handles[s]]
                        cand_key = '>'.join(cand_participants)
                        if (
                            best is None
                            or cand_gross > best['gross']
                            or (cand_gross == best['gross'] and (
                                k < best['length']
                                or (k == best['length'] and cand_key < best['key'])
                            ))
                        ):
                            best = {
                                'gross': cand_gross,
                                'length': k,
                                'key': cand_key,
                                'path_idx': list(path_idx) + [s],
                                'participants': cand_participants,
                                'bottleneck': cand_bn,
                            }
                elif w > s and depth < 8 and not in_path[w]:
                    if expansions >= MAX_DFS_EXPANSIONS:
                        break
                    in_path[w] = True
                    path_idx.append(w)
                    next_bn = bottleneck if bottleneck < edge[u][w] else edge[u][w]
                    dfs(s, w, depth + 1, next_bn)
                    path_idx.pop()
                    in_path[w] = False

        for s in range(h_count):
            if expansions >= MAX_DFS_EXPANSIONS:
                break
            if not adj[s]:
                continue
            in_path[s] = True
            path_idx[0] = s
            dfs(s, s, 1, inf_bn)
            in_path[s] = False

        if best is None:
            break
        for m in range(best['length']):
            edge[best['path_idx'][m]][best['path_idx'][m + 1]] -= best['bottleneck']
        cycles.append({
            'cycle_index': len(cycles) + 1,
            'length': best['length'],
            'participants': best['participants'],
            'bottleneck_units': best['bottleneck'],
            'gross_extinguished_units': best['gross'],
        })

    # Step C: Residuals, Metrics & batch_sha256
    residuals = []
    for i in range(h_count):
        for j in range(h_count):
            if edge[i][j] > 0:
                residuals.append({
                    'debtor_handle': handles[i],
                    'creditor_handle': handles[j],
                    'amount_units': edge[i][j],
                })

    bilateral_extinguished_units = sum(c['gross_extinguished_units'] for c in cycles if c['length'] == 2)
    multilateral_cycle_extinguished_units = sum(c['gross_extinguished_units'] for c in cycles if c['length'] >= 3)
    total_extinguished_units = bilateral_extinguished_units + multilateral_cycle_extinguished_units
    net_residual_units = gross_obligations_units - total_extinguished_units
    clearing_efficiency_bps = (
        0 if gross_obligations_units == 0
        else (total_extinguished_units * 10000 + gross_obligations_units // 2) // gross_obligations_units
    )

    batch_sha256 = clearing_batch_digest(net, canonical_obligations, cycles, residuals)
    return {
        'protocol': CLEARING_BATCH_PROTOCOL,
        'network': net,
        'obligation_count': len(canonical_obligations),
        'participant_count': h_count,
        'cycle_count': len(cycles),
        'residual_count': len(residuals),
        'gross_obligations_units': gross_obligations_units,
        'bilateral_extinguished_units': bilateral_extinguished_units,
        'multilateral_cycle_extinguished_units': multilateral_cycle_extinguished_units,
        'total_extinguished_units': total_extinguished_units,
        'net_residual_units': net_residual_units,
        'clearing_efficiency_bps': clearing_efficiency_bps,
        'obligations': canonical_obligations,
        'cycles': cycles,
        'residuals': residuals,
        'batch_sha256': batch_sha256,
    }


def verify_clearing_batch(inp) -> dict:
    b = inp['batch'] if _is_obj(inp) and 'obligations' not in inp and _is_obj(inp.get('batch')) else inp
    if not _is_obj(b):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_batch'}
    if b.get('protocol') != CLEARING_BATCH_PROTOCOL:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(b.get('network'), str) or not _NET_RE.match(b['network']):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(b.get('obligations'), list) or len(b['obligations']) > MAX_CLEARING_OBLIGATIONS:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_obligations'}
    if not isinstance(b.get('cycles'), list):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_cycles'}
    if not isinstance(b.get('residuals'), list):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_residuals'}

    try:
        seen_ids: set = set()
        input_obligations = [_validate_obligation(ob, seen_ids) for ob in b['obligations']]
    except Exception:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_obligations'}

    net_before: dict[str, int] = {}
    for ob in input_obligations:
        net_before[ob['debtor_handle']] = net_before.get(ob['debtor_handle'], 0) - ob['amount_units']
        net_before[ob['creditor_handle']] = net_before.get(ob['creditor_handle'], 0) + ob['amount_units']

    net_after: dict[str, int] = {}
    input_residuals = []
    for r in b['residuals']:
        if (not _is_obj(r)
                or not isinstance(r.get('debtor_handle'), str) or not _HANDLE_RE.match(r['debtor_handle'])
                or not isinstance(r.get('creditor_handle'), str) or not _HANDLE_RE.match(r['creditor_handle'])
                or r['debtor_handle'] == r['creditor_handle']
                or not _is_safe_int(r.get('amount_units'), 1)):
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_residuals'}
        net_after[r['debtor_handle']] = net_after.get(r['debtor_handle'], 0) - r['amount_units']
        net_after[r['creditor_handle']] = net_after.get(r['creditor_handle'], 0) + r['amount_units']
        input_residuals.append({
            'debtor_handle': r['debtor_handle'],
            'creditor_handle': r['creditor_handle'],
            'amount_units': r['amount_units'],
        })

    for h in set(net_before) | set(net_after):
        if net_before.get(h, 0) != net_after.get(h, 0):
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'net_equity_mismatch'}

    expected = solve_multilateral_clearing(input_obligations, network=b['network'])
    if ascii_json(input_obligations, 0) != ascii_json(expected['obligations'], 0):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'obligations_order_mismatch'}

    input_cycles = []
    for c in b['cycles']:
        if (not _is_obj(c)
                or not _is_safe_int(c.get('cycle_index'), 1)
                or not _is_safe_int(c.get('length'), 2)
                or not isinstance(c.get('participants'), list)
                or not _is_safe_int(c.get('bottleneck_units'), 1)
                or not _is_safe_int(c.get('gross_extinguished_units'), 1)):
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_cycles'}
        input_cycles.append({
            'cycle_index': c['cycle_index'],
            'length': c['length'],
            'participants': list(c['participants']),
            'bottleneck_units': c['bottleneck_units'],
            'gross_extinguished_units': c['gross_extinguished_units'],
        })

    if ascii_json(input_cycles, 0) != ascii_json(expected['cycles'], 0):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'cycles_mismatch'}
    if ascii_json(input_residuals, 0) != ascii_json(expected['residuals'], 0):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'residuals_mismatch'}

    for metric in (
        'gross_obligations_units',
        'bilateral_extinguished_units',
        'multilateral_cycle_extinguished_units',
        'total_extinguished_units',
        'net_residual_units',
        'clearing_efficiency_bps',
    ):
        if not _is_safe_int(b.get(metric), 0) or b.get(metric) != expected[metric]:
            return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'metrics_mismatch'}

    for opt_count in ('obligation_count', 'participant_count', 'cycle_count', 'residual_count'):
        if opt_count in b and b[opt_count] is not None:
            if not _is_safe_int(b[opt_count], 0) or b[opt_count] != expected[opt_count]:
                return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'metrics_mismatch'}

    if not isinstance(b.get('batch_sha256'), str) or not _HEX64_RE.match(b['batch_sha256']):
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'invalid_batch_sha256'}
    if b['batch_sha256'] != expected['batch_sha256']:
        return {'protocol': CLEARING_BATCH_PROTOCOL, 'ok': False, 'reason': 'batch_sha256_mismatch'}

    return {
        'protocol': CLEARING_BATCH_PROTOCOL,
        'ok': True,
        'network': expected['network'],
        'batch_sha256': expected['batch_sha256'],
        'obligation_count': expected['obligation_count'],
        'participant_count': expected['participant_count'],
        'cycle_count': expected['cycle_count'],
        'residual_count': expected['residual_count'],
        'gross_obligations_units': expected['gross_obligations_units'],
        'bilateral_extinguished_units': expected['bilateral_extinguished_units'],
        'multilateral_cycle_extinguished_units': expected['multilateral_cycle_extinguished_units'],
        'total_extinguished_units': expected['total_extinguished_units'],
        'net_residual_units': expected['net_residual_units'],
        'clearing_efficiency_bps': expected['clearing_efficiency_bps'],
        'net_equity_conserved': True,
    }


def _http_fail(status: int, host: str, what: str) -> None:
    if status == 404:
        fail('not_found', '%s was not found on %s.' % (what, host))
    if status in (403, 429):
        fail('rate_limited', '%s refused the request (HTTP %d): rate limited or forbidden; retry shortly.' % (host, status))
    fail('http_error', '%s answered HTTP %d for %s.' % (host, status, what))


def _check_clearing_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no clearing batch yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _CLEAR_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no clearing batch yet.')
    if not _is_obj(j.get('batch')) and not isinstance(j.get('obligations'), list) and not isinstance(j.get('cycles'), list):
        fail('not_available', 'gitbills.com has no clearing batch yet.')


def normalize_clearing(root, origin: str = DEFAULT_ORIGIN) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    src = j['batch'] if _is_obj(j.get('batch')) else j
    if src.get('protocol') == CLEARING_BATCH_PROTOCOL and isinstance(src.get('obligations'), list):
        v_res = verify_clearing_batch(src)
        if v_res['ok']:
            solved = solve_multilateral_clearing(src['obligations'], network=src['network'])
            out = dict(solved)
            out['origin'] = clean_orig
            out['verified'] = True
            return out
        return {
            'protocol': CLEARING_BATCH_PROTOCOL,
            'origin': clean_orig,
            'verified': False,
            'verify_reason': v_res['reason'],
            'network': src['network'] if isinstance(src.get('network'), str) and _NET_RE.match(src['network']) else 'valun-testnet-1',
            'batch_sha256': src['batch_sha256'] if isinstance(src.get('batch_sha256'), str) and _HEX64_RE.match(src['batch_sha256']) else None,
            'obligations': src['obligations'][:100] if isinstance(src.get('obligations'), list) else [],
            'cycles': src['cycles'][:100] if isinstance(src.get('cycles'), list) else [],
            'residuals': src['residuals'][:100] if isinstance(src.get('residuals'), list) else [],
        }
    net = src['network'] if isinstance(src.get('network'), str) and _NET_RE.match(src['network']) else 'valun-testnet-1'
    obs = src['obligations'] if isinstance(src.get('obligations'), list) else []
    solved = solve_multilateral_clearing(obs, network=net)
    out = dict(solved)
    out['origin'] = clean_orig
    out['verified'] = True
    return out


def fetch_clearing(origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    res = request_json('%s/pilot/v1/gitbills/clearing' % clean_orig, timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills clearing status')
    _check_clearing_shape(res['json'])
    return normalize_clearing(res['json'], clean_orig)


def format_clearing_batch_terminal(batch: dict) -> str:
    if batch.get('verified') is False:
        return 'GitBills clearing (%s): unverified server batch (%s)' % (
            CLEARING_BATCH_PROTOCOL, display_text(batch.get('verify_reason') or 'invalid', 60))
    pct = '%.2f' % (batch['clearing_efficiency_bps'] / 100.0)
    src_note = (' from %s' % batch['origin']) if batch.get('origin') else ' (offline)'
    lines = [
        'GitBills multilateral clearing (%s)%s: %d obligation(s), %d cycle(s), %s%% extinguished (%d bps)' % (
            batch['protocol'], src_note, batch['obligation_count'], batch['cycle_count'],
            pct, batch['clearing_efficiency_bps']),
        '  Gross:        %d units (%d participant(s))' % (batch['gross_obligations_units'], batch['participant_count']),
        '  Extinguished: %d units (bilateral: %d, multilateral: %d)' % (
            batch['total_extinguished_units'], batch['bilateral_extinguished_units'],
            batch['multilateral_cycle_extinguished_units']),
        '  Residual:     %d units across %d net edge(s)' % (batch['net_residual_units'], batch['residual_count']),
        '  Batch SHA256: %s' % batch['batch_sha256'],
    ]
    for c in batch['cycles'][:10]:
        route = ' -> '.join('@' + h for h in c['participants'])
        lines.append('  Cycle #%d (%d-hop): %s | bottleneck %d (%d extinguished)' % (
            c['cycle_index'], c['length'], route, c['bottleneck_units'], c['gross_extinguished_units']))
    for r in batch['residuals'][:10]:
        lines.append('  Residual: @%s -> @%s: %d units' % (
            r['debtor_handle'], r['creditor_handle'], r['amount_units']))
    return '\n'.join(lines)


def format_clearing_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills clearing batch verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    pct = '%.2f' % (res['clearing_efficiency_bps'] / 100.0)
    return '\n'.join([
        'GitBills clearing batch verification: valid (%s)' % res['protocol'],
        '  Batch SHA256: %s' % res['batch_sha256'],
        '  Summary:      %d obligation(s), %d cycle(s), %d residual(s)' % (
            res['obligation_count'], res['cycle_count'], res['residual_count']),
        '  Extinguished: %d / %d units (%s%%, %d bps)' % (
            res['total_extinguished_units'], res['gross_obligations_units'], pct, res['clearing_efficiency_bps']),
        '  Net equity:   conserved across %d participant(s)' % res['participant_count'],
    ])
