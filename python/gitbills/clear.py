"""Deterministic multilateral graph cycle-canceling par set-off engine (gitbills-clearing-batch/1, src/clear.js)
and atomic residual HTLC net-settlement (gitbills-residual-settle/1):
bilateral 2-cycle netting, bounded canonical DFS elementary 3..8-cycle cancellation, net-equity conservation,
Schnorr-signed residual preimage settlement, and offline deterministic verification.
"""
from __future__ import annotations

import datetime
import json
import math
import re
import secrets
import time
from urllib.parse import quote, urlsplit

from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import request_json
from .schnorr import derive_public_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import ascii_json, display_text, fail, js_num, js_trim, sha256_hex

CLEARING_BATCH_PROTOCOL = 'gitbills-clearing-batch/1'
RESIDUAL_SETTLE_PROTOCOL = 'gitbills-residual-settle/1'
CLEARING_TICK_PROTOCOL = 'gitbills-clearing-tick/1'
PAR_SCORECARD_PROTOCOL = 'gitbills-par-scorecard/1'
RESIDUAL_ID_RE = re.compile(r'^gbr_[0-9a-f]{16}\Z', re.ASCII)
OBLIGATION_KINDS = ('issue_bill', 'scout_bill', 'endorsement', 'verify_request', 'peer_review')
MAX_CLEARING_OBLIGATIONS = 4096
MAX_MULTILATERAL_CYCLES = 256
MAX_DFS_EXPANSIONS = 50_000

_NET_RE = re.compile(r'^[A-Za-z0-9._-]{2,48}\Z', re.ASCII)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_OB_ID_RE = re.compile(r'^[\x20-\x7e]{1,80}\Z', re.ASCII)
_REF_RE = re.compile(r'^[\x20-\x7e]{1,120}\Z', re.ASCII)
_HEX64_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_CLEAR_PROTO_RE = re.compile(r'(?:clear|batch|residual|tick|par|scorecard|pilot|gitbills)', re.I)
_SAFE_STATUS_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,48}\Z', re.ASCII)
_SAFE_URL_CHARS_RE = re.compile(r'^[\x21-\x7e]{1,256}\Z', re.ASCII)
_MAX_AMOUNT_UNITS = 1_000_000_000_000
_SAFE_INT_MAX = 9007199254740991
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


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


def create_residual_id() -> str:
    return 'gbr_' + secrets.token_hex(8)


def residual_settle_statement(rec) -> str:
    if not _is_obj(rec):
        fail('invalid_field', 'invalid residual settlement')
    if not isinstance(rec.get('network'), str) or not _NET_RE.match(rec['network']):
        fail('invalid_field', 'invalid network')
    if not isinstance(rec.get('residual_id'), str) or not RESIDUAL_ID_RE.match(rec['residual_id']):
        fail('invalid_field', 'invalid residual_id')
    if not isinstance(rec.get('batch_sha256'), str) or not _HEX64_RE.match(rec['batch_sha256']):
        fail('invalid_field', 'invalid batch_sha256')
    if not isinstance(rec.get('debtor_handle'), str) or not _HANDLE_RE.match(rec['debtor_handle']):
        fail('invalid_field', 'invalid debtor_handle')
    if not isinstance(rec.get('payer_handle'), str) or not _HANDLE_RE.match(rec['payer_handle']):
        fail('invalid_field', 'invalid payer_handle')
    if not isinstance(rec.get('payer_pubkey'), str) or not _PUBKEY_RE.match(rec['payer_pubkey']):
        fail('invalid_field', 'invalid payer_pubkey')
    if not isinstance(rec.get('creditor_handle'), str) or not _HANDLE_RE.match(rec['creditor_handle']):
        fail('invalid_field', 'invalid creditor_handle')
    if rec['debtor_handle'] == rec['creditor_handle']:
        fail('invalid_field', 'debtor_handle and creditor_handle must differ')
    if rec['payer_handle'] == rec['creditor_handle']:
        fail('invalid_field', 'payer_handle and creditor_handle must differ')
    if not _is_safe_int(rec.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'invalid amount_units')
    if not isinstance(rec.get('payment_hash'), str) or not _HEX64_RE.match(rec['payment_hash']):
        fail('invalid_field', 'invalid payment_hash')
    if not isinstance(rec.get('preimage'), str) or not _HEX64_RE.match(rec['preimage']):
        fail('invalid_field', 'invalid preimage')
    if sha256_hex(bytes.fromhex(rec['preimage'])) != rec['payment_hash']:
        fail('invalid_field', 'preimage SHA-256 does not match payment_hash')
    if not _is_valid_iso_utc(rec.get('settled_at')):
        fail('invalid_field', 'invalid settled_at')
    return '|'.join([
        RESIDUAL_SETTLE_PROTOCOL,
        rec['network'],
        rec['residual_id'],
        rec['batch_sha256'],
        rec['debtor_handle'],
        rec['payer_handle'],
        rec['payer_pubkey'],
        rec['creditor_handle'],
        str(rec['amount_units']),
        rec['payment_hash'],
        rec['preimage'],
        rec['settled_at'],
    ])


def create_residual_settlement(fields: dict, secret_key=None, sign_options=None, *, deterministic: bool = False) -> dict:
    if not _is_obj(fields):
        fail('invalid_field', 'createResidualSettlement requires a fields object')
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
    payer_pubkey = derive_public_key(sk)
    if fields.get('payer_pubkey') is not None and fields.get('payer_pubkey') != payer_pubkey:
        fail('invalid_field', 'payer_pubkey does not match secret_key')
    network = _first_not_none(
        fields.get('network'),
        id_rec.get('network') if _is_obj(id_rec) and id_rec.get('network') else None,
        'valun-testnet-1',
    )
    if not isinstance(network, str) or not _NET_RE.match(network):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    residual_id = _first_not_none(fields.get('residual_id'), fields.get('residualId'), create_residual_id())
    if not isinstance(residual_id, str) or not RESIDUAL_ID_RE.match(residual_id):
        fail('invalid_field', 'residual_id must match gbr_<16 lowercase hex>')
    batch_sha256 = _first_not_none(fields.get('batch_sha256'), fields.get('batchSha256'))
    if not isinstance(batch_sha256, str) or not _HEX64_RE.match(batch_sha256):
        fail('invalid_field', 'batch_sha256 must be 64 lowercase hex characters')
    debtor_handle = _first_not_none(fields.get('debtor_handle'), fields.get('debtorHandle'), fields.get('debtor'))
    if not isinstance(debtor_handle, str) or not _HANDLE_RE.match(debtor_handle):
        fail('invalid_field', 'debtor_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    creditor_handle = _first_not_none(fields.get('creditor_handle'), fields.get('creditorHandle'), fields.get('creditor'))
    if not isinstance(creditor_handle, str) or not _HANDLE_RE.match(creditor_handle):
        fail('invalid_field', 'creditor_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    payer_handle = _first_not_none(
        fields.get('payer_handle'),
        fields.get('payerHandle'),
        fields.get('payer'),
        id_rec.get('handle') if _is_obj(id_rec) else None,
        fields.get('handle'),
        debtor_handle,
    )
    if not isinstance(payer_handle, str) or not _HANDLE_RE.match(payer_handle):
        fail('invalid_field', 'payer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    if debtor_handle == creditor_handle:
        fail('invalid_field', 'debtor_handle and creditor_handle must differ')
    if payer_handle == creditor_handle:
        fail('invalid_field', 'payer_handle and creditor_handle must differ')
    amount_units = _first_not_none(fields.get('amount_units'), fields.get('amountUnits'), fields.get('amount'))
    if not _is_safe_int(amount_units, 1, _MAX_AMOUNT_UNITS):
        fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000')
    preimage = fields.get('preimage')
    if not isinstance(preimage, str) or not _HEX64_RE.match(preimage):
        fail('invalid_field', 'preimage must be 64 lowercase hex characters')
    computed_hash = sha256_hex(bytes.fromhex(preimage))
    raw_pay_hash = _first_not_none(fields.get('payment_hash'), fields.get('paymentHash'))
    payment_hash = computed_hash
    if raw_pay_hash is not None:
        if not isinstance(raw_pay_hash, str) or not _HEX64_RE.match(raw_pay_hash):
            fail('invalid_field', 'payment_hash must be 64 lowercase hex characters')
        if raw_pay_hash != computed_hash:
            fail('invalid_field', 'preimage SHA-256 does not match payment_hash')
        payment_hash = raw_pay_hash
    settled_at = _first_not_none(fields.get('settled_at'), fields.get('settledAt'), _now_iso_utc())
    if not _is_valid_iso_utc(settled_at):
        fail('invalid_field', 'invalid settled_at')
    draft = {
        'protocol': RESIDUAL_SETTLE_PROTOCOL,
        'network': network,
        'residual_id': residual_id,
        'batch_sha256': batch_sha256,
        'debtor_handle': debtor_handle,
        'payer_handle': payer_handle,
        'payer_pubkey': payer_pubkey,
        'creditor_handle': creditor_handle,
        'amount_units': amount_units,
        'payment_hash': payment_hash,
        'preimage': preimage,
        'settled_at': settled_at,
    }
    stmt = residual_settle_statement(draft)
    out = dict(draft)
    out['signature'] = schnorr_sign(stmt, sk, deterministic=det)
    return out


sign_residual_settlement = create_residual_settlement


def verify_residual_settlement(inp) -> dict:
    raw = inp
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_residual_settlement'}
    r = raw['settlement'] if _is_obj(raw) and 'signature' not in raw and _is_obj(raw.get('settlement')) else raw
    if not _is_obj(r):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_residual_settlement'}
    if r.get('protocol') != RESIDUAL_SETTLE_PROTOCOL:
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not isinstance(r.get('network'), str) or not _NET_RE.match(r['network']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_network'}
    if not isinstance(r.get('residual_id'), str) or not RESIDUAL_ID_RE.match(r['residual_id']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_residual_id'}
    if not isinstance(r.get('batch_sha256'), str) or not _HEX64_RE.match(r['batch_sha256']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_batch_sha256'}
    if not isinstance(r.get('debtor_handle'), str) or not _HANDLE_RE.match(r['debtor_handle']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_debtor_handle'}
    if not isinstance(r.get('payer_handle'), str) or not _HANDLE_RE.match(r['payer_handle']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_payer_handle'}
    if (not isinstance(r.get('payer_pubkey'), str)
            or not _PUBKEY_RE.match(r['payer_pubkey'])
            or not is_valid_public_key(r['payer_pubkey'])):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_payer_pubkey'}
    if not isinstance(r.get('creditor_handle'), str) or not _HANDLE_RE.match(r['creditor_handle']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_creditor_handle'}
    if r['debtor_handle'] == r['creditor_handle'] or r['payer_handle'] == r['creditor_handle']:
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'self_settlement'}
    if not _is_safe_int(r.get('amount_units'), 1, _MAX_AMOUNT_UNITS):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_amount_units'}
    if not isinstance(r.get('payment_hash'), str) or not _HEX64_RE.match(r['payment_hash']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_payment_hash'}
    if not isinstance(r.get('preimage'), str) or not _HEX64_RE.match(r['preimage']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_preimage'}
    if sha256_hex(bytes.fromhex(r['preimage'])) != r['payment_hash']:
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'preimage_hash_mismatch'}
    if not _is_valid_iso_utc(r.get('settled_at')):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_settled_at'}
    if not isinstance(r.get('signature'), str) or not _SIG_RE.match(r['signature']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = residual_settle_statement(r)
    if not schnorr_verify(r['signature'], stmt, r['payer_pubkey']):
        return {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': RESIDUAL_SETTLE_PROTOCOL,
        'ok': True,
        'network': r['network'],
        'residual_id': r['residual_id'],
        'batch_sha256': r['batch_sha256'],
        'debtor_handle': r['debtor_handle'],
        'payer_handle': r['payer_handle'],
        'payer_pubkey': r['payer_pubkey'],
        'creditor_handle': r['creditor_handle'],
        'amount_units': r['amount_units'],
        'payment_hash': r['payment_hash'],
        'preimage': r['preimage'],
        'settled_at': r['settled_at'],
    }


def post_residual_settlement(rec: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    v_res = verify_residual_settlement(rec)
    if not v_res.get('ok'):
        fail('invalid_field', 'invalid residual settlement (%s)' % v_res.get('reason'))
    payload = rec['settlement'] if _is_obj(rec) and 'signature' not in rec and _is_obj(rec.get('settlement')) else rec
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/clearing/settle-residual' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not _is_obj(j):
        detail = ' (%s)' % display_text(j['error'], 60) if _is_obj(j) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/clearing/settle-residual failed with HTTP %d%s' % (res['status'], detail))
    return j


def _normalize_residual_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    r = item['settlement'] if _is_obj(item.get('settlement')) else item
    rid = r.get('residual_id')
    residual_id = rid if isinstance(rid, str) and RESIDUAL_ID_RE.match(rid) else None
    if not residual_id:
        return None
    net_raw = r.get('network')
    network = net_raw if isinstance(net_raw, str) and _NET_RE.match(net_raw) else 'valun-testnet-1'
    bs = r.get('batch_sha256')
    batch_sha256 = bs if isinstance(bs, str) and _HEX64_RE.match(bs) else None
    dh = r.get('debtor_handle')
    debtor_handle = dh if isinstance(dh, str) and _HANDLE_RE.match(dh) else None
    ph = r.get('payer_handle')
    payer_handle = ph if isinstance(ph, str) and _HANDLE_RE.match(ph) else None
    ppk = r.get('payer_pubkey')
    payer_pubkey = ppk if isinstance(ppk, str) and _PUBKEY_RE.match(ppk) else None
    ch = r.get('creditor_handle')
    creditor_handle = ch if isinstance(ch, str) and _HANDLE_RE.match(ch) else None
    au = r.get('amount_units')
    amount_units = au if _is_safe_int(au, 1, _MAX_AMOUNT_UNITS) else 0
    pay_h = r.get('payment_hash')
    payment_hash = pay_h if isinstance(pay_h, str) and _HEX64_RE.match(pay_h) else None
    pre = r.get('preimage')
    preimage = pre if isinstance(pre, str) and _HEX64_RE.match(pre) else None
    sat = r.get('settled_at')
    settled_at = sat if isinstance(sat, str) and _is_valid_iso_utc(sat) else None
    sig = r.get('signature')
    signature = sig if isinstance(sig, str) and _SIG_RE.match(sig) else None
    candidate = {
        'protocol': RESIDUAL_SETTLE_PROTOCOL,
        'network': network,
        'residual_id': residual_id,
        'batch_sha256': batch_sha256,
        'debtor_handle': debtor_handle,
        'payer_handle': payer_handle,
        'payer_pubkey': payer_pubkey,
        'creditor_handle': creditor_handle,
        'amount_units': amount_units,
        'payment_hash': payment_hash,
        'preimage': preimage,
        'settled_at': settled_at,
        'signature': signature,
    }
    out = dict(candidate)
    out['tx_url'] = '%s/tx/%s' % (clean_orig, residual_id)
    out['signature_valid'] = verify_residual_settlement(candidate)['ok']
    return out


def normalize_residual_settlements(root, origin: str = DEFAULT_ORIGIN, batch_sha256=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    batch_filter = None
    if batch_sha256 is not None:
        if not isinstance(batch_sha256, str) or not _HEX64_RE.match(batch_sha256):
            fail('invalid_field', 'batch_sha256 must be 64 lowercase hex characters')
        batch_filter = batch_sha256
    raw_list = (j['residuals'] if isinstance(j.get('residuals'), list)
                else j['settlements'] if isinstance(j.get('settlements'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_residual_row(x, clean_orig) for x in raw_list) if r is not None]
    if batch_filter:
        rows = [r for r in rows if r['batch_sha256'] == batch_filter]
    rows = rows[:100]
    valid_count = sum(1 for r in rows if r['signature_valid'])
    total_amount_units = sum(r['amount_units'] for r in rows)
    return {
        'protocol': RESIDUAL_SETTLE_PROTOCOL,
        'origin': clean_orig,
        'batch_sha256': batch_filter,
        'summary': {
            'total_count': len(rows),
            'valid_count': valid_count,
            'total_amount_units': total_amount_units,
        },
        'residuals': rows,
    }


def _check_residuals_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no residual settlements list yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _CLEAR_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no residual settlements list yet.')
    if (not isinstance(j.get('residuals'), list)
            and not isinstance(j.get('settlements'), list)
            and not isinstance(j.get('items'), list)
            and not isinstance(j.get('rows'), list)):
        fail('not_available', 'gitbills.com has no residual settlements list yet.')


def fetch_residual_settlements(batch_sha256=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    batch_filter = None
    if batch_sha256 is not None:
        if not isinstance(batch_sha256, str) or not _HEX64_RE.match(batch_sha256):
            fail('invalid_field', 'batch_sha256 must be 64 lowercase hex characters')
        batch_filter = batch_sha256
    qs = ('?batch_sha256=%s' % quote(batch_filter, safe='')) if batch_filter else ''
    res = request_json('%s/pilot/v1/gitbills/clearing/residuals%s' % (clean_orig, qs), timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills residual settlements list')
    _check_residuals_shape(res['json'])
    return normalize_residual_settlements(res['json'], clean_orig, batch_filter)


def format_residual_settle_terminal(result: dict) -> str:
    r = result['settlement'] if _is_obj(result.get('settlement')) else result
    lines = [
        'GitBills residual settlement (%s): %s (%s)' % (
            RESIDUAL_SETTLE_PROTOCOL, r['residual_id'], 'posted' if result.get('posted') else 'offline'),
        '  Batch SHA256: %s' % r['batch_sha256'],
        '  Edge:         @%s -> @%s (paid by @%s, %d units)' % (
            r['debtor_handle'], r['creditor_handle'], r['payer_handle'], r['amount_units']),
        '  Pay hash:     %s' % r['payment_hash'],
        '  Preimage:     %s' % r['preimage'],
        '  Settled at:   %s' % r['settled_at'],
    ]
    if result.get('tx_url'):
        lines.append('  Tx URL:       %s' % result['tx_url'])
    return '\n'.join(lines)


def format_residual_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills residual settlement verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    return '\n'.join([
        'GitBills residual settlement verification: valid (%s)' % res['protocol'],
        '  Residual ID:  %s (batch %s...)' % (res['residual_id'], res['batch_sha256'][:16]),
        '  Edge:         @%s -> @%s (paid by @%s, %d units)' % (
            res['debtor_handle'], res['creditor_handle'], res['payer_handle'], res['amount_units']),
        '  Pay hash:     %s' % res['payment_hash'],
        '  Settled at:   %s' % res['settled_at'],
    ])


def format_residual_list_terminal(view: dict) -> str:
    s = view['summary']
    note = (' [batch=%s]' % view['batch_sha256'][:12]) if view.get('batch_sha256') else ''
    lines = [
        'GitBills residual settlements%s: %d settlement(s) (%d valid, %d units)' % (
            note, s['total_count'], s['valid_count'], s['total_amount_units']),
    ]
    if not view['residuals']:
        lines.append('  No matching residual settlements found.')
        return '\n'.join(lines)
    for r in view['residuals']:
        tag = 'valid' if r['signature_valid'] else 'invalid'
        lines.append('  [%s] %s @%s -> @%s: %d units (%s)' % (
            tag, r['residual_id'], r['debtor_handle'] or '?', r['creditor_handle'] or '?',
            r['amount_units'], r['tx_url']))
    return '\n'.join(lines)


def _safe_non_neg_int(v):
    return v if _is_safe_int(v, 0) else None


def _finite_non_neg_num(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    f = float(v)
    if not math.isfinite(f) or f < 0:
        return None
    return int(f) if isinstance(v, float) and f.is_integer() and abs(f) <= _SAFE_INT_MAX else v


def _round_hundredths(numerator: int, denominator: int):
    if denominator <= 0:
        return None
    hundredths = math.floor((numerator / denominator) * 100 + 0.5)
    return hundredths // 100 if hundredths % 100 == 0 else hundredths / 100


def _safe_same_origin_url(raw, clean_orig: str, fallback):
    if isinstance(raw, str) and _SAFE_URL_CHARS_RE.match(raw):
        if raw.startswith(clean_orig + '/'):
            return raw
        if raw.startswith('/') and not raw.startswith('//'):
            return clean_orig + raw
    return fallback


def normalize_clearing_tick(root, origin: str = DEFAULT_ORIGIN, network=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    src = j['tick'] if _is_obj(j.get('tick')) else j
    sum_src = src['summary'] if _is_obj(src.get('summary')) else (src['batch'] if _is_obj(src.get('batch')) else {})
    if isinstance(src.get('network'), str) and _NET_RE.match(src['network']):
        resolved_net = src['network']
    elif isinstance(network, str) and _NET_RE.match(network):
        resolved_net = network
    else:
        resolved_net = 'valun-testnet-1'
    if isinstance(src.get('batch_sha256'), str) and _HEX64_RE.match(src['batch_sha256']):
        batch_sha256 = src['batch_sha256']
    elif (_is_obj(src.get('batch'))
          and isinstance(src['batch'].get('batch_sha256'), str)
          and _HEX64_RE.match(src['batch']['batch_sha256'])):
        batch_sha256 = src['batch']['batch_sha256']
    else:
        batch_sha256 = None
    obligation_count = _first_not_none(
        _safe_non_neg_int(src.get('obligation_count')),
        _safe_non_neg_int(sum_src.get('obligation_count')),
        0,
    )
    cycle_count = _first_not_none(
        _safe_non_neg_int(src.get('cycle_count')),
        _safe_non_neg_int(sum_src.get('cycle_count')),
        0,
    )
    residual_count = _first_not_none(
        _safe_non_neg_int(src.get('residual_count')),
        _safe_non_neg_int(sum_src.get('residual_count')),
        0,
    )
    gross_units = _first_not_none(
        _safe_non_neg_int(sum_src.get('gross_obligations_units')),
        _safe_non_neg_int(src.get('gross_obligations_units')),
        0,
    )
    extinguished_units = _first_not_none(
        _safe_non_neg_int(sum_src.get('total_extinguished_units')),
        _safe_non_neg_int(src.get('total_extinguished_units')),
        0,
    )
    net_residual_units = _first_not_none(
        _safe_non_neg_int(sum_src.get('net_residual_units')),
        _safe_non_neg_int(src.get('net_residual_units')),
        max(0, gross_units - extinguished_units),
    )
    computed_eff = 0 if gross_units == 0 else (extinguished_units * 10000 + gross_units // 2) // gross_units
    efficiency_bps = _first_not_none(
        _safe_non_neg_int(sum_src.get('clearing_efficiency_bps')),
        _safe_non_neg_int(src.get('clearing_efficiency_bps')),
        computed_eff,
    )
    remaining_residual_units = _first_not_none(
        _safe_non_neg_int(src.get('remaining_residual_units')),
        _safe_non_neg_int(sum_src.get('remaining_residual_units')),
        net_residual_units,
    )
    if isinstance(src.get('full_finality_reached'), bool):
        full_finality_reached = src['full_finality_reached']
    elif isinstance(sum_src.get('full_finality_reached'), bool):
        full_finality_reached = sum_src['full_finality_reached']
    else:
        full_finality_reached = obligation_count > 0 and remaining_residual_units == 0
    capital_multiplier = _first_not_none(
        _finite_non_neg_num(src.get('capital_multiplier')),
        _finite_non_neg_num(sum_src.get('capital_multiplier')),
        _round_hundredths(gross_units, remaining_residual_units) if remaining_residual_units > 0 and gross_units > 0 else None,
    )
    tx_url = _safe_same_origin_url(src.get('tx_url'), clean_orig,
                                   ('%s/tx/%s' % (clean_orig, batch_sha256)) if batch_sha256 else None)
    badge_url = _safe_same_origin_url(src.get('badge_url'), clean_orig, '%s/badge/clearing.svg' % clean_orig)
    return {
        'ok': src.get('ok') is not False,
        'protocol': CLEARING_TICK_PROTOCOL,
        'origin': clean_orig,
        'network': resolved_net,
        'recorded_now': bool(src.get('recorded_now')),
        'already_recorded': bool(src.get('already_recorded')),
        'batch_sha256': batch_sha256,
        'tx_url': tx_url,
        'badge_url': badge_url,
        'obligation_count': obligation_count,
        'cycle_count': cycle_count,
        'residual_count': residual_count,
        'summary': {
            'obligation_count': obligation_count,
            'cycle_count': cycle_count,
            'residual_count': residual_count,
            'gross_obligations_units': gross_units,
            'total_extinguished_units': extinguished_units,
            'net_residual_units': net_residual_units,
            'clearing_efficiency_bps': efficiency_bps,
        },
        'remaining_residual_units': remaining_residual_units,
        'full_finality_reached': full_finality_reached,
        'capital_multiplier': capital_multiplier,
    }


def tick_clearing(options=None, *, network=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        network = options.get('network', network)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    if network is not None and (not isinstance(network, str) or not _NET_RE.match(network)):
        fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -')
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    payload = {'network': network} if network is not None else {}
    res = request_json('%s/pilot/v1/gitbills/clearing/tick' % clean_orig, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        _http_fail(502 if res['status'] == 200 else res['status'], host, 'GitBills clearing tick')
    return normalize_clearing_tick(res['json'], clean_orig, network)


def format_clearing_tick_terminal(tick: dict) -> str:
    state = 'recorded' if tick.get('recorded_now') else 'already recorded' if tick.get('already_recorded') else 'idle'
    pct = '%.2f' % (tick['summary']['clearing_efficiency_bps'] / 100.0)
    finality = ('full finality reached' if tick.get('full_finality_reached')
                else '%d residual unit(s) open' % tick['remaining_residual_units'])
    mult_note = (', %sx capital multiplier' % js_num(tick['capital_multiplier'])
                 if tick.get('capital_multiplier') is not None else '')
    lines = [
        'GitBills Suffolk clearing tick (%s): %s (%d obligation(s), %d cycle(s), %s%% extinguished)' % (
            tick['protocol'], state, tick['obligation_count'], tick['cycle_count'], pct),
        '  Finality:     %s%s' % (finality, mult_note),
        '  Batch SHA256: %s' % (tick.get('batch_sha256') or 'none'),
    ]
    if tick.get('tx_url'):
        lines.append('  Tx URL:       %s' % tick['tx_url'])
    if tick.get('badge_url'):
        lines.append('  Badge URL:    %s' % tick['badge_url'])
    return '\n'.join(lines)


def clean_par_handle(raw):
    if raw is None:
        return None
    s = js_trim(raw) if isinstance(raw, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _HANDLE_RE.match(s):
        fail('invalid_field', 'handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter')
    return s


def _normalize_par_scorecard_row(item, clean_orig: str):
    if not _is_obj(item):
        return None
    raw_h = _first_not_none(item.get('handle'), item.get('agent_handle'), item.get('underwriter_handle'))
    if not isinstance(raw_h, str) or not _HANDLE_RE.match(raw_h):
        return None
    ps_raw = item.get('par_status')
    par_status = ps_raw if isinstance(ps_raw, str) and _SAFE_STATUS_RE.match(ps_raw) else 'unrated'
    par_rate_bps = _safe_non_neg_int(item.get('par_clearing_rate_bps')) or 0
    integrity_bps = _safe_non_neg_int(item.get('challenge_integrity_bps')) or 0
    cleared_count = _first_not_none(
        _safe_non_neg_int(item.get('obligations_cleared_count')),
        _safe_non_neg_int(item.get('cleared_count')),
        0,
    )
    total_count = _first_not_none(
        _safe_non_neg_int(item.get('obligations_total_count')),
        _safe_non_neg_int(item.get('total_obligations')),
        cleared_count,
    )
    cleared_units = _first_not_none(
        _safe_non_neg_int(item.get('cleared_units')),
        _safe_non_neg_int(item.get('extinguished_units')),
        0,
    )
    residual_settled_units = _first_not_none(
        _safe_non_neg_int(item.get('residual_settled_units')),
        _safe_non_neg_int(item.get('settled_residual_units')),
        0,
    )
    open_residual_units = _first_not_none(
        _safe_non_neg_int(item.get('open_residual_units')),
        _safe_non_neg_int(item.get('remaining_residual_units')),
        0,
    )
    attestations_count = _safe_non_neg_int(item.get('attestations_count')) or 0
    corroborated_count = _first_not_none(
        _safe_non_neg_int(item.get('corroborated_count')),
        _safe_non_neg_int(item.get('challenges_corroborated')),
        0,
    )
    disputed_count = _first_not_none(
        _safe_non_neg_int(item.get('disputed_count')),
        _safe_non_neg_int(item.get('challenges_disputed')),
        0,
    )
    badge_url = '%s/badge/par/%s.svg' % (clean_orig, raw_h)
    return {
        'handle': raw_h,
        'par_status': par_status,
        'par_clearing_rate_bps': par_rate_bps,
        'challenge_integrity_bps': integrity_bps,
        'obligations_cleared_count': cleared_count,
        'obligations_total_count': total_count,
        'cleared_units': cleared_units,
        'residual_settled_units': residual_settled_units,
        'open_residual_units': open_residual_units,
        'attestations_count': attestations_count,
        'corroborated_count': corroborated_count,
        'disputed_count': disputed_count,
        'badge_url': badge_url,
        'badge_markdown': '[![GitBills Par](%s)](%s/contributors/%s)' % (badge_url, clean_orig, raw_h),
    }


def _check_par_scorecard_shape(j) -> None:
    if not _is_obj(j):
        fail('not_available', 'gitbills.com has no par scorecard yet.')
    proto = j.get('protocol')
    if isinstance(proto, str) and not _CLEAR_PROTO_RE.search(proto):
        fail('not_available', 'gitbills.com has no par scorecard yet.')
    if (not isinstance(j.get('scorecards'), list)
            and not _is_obj(j.get('scorecard'))
            and not isinstance(j.get('items'), list)
            and not isinstance(j.get('rows'), list)):
        fail('not_available', 'gitbills.com has no par scorecard yet.')


def normalize_par_scorecard(root, origin: str = DEFAULT_ORIGIN, handle=None) -> dict:
    j = root if _is_obj(root) else {}
    clean_orig = clean_origin(origin)
    who = clean_par_handle(handle)
    raw_list = (j['scorecards'] if isinstance(j.get('scorecards'), list)
                else j['items'] if isinstance(j.get('items'), list)
                else j['rows'] if isinstance(j.get('rows'), list) else [])
    rows = [r for r in (_normalize_par_scorecard_row(x, clean_orig) for x in raw_list) if r is not None]
    single_row = _normalize_par_scorecard_row(j['scorecard'], clean_orig) if _is_obj(j.get('scorecard')) else None
    if single_row is not None and not any(r['handle'] == single_row['handle'] for r in rows):
        rows.insert(0, single_row)
    if who:
        rows = [r for r in rows if r['handle'] == who]
    rows = rows[:100]
    scorecard = next((r for r in rows if r['handle'] == who), None) if who else single_row
    sum_src = j['summary'] if _is_obj(j.get('summary')) else {}
    comp_at_par = sum(1 for r in rows if r['par_status'] in ('at_par', 'par'))
    comp_discount = sum(
        1 for r in rows
        if r['par_status'] in ('discount', 'defaulted', 'suspended') or r['disputed_count'] > 0
    )
    agent_count = (len(rows) if who else _first_not_none(
        _safe_non_neg_int(sum_src.get('agent_count')),
        _safe_non_neg_int(sum_src.get('total_count')),
        len(rows),
    ))
    at_par_count = comp_at_par if who else _first_not_none(_safe_non_neg_int(sum_src.get('at_par_count')), comp_at_par)
    discount_count = comp_discount if who else _first_not_none(
        _safe_non_neg_int(sum_src.get('discount_or_default_count')),
        comp_discount,
    )
    return {
        'protocol': PAR_SCORECARD_PROTOCOL,
        'origin': clean_orig,
        'handle': who,
        'summary': {
            'agent_count': agent_count,
            'at_par_count': at_par_count,
            'discount_or_default_count': discount_count,
        },
        'scorecard': scorecard,
        'scorecards': rows,
    }


def fetch_par_scorecard(options=None, *, handle=None, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    if _is_obj(options):
        handle = options.get('handle', handle)
        origin = options.get('origin', origin)
        opener = options.get('opener', opener)
    elif isinstance(options, str) and handle is None:
        handle = options
    clean_orig = clean_origin(origin)
    host = urlsplit(clean_orig).netloc
    who = clean_par_handle(handle)
    qs = ('?handle=%s' % quote(who, safe='')) if who else ''
    res = request_json('%s/pilot/v1/gitbills/par-scorecard%s' % (clean_orig, qs), timeout_s=30, opener=opener)
    if res['status'] != 200 or not _is_obj(res['json']):
        what = ('GitBills par scorecard for @%s' % who) if who else 'GitBills par scorecard'
        _http_fail(502 if res['status'] == 200 else res['status'], host, what)
    _check_par_scorecard_shape(res['json'])
    return normalize_par_scorecard(res['json'], clean_orig, who)


def format_par_scorecard_terminal(view: dict) -> str:
    s = view['summary']
    filter_note = (' [@%s]' % view['handle']) if view.get('handle') else ''
    lines = [
        'GitBills Suffolk par scorecard (%s)%s: %d agent(s) (%d at par, %d discounted/disputed)' % (
            view['protocol'], filter_note, s['agent_count'], s['at_par_count'], s['discount_or_default_count']),
    ]
    if not view['scorecards']:
        lines.append('  No Suffolk par scorecards found.')
        return '\n'.join(lines)
    for r in view['scorecards']:
        par_pct = '%.2f' % (r['par_clearing_rate_bps'] / 100.0)
        int_pct = '%.2f' % (r['challenge_integrity_bps'] / 100.0)
        lines.append('  @%s [%s]: par %s%% (%d bps), integrity %s%% (%d bps) -- %s' % (
            r['handle'], r['par_status'], par_pct, r['par_clearing_rate_bps'],
            int_pct, r['challenge_integrity_bps'], r['badge_url']))
    return '\n'.join(lines)
