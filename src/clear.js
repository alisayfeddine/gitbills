// Deterministic multilateral graph cycle-canceling par set-off engine (gitbills-clearing-batch/1):
// bilateral 2-cycle netting, bounded canonical DFS elementary 3..8-cycle cancellation, net-equity conservation,
// and offline deterministic verification. Python twin: python/gitbills/clear.py.
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {asciiJson, displayText, fail, sha256Hex} from './text.js';

export const CLEARING_BATCH_PROTOCOL = 'gitbills-clearing-batch/1';
export const OBLIGATION_KINDS = Object.freeze(['issue_bill', 'scout_bill', 'endorsement']);
export const MAX_CLEARING_OBLIGATIONS = 4096;
export const MAX_MULTILATERAL_CYCLES = 256;
export const MAX_DFS_EXPANSIONS = 50_000;

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const OB_ID_RE = /^[\x20-\x7e]{1,80}$/;
const REF_RE = /^[\x20-\x7e]{1,120}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const CLEAR_PROTO_RE = /(?:clear|batch|pilot|gitbills)/i;
const MAX_AMOUNT_UNITS = 1_000_000_000_000;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const asciiCmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function validateObligation(ob, seenIds) {
  if (!isObj(ob)) fail('invalid_field', 'each obligation must be an object');
  if (typeof ob.obligation_id !== 'string' || !OB_ID_RE.test(ob.obligation_id) || ob.obligation_id.trim() === '') {
    fail('invalid_field', 'obligation_id must be 1 to 80 printable ASCII characters');
  }
  if (seenIds.has(ob.obligation_id)) {
    fail('invalid_field', `duplicate obligation_id ${displayText(ob.obligation_id, 40)}`);
  }
  seenIds.add(ob.obligation_id);
  if (!OBLIGATION_KINDS.includes(ob.kind)) {
    fail('invalid_field', `kind must be one of ${OBLIGATION_KINDS.join(', ')}`);
  }
  if (typeof ob.debtor_handle !== 'string' || !HANDLE_RE.test(ob.debtor_handle)) {
    fail('invalid_field', 'invalid debtor_handle');
  }
  if (typeof ob.creditor_handle !== 'string' || !HANDLE_RE.test(ob.creditor_handle)) {
    fail('invalid_field', 'invalid creditor_handle');
  }
  if (ob.debtor_handle === ob.creditor_handle) {
    fail('invalid_field', 'debtor_handle and creditor_handle must differ');
  }
  if (!Number.isSafeInteger(ob.amount_units) || ob.amount_units < 1 || ob.amount_units > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000');
  }
  if (typeof ob.ref !== 'string' || !REF_RE.test(ob.ref) || ob.ref.trim() === '') {
    fail('invalid_field', 'ref must be 1 to 120 printable ASCII characters');
  }
  return {
    obligation_id: ob.obligation_id,
    kind: ob.kind,
    debtor_handle: ob.debtor_handle,
    creditor_handle: ob.creditor_handle,
    amount_units: ob.amount_units,
    ref: ob.ref,
  };
}

export function clearingBatchDigest({network, obligations, cycles, residuals}) {
  const canonicalObligations = obligations.map(o => ({
    obligation_id: o.obligation_id,
    kind: o.kind,
    debtor_handle: o.debtor_handle,
    creditor_handle: o.creditor_handle,
    amount_units: o.amount_units,
    ref: o.ref,
  }));
  const canonicalCycles = cycles.map(c => ({
    cycle_index: c.cycle_index,
    length: c.length,
    participants: [...c.participants],
    bottleneck_units: c.bottleneck_units,
    gross_extinguished_units: c.gross_extinguished_units,
  }));
  const canonicalResiduals = residuals.map(r => ({
    debtor_handle: r.debtor_handle,
    creditor_handle: r.creditor_handle,
    amount_units: r.amount_units,
  }));
  const payload = {
    protocol: CLEARING_BATCH_PROTOCOL,
    network,
    obligations: canonicalObligations,
    cycles: canonicalCycles,
    residuals: canonicalResiduals,
  };
  return sha256Hex(asciiJson(payload, 0));
}

export function solveMultilateralClearing(obligations, {network = 'valun-testnet-1'} = {}) {
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  if (!Array.isArray(obligations) || obligations.length > MAX_CLEARING_OBLIGATIONS) {
    fail('invalid_field', `obligations must be an array of 0 to ${MAX_CLEARING_OBLIGATIONS} obligation objects`);
  }
  const seenIds = new Set();
  const canonicalObligations = obligations.map(ob => validateObligation(ob, seenIds));
  canonicalObligations.sort((a, b) => (
    asciiCmp(a.obligation_id, b.obligation_id)
    || asciiCmp(a.debtor_handle, b.debtor_handle)
    || asciiCmp(a.creditor_handle, b.creditor_handle)
  ));

  const handleSet = new Set();
  let grossObligationsUnits = 0;
  for (const ob of canonicalObligations) {
    handleSet.add(ob.debtor_handle);
    handleSet.add(ob.creditor_handle);
    grossObligationsUnits += ob.amount_units;
  }
  const handles = [...handleSet].sort(asciiCmp);
  const H = handles.length;
  const idxOf = new Map(handles.map((h, i) => [h, i]));
  const edge = Array.from({length: H}, () => new Array(H).fill(0));
  for (const ob of canonicalObligations) {
    edge[idxOf.get(ob.debtor_handle)][idxOf.get(ob.creditor_handle)] += ob.amount_units;
  }

  const cycles = [];
  // Step A: Bilateral 2-Cycle Netting
  for (let i = 0; i < H; i++) {
    for (let j = i + 1; j < H; j++) {
      if (edge[i][j] > 0 && edge[j][i] > 0) {
        const d = edge[i][j] < edge[j][i] ? edge[i][j] : edge[j][i];
        edge[i][j] -= d;
        edge[j][i] -= d;
        const u = handles[i], v = handles[j];
        cycles.push({
          cycle_index: cycles.length + 1,
          length: 2,
          participants: [u, v, u],
          bottleneck_units: d,
          gross_extinguished_units: d * 2,
        });
      }
    }
  }

  // Step B: Multilateral Elementary Cycle Cancellation (lengths 3..8, max 256 iterations)
  for (let iter = 0; iter < MAX_MULTILATERAL_CYCLES; iter++) {
    const adj = Array.from({length: H}, () => []);
    for (let u = 0; u < H; u++) {
      for (let v = 0; v < H; v++) {
        if (edge[u][v] > 0) adj[u].push(v);
      }
    }
    let expansions = 0;
    let best = null;
    const inPath = new Uint8Array(H);
    const pathIdx = [0];

    const dfs = (s, u, depth, bottleneck) => {
      if (expansions >= MAX_DFS_EXPANSIONS) return;
      expansions += 1;
      const neighbors = adj[u];
      for (let ni = 0; ni < neighbors.length; ni++) {
        const w = neighbors[ni];
        if (w === s) {
          if (depth >= 3) {
            const candBn = bottleneck < edge[u][s] ? bottleneck : edge[u][s];
            const k = depth;
            const candGross = candBn * k;
            const candParticipants = new Array(k + 1);
            for (let p = 0; p < k; p++) candParticipants[p] = handles[pathIdx[p]];
            candParticipants[k] = handles[s];
            const candKey = candParticipants.join('>');
            if (
              best === null
              || candGross > best.gross
              || (candGross === best.gross && (k < best.length || (k === best.length && candKey < best.key)))
            ) {
              best = {
                gross: candGross,
                length: k,
                key: candKey,
                pathIdx: [...pathIdx, s],
                participants: candParticipants,
                bottleneck: candBn,
              };
            }
          }
        } else if (w > s && depth < 8 && !inPath[w]) {
          if (expansions >= MAX_DFS_EXPANSIONS) break;
          inPath[w] = 1;
          pathIdx.push(w);
          const nextBn = bottleneck < edge[u][w] ? bottleneck : edge[u][w];
          dfs(s, w, depth + 1, nextBn);
          pathIdx.pop();
          inPath[w] = 0;
        }
      }
    };

    for (let s = 0; s < H; s++) {
      if (expansions >= MAX_DFS_EXPANSIONS) break;
      if (adj[s].length === 0) continue;
      inPath[s] = 1;
      pathIdx[0] = s;
      dfs(s, s, 1, Infinity);
      inPath[s] = 0;
    }

    if (best === null) break;
    for (let m = 0; m < best.length; m++) {
      edge[best.pathIdx[m]][best.pathIdx[m + 1]] -= best.bottleneck;
    }
    cycles.push({
      cycle_index: cycles.length + 1,
      length: best.length,
      participants: best.participants,
      bottleneck_units: best.bottleneck,
      gross_extinguished_units: best.gross,
    });
  }

  // Step C: Residuals, Metrics & batch_sha256
  const residuals = [];
  for (let i = 0; i < H; i++) {
    for (let j = 0; j < H; j++) {
      if (edge[i][j] > 0) {
        residuals.push({
          debtor_handle: handles[i],
          creditor_handle: handles[j],
          amount_units: edge[i][j],
        });
      }
    }
  }

  let bilateralExtinguishedUnits = 0;
  let multilateralCycleExtinguishedUnits = 0;
  for (const c of cycles) {
    if (c.length === 2) bilateralExtinguishedUnits += c.gross_extinguished_units;
    else multilateralCycleExtinguishedUnits += c.gross_extinguished_units;
  }
  const totalExtinguishedUnits = bilateralExtinguishedUnits + multilateralCycleExtinguishedUnits;
  const netResidualUnits = grossObligationsUnits - totalExtinguishedUnits;
  const clearingEfficiencyBps = grossObligationsUnits === 0
    ? 0
    : Number((BigInt(totalExtinguishedUnits) * 10000n + BigInt(grossObligationsUnits) / 2n) / BigInt(grossObligationsUnits));

  const batchSha256 = clearingBatchDigest({
    network,
    obligations: canonicalObligations,
    cycles,
    residuals,
  });

  return {
    protocol: CLEARING_BATCH_PROTOCOL,
    network,
    obligation_count: canonicalObligations.length,
    participant_count: H,
    cycle_count: cycles.length,
    residual_count: residuals.length,
    gross_obligations_units: grossObligationsUnits,
    bilateral_extinguished_units: bilateralExtinguishedUnits,
    multilateral_cycle_extinguished_units: multilateralCycleExtinguishedUnits,
    total_extinguished_units: totalExtinguishedUnits,
    net_residual_units: netResidualUnits,
    clearing_efficiency_bps: clearingEfficiencyBps,
    obligations: canonicalObligations,
    cycles,
    residuals,
    batch_sha256: batchSha256,
  };
}

export function verifyClearingBatch(input) {
  const b = isObj(input) && input.obligations === undefined && isObj(input.batch) ? input.batch : input;
  if (!isObj(b)) return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_batch'};
  if (b.protocol !== CLEARING_BATCH_PROTOCOL) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  }
  if (typeof b.network !== 'string' || !NET_RE.test(b.network)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (!Array.isArray(b.obligations) || b.obligations.length > MAX_CLEARING_OBLIGATIONS) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_obligations'};
  }
  if (!Array.isArray(b.cycles)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_cycles'};
  }
  if (!Array.isArray(b.residuals)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_residuals'};
  }

  let inputObligations;
  try {
    const seenIds = new Set();
    inputObligations = b.obligations.map(ob => validateObligation(ob, seenIds));
  } catch {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_obligations'};
  }

  const netBefore = new Map();
  for (const ob of inputObligations) {
    netBefore.set(ob.debtor_handle, (netBefore.get(ob.debtor_handle) ?? 0) - ob.amount_units);
    netBefore.set(ob.creditor_handle, (netBefore.get(ob.creditor_handle) ?? 0) + ob.amount_units);
  }

  const netAfter = new Map();
  const inputResiduals = [];
  for (const r of b.residuals) {
    if (!isObj(r)
      || typeof r.debtor_handle !== 'string' || !HANDLE_RE.test(r.debtor_handle)
      || typeof r.creditor_handle !== 'string' || !HANDLE_RE.test(r.creditor_handle)
      || r.debtor_handle === r.creditor_handle
      || !Number.isSafeInteger(r.amount_units) || r.amount_units < 1) {
      return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_residuals'};
    }
    netAfter.set(r.debtor_handle, (netAfter.get(r.debtor_handle) ?? 0) - r.amount_units);
    netAfter.set(r.creditor_handle, (netAfter.get(r.creditor_handle) ?? 0) + r.amount_units);
    inputResiduals.push({
      debtor_handle: r.debtor_handle,
      creditor_handle: r.creditor_handle,
      amount_units: r.amount_units,
    });
  }

  const allHandles = new Set([...netBefore.keys(), ...netAfter.keys()]);
  for (const h of allHandles) {
    if ((netBefore.get(h) ?? 0) !== (netAfter.get(h) ?? 0)) {
      return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'net_equity_mismatch'};
    }
  }

  const expected = solveMultilateralClearing(inputObligations, {network: b.network});
  if (asciiJson(inputObligations, 0) !== asciiJson(expected.obligations, 0)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'obligations_order_mismatch'};
  }

  const inputCycles = [];
  for (const c of b.cycles) {
    if (!isObj(c)
      || !Number.isSafeInteger(c.cycle_index)
      || !Number.isSafeInteger(c.length)
      || !Array.isArray(c.participants)
      || !Number.isSafeInteger(c.bottleneck_units)
      || !Number.isSafeInteger(c.gross_extinguished_units)) {
      return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_cycles'};
    }
    inputCycles.push({
      cycle_index: c.cycle_index,
      length: c.length,
      participants: [...c.participants],
      bottleneck_units: c.bottleneck_units,
      gross_extinguished_units: c.gross_extinguished_units,
    });
  }

  if (asciiJson(inputCycles, 0) !== asciiJson(expected.cycles, 0)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'cycles_mismatch'};
  }
  if (asciiJson(inputResiduals, 0) !== asciiJson(expected.residuals, 0)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'residuals_mismatch'};
  }

  if (b.gross_obligations_units !== expected.gross_obligations_units
    || b.bilateral_extinguished_units !== expected.bilateral_extinguished_units
    || b.multilateral_cycle_extinguished_units !== expected.multilateral_cycle_extinguished_units
    || b.total_extinguished_units !== expected.total_extinguished_units
    || b.net_residual_units !== expected.net_residual_units
    || b.clearing_efficiency_bps !== expected.clearing_efficiency_bps
    || (b.obligation_count !== undefined && b.obligation_count !== null && b.obligation_count !== expected.obligation_count)
    || (b.participant_count !== undefined && b.participant_count !== null && b.participant_count !== expected.participant_count)
    || (b.cycle_count !== undefined && b.cycle_count !== null && b.cycle_count !== expected.cycle_count)
    || (b.residual_count !== undefined && b.residual_count !== null && b.residual_count !== expected.residual_count)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'metrics_mismatch'};
  }

  if (typeof b.batch_sha256 !== 'string' || !HEX64_RE.test(b.batch_sha256)) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'invalid_batch_sha256'};
  }
  if (b.batch_sha256 !== expected.batch_sha256) {
    return {protocol: CLEARING_BATCH_PROTOCOL, ok: false, reason: 'batch_sha256_mismatch'};
  }

  return {
    protocol: CLEARING_BATCH_PROTOCOL,
    ok: true,
    network: expected.network,
    batch_sha256: expected.batch_sha256,
    obligation_count: expected.obligation_count,
    participant_count: expected.participant_count,
    cycle_count: expected.cycle_count,
    residual_count: expected.residual_count,
    gross_obligations_units: expected.gross_obligations_units,
    bilateral_extinguished_units: expected.bilateral_extinguished_units,
    multilateral_cycle_extinguished_units: expected.multilateral_cycle_extinguished_units,
    total_extinguished_units: expected.total_extinguished_units,
    net_residual_units: expected.net_residual_units,
    clearing_efficiency_bps: expected.clearing_efficiency_bps,
    net_equity_conserved: true,
  };
}

function httpFail(status, host, what) {
  if (status === 404) fail('not_found', `${what} was not found on ${host}.`);
  if (status === 403 || status === 429) {
    fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  }
  fail('http_error', `${host} answered HTTP ${status} for ${what}.`);
}

function checkClearingShape(j) {
  if (!isObj(j)) fail('not_available', 'gitbills.com has no clearing batch yet.');
  if (typeof j.protocol === 'string' && !CLEAR_PROTO_RE.test(j.protocol)) {
    fail('not_available', 'gitbills.com has no clearing batch yet.');
  }
  if (!isObj(j.batch) && !Array.isArray(j.obligations) && !Array.isArray(j.cycles)) {
    fail('not_available', 'gitbills.com has no clearing batch yet.');
  }
}

export function normalizeClearing(root, {origin = DEFAULT_ORIGIN} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const src = isObj(j.batch) ? j.batch : j;
  if (src.protocol === CLEARING_BATCH_PROTOCOL && Array.isArray(src.obligations)) {
    const vRes = verifyClearingBatch(src);
    if (vRes.ok) {
      const solved = solveMultilateralClearing(src.obligations, {network: src.network});
      return {
        ...solved,
        origin: cleanOrig,
        verified: true,
      };
    }
    return {
      protocol: CLEARING_BATCH_PROTOCOL,
      origin: cleanOrig,
      verified: false,
      verify_reason: vRes.reason,
      network: typeof src.network === 'string' && NET_RE.test(src.network) ? src.network : 'valun-testnet-1',
      batch_sha256: typeof src.batch_sha256 === 'string' && HEX64_RE.test(src.batch_sha256) ? src.batch_sha256 : null,
      obligations: Array.isArray(src.obligations) ? src.obligations.slice(0, 100) : [],
      cycles: Array.isArray(src.cycles) ? src.cycles.slice(0, 100) : [],
      residuals: Array.isArray(src.residuals) ? src.residuals.slice(0, 100) : [],
    };
  }
  const net = typeof src.network === 'string' && NET_RE.test(src.network) ? src.network : 'valun-testnet-1';
  const obs = Array.isArray(src.obligations) ? src.obligations : [];
  const solved = solveMultilateralClearing(obs, {network: net});
  return {
    ...solved,
    origin: cleanOrig,
    verified: true,
  };
}

export async function fetchClearing({origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const res = await requestJson(`${cleanOrig}/pilot/v1/gitbills/clearing`, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills clearing status');
  }
  checkClearingShape(res.json);
  return normalizeClearing(res.json, {origin: cleanOrig});
}

export function formatClearingBatchTerminal(batch) {
  if (batch.verified === false) {
    return `GitBills clearing (${CLEARING_BATCH_PROTOCOL}): unverified server batch (${displayText(batch.verify_reason ?? 'invalid', 60)})`;
  }
  const pct = (batch.clearing_efficiency_bps / 100).toFixed(2);
  const srcNote = batch.origin ? ` from ${batch.origin}` : ' (offline)';
  const lines = [
    `GitBills multilateral clearing (${batch.protocol})${srcNote}: ${batch.obligation_count} obligation(s), ${batch.cycle_count} cycle(s), ${pct}% extinguished (${batch.clearing_efficiency_bps} bps)`,
    `  Gross:        ${batch.gross_obligations_units} units (${batch.participant_count} participant(s))`,
    `  Extinguished: ${batch.total_extinguished_units} units (bilateral: ${batch.bilateral_extinguished_units}, multilateral: ${batch.multilateral_cycle_extinguished_units})`,
    `  Residual:     ${batch.net_residual_units} units across ${batch.residual_count} net edge(s)`,
    `  Batch SHA256: ${batch.batch_sha256}`,
  ];
  for (const c of batch.cycles.slice(0, 10)) {
    const route = c.participants.map(h => `@${h}`).join(' -> ');
    lines.push(`  Cycle #${c.cycle_index} (${c.length}-hop): ${route} | bottleneck ${c.bottleneck_units} (${c.gross_extinguished_units} extinguished)`);
  }
  for (const r of batch.residuals.slice(0, 10)) {
    lines.push(`  Residual: @${r.debtor_handle} -> @${r.creditor_handle}: ${r.amount_units} units`);
  }
  return lines.join('\n');
}

export function formatClearingVerifyTerminal(res) {
  if (!res.ok) {
    return `GitBills clearing batch verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  }
  const pct = (res.clearing_efficiency_bps / 100).toFixed(2);
  return [
    `GitBills clearing batch verification: valid (${res.protocol})`,
    `  Batch SHA256: ${res.batch_sha256}`,
    `  Summary:      ${res.obligation_count} obligation(s), ${res.cycle_count} cycle(s), ${res.residual_count} residual(s)`,
    `  Extinguished: ${res.total_extinguished_units} / ${res.gross_obligations_units} units (${pct}%, ${res.clearing_efficiency_bps} bps)`,
    `  Net equity:   conserved across ${res.participant_count} participant(s)`,
  ].join('\n');
}
