// Deterministic multilateral graph cycle-canceling par set-off engine (gitbills-clearing-batch/1)
// and atomic residual HTLC net-settlement (gitbills-residual-settle/1):
// bilateral 2-cycle netting, bounded canonical DFS elementary 3..8-cycle cancellation, net-equity conservation,
// Schnorr-signed residual preimage settlement, and offline deterministic verification. Python twin: python/gitbills/clear.py.
import {randomBytes} from 'node:crypto';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, hexToBytes, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {asciiJson, displayText, fail, sha256Hex} from './text.js';

export const CLEARING_BATCH_PROTOCOL = 'gitbills-clearing-batch/1';
export const RESIDUAL_SETTLE_PROTOCOL = 'gitbills-residual-settle/1';
export const CLEARING_TICK_PROTOCOL = 'gitbills-clearing-tick/1';
export const PAR_SCORECARD_PROTOCOL = 'gitbills-par-scorecard/1';
export const RESIDUAL_ID_RE = /^gbr_[0-9a-f]{16}$/;
export const OBLIGATION_KINDS = Object.freeze(['issue_bill', 'scout_bill', 'endorsement', 'verify_request', 'peer_review']);
export const MAX_CLEARING_OBLIGATIONS = 4096;
export const MAX_MULTILATERAL_CYCLES = 256;
export const MAX_DFS_EXPANSIONS = 50_000;

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const OB_ID_RE = /^[\x20-\x7e]{1,80}$/;
const REF_RE = /^[\x20-\x7e]{1,120}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const CLEAR_PROTO_RE = /(?:clear|batch|residual|tick|par|scorecard|pilot|gitbills)/i;
const SAFE_STATUS_RE = /^[A-Za-z0-9_.:-]{1,48}$/;
const SAFE_URL_CHARS_RE = /^[\x21-\x7e]{1,256}$/;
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

function isValidIsoUtc(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) return false;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return false;
  const iso = new Date(ms).toISOString();
  return iso === value || iso.replace('.000Z', 'Z') === value;
}

export function createResidualId() {
  return 'gbr_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function residualSettleStatement(rec) {
  if (!isObj(rec)) fail('invalid_field', 'invalid residual settlement');
  if (typeof rec.network !== 'string' || !NET_RE.test(rec.network)) fail('invalid_field', 'invalid network');
  if (typeof rec.residual_id !== 'string' || !RESIDUAL_ID_RE.test(rec.residual_id)) {
    fail('invalid_field', 'invalid residual_id');
  }
  if (typeof rec.batch_sha256 !== 'string' || !HEX64_RE.test(rec.batch_sha256)) {
    fail('invalid_field', 'invalid batch_sha256');
  }
  if (typeof rec.debtor_handle !== 'string' || !HANDLE_RE.test(rec.debtor_handle)) {
    fail('invalid_field', 'invalid debtor_handle');
  }
  if (typeof rec.payer_handle !== 'string' || !HANDLE_RE.test(rec.payer_handle)) {
    fail('invalid_field', 'invalid payer_handle');
  }
  if (typeof rec.payer_pubkey !== 'string' || !PUBKEY_RE.test(rec.payer_pubkey)) {
    fail('invalid_field', 'invalid payer_pubkey');
  }
  if (typeof rec.creditor_handle !== 'string' || !HANDLE_RE.test(rec.creditor_handle)) {
    fail('invalid_field', 'invalid creditor_handle');
  }
  if (rec.debtor_handle === rec.creditor_handle) {
    fail('invalid_field', 'debtor_handle and creditor_handle must differ');
  }
  if (rec.payer_handle === rec.creditor_handle) {
    fail('invalid_field', 'payer_handle and creditor_handle must differ');
  }
  if (!Number.isSafeInteger(rec.amount_units) || rec.amount_units < 1 || rec.amount_units > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'invalid amount_units');
  }
  if (typeof rec.payment_hash !== 'string' || !HEX64_RE.test(rec.payment_hash)) {
    fail('invalid_field', 'invalid payment_hash');
  }
  if (typeof rec.preimage !== 'string' || !HEX64_RE.test(rec.preimage)) {
    fail('invalid_field', 'invalid preimage');
  }
  if (sha256Hex(hexToBytes(rec.preimage)) !== rec.payment_hash) {
    fail('invalid_field', 'preimage SHA-256 does not match payment_hash');
  }
  if (!isValidIsoUtc(rec.settled_at)) {
    fail('invalid_field', 'invalid settled_at');
  }
  return [
    RESIDUAL_SETTLE_PROTOCOL,
    rec.network,
    rec.residual_id,
    rec.batch_sha256,
    rec.debtor_handle,
    rec.payer_handle,
    rec.payer_pubkey,
    rec.creditor_handle,
    String(rec.amount_units),
    rec.payment_hash,
    rec.preimage,
    rec.settled_at,
  ].join('|');
}

export function createResidualSettlement(fields, secretKey = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'createResidualSettlement requires a fields object');
  const rawIdObj = isObj(secretKey) ? secretKey : (isObj(fields.identity) ? fields.identity : null);
  const idRec = isObj(rawIdObj) && isObj(rawIdObj.record) ? rawIdObj.record : rawIdObj;
  const sk = typeof secretKey === 'string' || secretKey instanceof Uint8Array
    ? secretKey
    : (idRec?.secret_key ?? idRec?.secretKey ?? fields.secret_key ?? fields.secretKey);
  const payerPubkey = derivePublicKey(sk);
  if (fields.payer_pubkey !== undefined && fields.payer_pubkey !== null && fields.payer_pubkey !== payerPubkey) {
    fail('invalid_field', 'payer_pubkey does not match secret_key');
  }
  const network = fields.network ?? (isObj(idRec) && idRec.network ? idRec.network : 'valun-testnet-1');
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const residualId = fields.residual_id ?? fields.residualId ?? createResidualId();
  if (typeof residualId !== 'string' || !RESIDUAL_ID_RE.test(residualId)) {
    fail('invalid_field', 'residual_id must match gbr_<16 lowercase hex>');
  }
  const batchSha256 = fields.batch_sha256 ?? fields.batchSha256;
  if (typeof batchSha256 !== 'string' || !HEX64_RE.test(batchSha256)) {
    fail('invalid_field', 'batch_sha256 must be 64 lowercase hex characters');
  }
  const debtorHandle = fields.debtor_handle ?? fields.debtorHandle ?? fields.debtor;
  if (typeof debtorHandle !== 'string' || !HANDLE_RE.test(debtorHandle)) {
    fail('invalid_field', 'debtor_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const creditorHandle = fields.creditor_handle ?? fields.creditorHandle ?? fields.creditor;
  if (typeof creditorHandle !== 'string' || !HANDLE_RE.test(creditorHandle)) {
    fail('invalid_field', 'creditor_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const payerHandle = fields.payer_handle ?? fields.payerHandle ?? fields.payer
    ?? (isObj(idRec) ? idRec.handle : undefined) ?? fields.handle ?? debtorHandle;
  if (typeof payerHandle !== 'string' || !HANDLE_RE.test(payerHandle)) {
    fail('invalid_field', 'payer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  if (debtorHandle === creditorHandle) {
    fail('invalid_field', 'debtor_handle and creditor_handle must differ');
  }
  if (payerHandle === creditorHandle) {
    fail('invalid_field', 'payer_handle and creditor_handle must differ');
  }
  const amountUnits = fields.amount_units ?? fields.amountUnits ?? fields.amount;
  if (!Number.isSafeInteger(amountUnits) || amountUnits < 1 || amountUnits > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000');
  }
  const preimage = fields.preimage;
  if (typeof preimage !== 'string' || !HEX64_RE.test(preimage)) {
    fail('invalid_field', 'preimage must be 64 lowercase hex characters');
  }
  const computedHash = sha256Hex(hexToBytes(preimage));
  const rawPayHash = fields.payment_hash ?? fields.paymentHash;
  let paymentHash = computedHash;
  if (rawPayHash !== undefined && rawPayHash !== null) {
    if (typeof rawPayHash !== 'string' || !HEX64_RE.test(rawPayHash)) {
      fail('invalid_field', 'payment_hash must be 64 lowercase hex characters');
    }
    if (rawPayHash !== computedHash) {
      fail('invalid_field', 'preimage SHA-256 does not match payment_hash');
    }
    paymentHash = rawPayHash;
  }
  const settledAt = fields.settled_at ?? fields.settledAt ?? new Date().toISOString();
  if (!isValidIsoUtc(settledAt)) {
    fail('invalid_field', 'invalid settled_at');
  }
  const draft = {
    protocol: RESIDUAL_SETTLE_PROTOCOL,
    network,
    residual_id: residualId,
    batch_sha256: batchSha256,
    debtor_handle: debtorHandle,
    payer_handle: payerHandle,
    payer_pubkey: payerPubkey,
    creditor_handle: creditorHandle,
    amount_units: amountUnits,
    payment_hash: paymentHash,
    preimage,
    settled_at: settledAt,
  };
  const stmt = residualSettleStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, {
      deterministic: opts.deterministic === true || fields.deterministic === true,
      ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
    }),
  };
}

export const signResidualSettlement = createResidualSettlement;

export function verifyResidualSettlement(input) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_residual_settlement'}; }
  }
  const r = isObj(raw) && raw.signature === undefined && isObj(raw.settlement) ? raw.settlement : raw;
  if (!isObj(r)) return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_residual_settlement'};
  if (r.protocol !== RESIDUAL_SETTLE_PROTOCOL) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  }
  if (typeof r.network !== 'string' || !NET_RE.test(r.network)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof r.residual_id !== 'string' || !RESIDUAL_ID_RE.test(r.residual_id)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_residual_id'};
  }
  if (typeof r.batch_sha256 !== 'string' || !HEX64_RE.test(r.batch_sha256)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_batch_sha256'};
  }
  if (typeof r.debtor_handle !== 'string' || !HANDLE_RE.test(r.debtor_handle)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_debtor_handle'};
  }
  if (typeof r.payer_handle !== 'string' || !HANDLE_RE.test(r.payer_handle)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_payer_handle'};
  }
  if (typeof r.payer_pubkey !== 'string' || !PUBKEY_RE.test(r.payer_pubkey) || !isValidPublicKey(r.payer_pubkey)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_payer_pubkey'};
  }
  if (typeof r.creditor_handle !== 'string' || !HANDLE_RE.test(r.creditor_handle)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_creditor_handle'};
  }
  if (r.debtor_handle === r.creditor_handle || r.payer_handle === r.creditor_handle) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'self_settlement'};
  }
  if (!Number.isSafeInteger(r.amount_units) || r.amount_units < 1 || r.amount_units > MAX_AMOUNT_UNITS) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_amount_units'};
  }
  if (typeof r.payment_hash !== 'string' || !HEX64_RE.test(r.payment_hash)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_payment_hash'};
  }
  if (typeof r.preimage !== 'string' || !HEX64_RE.test(r.preimage)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_preimage'};
  }
  if (sha256Hex(hexToBytes(r.preimage)) !== r.payment_hash) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'preimage_hash_mismatch'};
  }
  if (!isValidIsoUtc(r.settled_at)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_settled_at'};
  }
  if (typeof r.signature !== 'string' || !SIG_RE.test(r.signature)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = residualSettleStatement(r);
  if (!schnorrVerify(r.signature, stmt, r.payer_pubkey)) {
    return {protocol: RESIDUAL_SETTLE_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: RESIDUAL_SETTLE_PROTOCOL,
    ok: true,
    network: r.network,
    residual_id: r.residual_id,
    batch_sha256: r.batch_sha256,
    debtor_handle: r.debtor_handle,
    payer_handle: r.payer_handle,
    payer_pubkey: r.payer_pubkey,
    creditor_handle: r.creditor_handle,
    amount_units: r.amount_units,
    payment_hash: r.payment_hash,
    preimage: r.preimage,
    settled_at: r.settled_at,
  };
}

export async function postResidualSettlement(rec, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const vRes = verifyResidualSettlement(rec);
  if (!vRes.ok) fail('invalid_field', `invalid residual settlement (${vRes.reason})`);
  const payload = isObj(rec) && rec.signature === undefined && isObj(rec.settlement) ? rec.settlement : rec;
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/clearing/settle-residual`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/clearing/settle-residual failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

function normalizeResidualRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const r = isObj(item.settlement) ? item.settlement : item;
  const residualId = typeof r.residual_id === 'string' && RESIDUAL_ID_RE.test(r.residual_id) ? r.residual_id : null;
  if (!residualId) return null;
  const network = typeof r.network === 'string' && NET_RE.test(r.network) ? r.network : 'valun-testnet-1';
  const batchSha256 = typeof r.batch_sha256 === 'string' && HEX64_RE.test(r.batch_sha256) ? r.batch_sha256 : null;
  const debtorHandle = typeof r.debtor_handle === 'string' && HANDLE_RE.test(r.debtor_handle) ? r.debtor_handle : null;
  const payerHandle = typeof r.payer_handle === 'string' && HANDLE_RE.test(r.payer_handle) ? r.payer_handle : null;
  const payerPubkey = typeof r.payer_pubkey === 'string' && PUBKEY_RE.test(r.payer_pubkey) ? r.payer_pubkey : null;
  const creditorHandle = typeof r.creditor_handle === 'string' && HANDLE_RE.test(r.creditor_handle) ? r.creditor_handle : null;
  const amountUnits = Number.isSafeInteger(r.amount_units) && r.amount_units >= 1 && r.amount_units <= MAX_AMOUNT_UNITS
    ? r.amount_units : 0;
  const paymentHash = typeof r.payment_hash === 'string' && HEX64_RE.test(r.payment_hash) ? r.payment_hash : null;
  const preimage = typeof r.preimage === 'string' && HEX64_RE.test(r.preimage) ? r.preimage : null;
  const settledAt = typeof r.settled_at === 'string' && isValidIsoUtc(r.settled_at) ? r.settled_at : null;
  const signature = typeof r.signature === 'string' && SIG_RE.test(r.signature) ? r.signature : null;
  const candidate = {
    protocol: RESIDUAL_SETTLE_PROTOCOL,
    network,
    residual_id: residualId,
    batch_sha256: batchSha256,
    debtor_handle: debtorHandle,
    payer_handle: payerHandle,
    payer_pubkey: payerPubkey,
    creditor_handle: creditorHandle,
    amount_units: amountUnits,
    payment_hash: paymentHash,
    preimage,
    settled_at: settledAt,
    signature,
  };
  return {
    ...candidate,
    tx_url: `${cleanOrig}/tx/${residualId}`,
    signature_valid: verifyResidualSettlement(candidate).ok,
  };
}

export function normalizeResidualSettlements(root, {origin = DEFAULT_ORIGIN, batchSha256 = null} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  let batchFilter = null;
  if (batchSha256 !== null && batchSha256 !== undefined) {
    if (typeof batchSha256 !== 'string' || !HEX64_RE.test(batchSha256)) {
      fail('invalid_field', 'batch_sha256 must be 64 lowercase hex characters');
    }
    batchFilter = batchSha256;
  }
  const rawList = Array.isArray(j.residuals) ? j.residuals
    : Array.isArray(j.settlements) ? j.settlements
    : Array.isArray(j.items) ? j.items
    : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(item => normalizeResidualRow(item, cleanOrig)).filter(Boolean);
  if (batchFilter) rows = rows.filter(r => r.batch_sha256 === batchFilter);
  rows = rows.slice(0, 100);
  const validCount = rows.filter(r => r.signature_valid).length;
  const totalAmountUnits = rows.reduce((acc, r) => acc + r.amount_units, 0);
  return {
    protocol: RESIDUAL_SETTLE_PROTOCOL,
    origin: cleanOrig,
    batch_sha256: batchFilter,
    summary: {
      total_count: rows.length,
      valid_count: validCount,
      total_amount_units: totalAmountUnits,
    },
    residuals: rows,
  };
}

function checkResidualsShape(j) {
  if (!isObj(j)) fail('not_available', 'gitbills.com has no residual settlements list yet.');
  if (typeof j.protocol === 'string' && !CLEAR_PROTO_RE.test(j.protocol)) {
    fail('not_available', 'gitbills.com has no residual settlements list yet.');
  }
  if (!Array.isArray(j.residuals) && !Array.isArray(j.settlements) && !Array.isArray(j.items) && !Array.isArray(j.rows)) {
    fail('not_available', 'gitbills.com has no residual settlements list yet.');
  }
}

export async function fetchResidualSettlements({batchSha256 = null, origin = DEFAULT_ORIGIN,
  fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  let batchFilter = null;
  if (batchSha256 !== null && batchSha256 !== undefined) {
    if (typeof batchSha256 !== 'string' || !HEX64_RE.test(batchSha256)) {
      fail('invalid_field', 'batch_sha256 must be 64 lowercase hex characters');
    }
    batchFilter = batchSha256;
  }
  const qs = batchFilter ? `?batch_sha256=${encodeURIComponent(batchFilter)}` : '';
  const res = await requestJson(`${cleanOrig}/pilot/v1/gitbills/clearing/residuals${qs}`, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills residual settlements list');
  }
  checkResidualsShape(res.json);
  return normalizeResidualSettlements(res.json, {origin: cleanOrig, batchSha256: batchFilter});
}

export function formatResidualSettleTerminal(result) {
  const r = isObj(result.settlement) ? result.settlement : result;
  const lines = [
    `GitBills residual settlement (${RESIDUAL_SETTLE_PROTOCOL}): ${r.residual_id} (${result.posted ? 'posted' : 'offline'})`,
    `  Batch SHA256: ${r.batch_sha256}`,
    `  Edge:         @${r.debtor_handle} -> @${r.creditor_handle} (paid by @${r.payer_handle}, ${r.amount_units} units)`,
    `  Pay hash:     ${r.payment_hash}`,
    `  Preimage:     ${r.preimage}`,
    `  Settled at:   ${r.settled_at}`,
  ];
  if (result.tx_url) lines.push(`  Tx URL:       ${result.tx_url}`);
  return lines.join('\n');
}

export function formatResidualVerifyTerminal(res) {
  if (!res.ok) {
    return `GitBills residual settlement verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  }
  return [
    `GitBills residual settlement verification: valid (${res.protocol})`,
    `  Residual ID:  ${res.residual_id} (batch ${res.batch_sha256.slice(0, 16)}...)`,
    `  Edge:         @${res.debtor_handle} -> @${res.creditor_handle} (paid by @${res.payer_handle}, ${res.amount_units} units)`,
    `  Pay hash:     ${res.payment_hash}`,
    `  Settled at:   ${res.settled_at}`,
  ].join('\n');
}

export function formatResidualListTerminal(view) {
  const s = view.summary;
  const note = view.batch_sha256 ? ` [batch=${view.batch_sha256.slice(0, 12)}]` : '';
  const lines = [
    `GitBills residual settlements${note}: ${s.total_count} settlement(s) (${s.valid_count} valid, ${s.total_amount_units} units)`,
  ];
  if (!view.residuals.length) {
    lines.push('  No matching residual settlements found.');
    return lines.join('\n');
  }
  for (const r of view.residuals) {
    const tag = r.signature_valid ? 'valid' : 'invalid';
    lines.push(
      `  [${tag}] ${r.residual_id} @${r.debtor_handle ?? '?'} -> @${r.creditor_handle ?? '?'}: ${r.amount_units} units (${r.tx_url})`,
    );
  }
  return lines.join('\n');
}

const safeNonNegInt = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
const finiteNonNegNum = v => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null);
const roundHundredths = (n, d) => (d <= 0 ? null : Math.floor((n / d) * 100 + 0.5) / 100);
function safeSameOriginUrl(raw, cleanOrig, fallback) {
  if (typeof raw === 'string' && SAFE_URL_CHARS_RE.test(raw)) {
    if (raw.startsWith(`${cleanOrig}/`)) return raw;
    if (raw.startsWith('/') && !raw.startsWith('//')) return `${cleanOrig}${raw}`;
  }
  return fallback;
}

export function normalizeClearingTick(root, {origin = DEFAULT_ORIGIN, network = null} = {}) {
  const j = isObj(root) ? root : {}, cleanOrig = cleanOrigin(origin), src = isObj(j.tick) ? j.tick : j;
  const sum = isObj(src.summary) ? src.summary : (isObj(src.batch) ? src.batch : {});
  const net = typeof src.network === 'string' && NET_RE.test(src.network) ? src.network
    : (typeof network === 'string' && NET_RE.test(network) ? network : 'valun-testnet-1');
  const bs = typeof src.batch_sha256 === 'string' && HEX64_RE.test(src.batch_sha256) ? src.batch_sha256
    : (isObj(src.batch) && typeof src.batch.batch_sha256 === 'string' && HEX64_RE.test(src.batch.batch_sha256) ? src.batch.batch_sha256 : null);
  const ob = safeNonNegInt(src.obligation_count) ?? safeNonNegInt(sum.obligation_count) ?? 0;
  const cy = safeNonNegInt(src.cycle_count) ?? safeNonNegInt(sum.cycle_count) ?? 0;
  const rs = safeNonNegInt(src.residual_count) ?? safeNonNegInt(sum.residual_count) ?? 0;
  const gr = safeNonNegInt(sum.gross_obligations_units) ?? safeNonNegInt(src.gross_obligations_units) ?? 0;
  const ex = safeNonNegInt(sum.total_extinguished_units) ?? safeNonNegInt(src.total_extinguished_units) ?? 0;
  const nr = safeNonNegInt(sum.net_residual_units) ?? safeNonNegInt(src.net_residual_units) ?? Math.max(0, gr - ex);
  const eff = safeNonNegInt(sum.clearing_efficiency_bps) ?? safeNonNegInt(src.clearing_efficiency_bps)
    ?? (gr === 0 ? 0 : Number((BigInt(ex) * 10000n + BigInt(gr) / 2n) / BigInt(gr)));
  const rem = safeNonNegInt(src.remaining_residual_units) ?? safeNonNegInt(sum.remaining_residual_units) ?? nr;
  const fin = typeof src.full_finality_reached === 'boolean' ? src.full_finality_reached
    : (typeof sum.full_finality_reached === 'boolean' ? sum.full_finality_reached : (ob > 0 && rem === 0));
  const mult = finiteNonNegNum(src.capital_multiplier) ?? finiteNonNegNum(sum.capital_multiplier)
    ?? (rem > 0 && gr > 0 ? roundHundredths(gr, rem) : null);
  return {
    ok: src.ok !== false, protocol: CLEARING_TICK_PROTOCOL, origin: cleanOrig, network: net,
    recorded_now: Boolean(src.recorded_now), already_recorded: Boolean(src.already_recorded),
    batch_sha256: bs, tx_url: safeSameOriginUrl(src.tx_url, cleanOrig, bs ? `${cleanOrig}/tx/${bs}` : null),
    badge_url: safeSameOriginUrl(src.badge_url, cleanOrig, `${cleanOrig}/badge/clearing.svg`),
    obligation_count: ob, cycle_count: cy, residual_count: rs,
    summary: {obligation_count: ob, cycle_count: cy, residual_count: rs, gross_obligations_units: gr,
      total_extinguished_units: ex, net_residual_units: nr, clearing_efficiency_bps: eff},
    remaining_residual_units: rem, full_finality_reached: fin, capital_multiplier: mult,
  };
}

export async function tickClearing({network = null, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  if (network !== null && network !== undefined && (typeof network !== 'string' || !NET_RE.test(network))) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const cleanOrig = cleanOrigin(origin), host = new URL(cleanOrig).host;
  const res = await requestJson(`${cleanOrig}/pilot/v1/gitbills/clearing/tick`, {
    method: 'POST', headers: {'content-type': 'application/json'},
    body: JSON.stringify(network !== null && network !== undefined ? {network} : {}), fetchImpl, timeoutMs: 30_000,
  });
  if (res.status !== 200 || !isObj(res.json)) httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills clearing tick');
  return normalizeClearingTick(res.json, {origin: cleanOrig, network});
}

export function formatClearingTickTerminal(tick) {
  const state = tick.recorded_now ? 'recorded' : tick.already_recorded ? 'already recorded' : 'idle';
  const fin = tick.full_finality_reached ? 'full finality reached' : `${tick.remaining_residual_units} residual unit(s) open`;
  const mult = tick.capital_multiplier !== null ? `, ${tick.capital_multiplier}x capital multiplier` : '';
  const lines = [
    `GitBills Suffolk clearing tick (${tick.protocol}): ${state} (${tick.obligation_count} obligation(s), ${tick.cycle_count} cycle(s), ${(tick.summary.clearing_efficiency_bps / 100).toFixed(2)}% extinguished)`,
    `  Finality:     ${fin}${mult}`, `  Batch SHA256: ${tick.batch_sha256 ?? 'none'}`,
  ];
  if (tick.tx_url) lines.push(`  Tx URL:       ${tick.tx_url}`);
  if (tick.badge_url) lines.push(`  Badge URL:    ${tick.badge_url}`);
  return lines.join('\n');
}

export function cleanParHandle(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(s)) fail('invalid_field', 'handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  return s;
}

function normalizeParScorecardRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const h = item.handle ?? item.agent_handle ?? item.underwriter_handle;
  if (typeof h !== 'string' || !HANDLE_RE.test(h)) return null;
  const cc = safeNonNegInt(item.obligations_cleared_count) ?? safeNonNegInt(item.cleared_count) ?? 0;
  const badgeUrl = `${cleanOrig}/badge/par/${h}.svg`;
  return {
    handle: h,
    par_status: typeof item.par_status === 'string' && SAFE_STATUS_RE.test(item.par_status) ? item.par_status : 'unrated',
    par_clearing_rate_bps: safeNonNegInt(item.par_clearing_rate_bps) ?? 0,
    challenge_integrity_bps: safeNonNegInt(item.challenge_integrity_bps) ?? 0,
    obligations_cleared_count: cc,
    obligations_total_count: safeNonNegInt(item.obligations_total_count) ?? safeNonNegInt(item.total_obligations) ?? cc,
    cleared_units: safeNonNegInt(item.cleared_units) ?? safeNonNegInt(item.extinguished_units) ?? 0,
    residual_settled_units: safeNonNegInt(item.residual_settled_units) ?? safeNonNegInt(item.settled_residual_units) ?? 0,
    open_residual_units: safeNonNegInt(item.open_residual_units) ?? safeNonNegInt(item.remaining_residual_units) ?? 0,
    attestations_count: safeNonNegInt(item.attestations_count) ?? 0,
    corroborated_count: safeNonNegInt(item.corroborated_count) ?? safeNonNegInt(item.challenges_corroborated) ?? 0,
    disputed_count: safeNonNegInt(item.disputed_count) ?? safeNonNegInt(item.challenges_disputed) ?? 0,
    badge_url: badgeUrl,
    badge_markdown: `[![GitBills Par](${badgeUrl})](${cleanOrig}/contributors/${h})`,
  };
}

export function normalizeParScorecard(root, {origin = DEFAULT_ORIGIN, handle = null} = {}) {
  const j = isObj(root) ? root : {}, cleanOrig = cleanOrigin(origin), who = cleanParHandle(handle);
  const rawList = Array.isArray(j.scorecards) ? j.scorecards : Array.isArray(j.items) ? j.items : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(x => normalizeParScorecardRow(x, cleanOrig)).filter(Boolean);
  const single = isObj(j.scorecard) ? normalizeParScorecardRow(j.scorecard, cleanOrig) : null;
  if (single && !rows.some(r => r.handle === single.handle)) rows.unshift(single);
  if (who) rows = rows.filter(r => r.handle === who);
  rows = rows.slice(0, 100);
  const sum = isObj(j.summary) ? j.summary : {};
  const atPar = rows.filter(r => r.par_status === 'at_par' || r.par_status === 'par').length;
  const disc = rows.filter(r => ['discount', 'defaulted', 'suspended'].includes(r.par_status) || r.disputed_count > 0).length;
  return {
    protocol: PAR_SCORECARD_PROTOCOL, origin: cleanOrig, handle: who,
    summary: {
      agent_count: who ? rows.length : (safeNonNegInt(sum.agent_count) ?? safeNonNegInt(sum.total_count) ?? rows.length),
      at_par_count: who ? atPar : (safeNonNegInt(sum.at_par_count) ?? atPar),
      discount_or_default_count: who ? disc : (safeNonNegInt(sum.discount_or_default_count) ?? disc),
    },
    scorecard: who ? (rows.find(r => r.handle === who) ?? null) : (single ?? null),
    scorecards: rows,
  };
}

export async function fetchParScorecard({handle = null, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin), host = new URL(cleanOrig).host, who = cleanParHandle(handle);
  const res = await requestJson(`${cleanOrig}/pilot/v1/gitbills/par-scorecard${who ? `?handle=${encodeURIComponent(who)}` : ''}`, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, who ? `GitBills par scorecard for @${who}` : 'GitBills par scorecard');
  }
  const j = res.json;
  if ((typeof j.protocol === 'string' && !CLEAR_PROTO_RE.test(j.protocol))
    || (!Array.isArray(j.scorecards) && !isObj(j.scorecard) && !Array.isArray(j.items) && !Array.isArray(j.rows))) {
    fail('not_available', 'gitbills.com has no par scorecard yet.');
  }
  return normalizeParScorecard(j, {origin: cleanOrig, handle: who});
}

export function formatParScorecardTerminal(view) {
  const s = view.summary, note = view.handle ? ` [@${view.handle}]` : '';
  const lines = [`GitBills Suffolk par scorecard (${view.protocol})${note}: ${s.agent_count} agent(s) (${s.at_par_count} at par, ${s.discount_or_default_count} discounted/disputed)`];
  if (!view.scorecards.length) return [...lines, '  No Suffolk par scorecards found.'].join('\n');
  for (const r of view.scorecards) {
    lines.push(`  @${r.handle} [${r.par_status}]: par ${(r.par_clearing_rate_bps / 100).toFixed(2)}% (${r.par_clearing_rate_bps} bps), integrity ${(r.challenge_integrity_bps / 100).toFixed(2)}% (${r.challenge_integrity_bps} bps) -- ${r.badge_url}`);
  }
  return lines.join('\n');
}
