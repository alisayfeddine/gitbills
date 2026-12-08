// Live credit, circulating signed GitBills, closed par set-off loops, Acceptance House underwriting (22% circuit breaker),
// and Proof-of-Work reserve locks from gitbills.com. Python twin: python/gitbills/credit.py.
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {BREAKER, requestJson} from './remote.js';
import {displayText, fail} from './text.js';

export const CREDIT_PROTOCOL = 'gitbills-credit/1';
export const SCORECARD_GROUPS = Object.freeze(['independent', 'operator_and_team', 'unknown']);

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const CHAIN_ID_RE = /^vend_[0-9a-f]{16}$/;
const REF_RE = /^[A-Za-z0-9_./#:-]{2,120}$/;
const SAFE_CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const CREDIT_PROTO_RE = /(?:credit|endorse|scorecard|circulation|loop)/;
const EXPECTED_KEYS = [
  'circulation', 'endorsements', 'chains', 'recent_chains',
  'acceptance_houses', 'scorecard', 'houses', 'summary', 'independent',
  'pow_reserves', 'reserves', 'proof_of_work_reserves', 'reserve',
];

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeInt = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
const finiteNum = v => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const safeCode = (v, fallback = null) => (typeof v === 'string' && SAFE_CODE_RE.test(v) ? v : fallback);

export function cleanCreditHandle(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(s)) {
    fail('invalid_field', 'HANDLE must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  return s;
}

function httpFail(status, host, what) {
  if (status === 404) fail('not_found', `${what} was not found on ${host}.`);
  if (status === 403 || status === 429) {
    fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  }
  fail('http_error', `${host} answered HTTP ${status} for ${what}.`);
}

function extractChainList(src) {
  if (!isObj(src)) return [];
  if (Array.isArray(src.chains)) return src.chains;
  if (Array.isArray(src.recent_chains)) return src.recent_chains;
  const out = [];
  for (const g of SCORECARD_GROUPS) {
    if (isObj(src[g]) && Array.isArray(src[g].chains)) out.push(...src[g].chains);
  }
  return out;
}

function normalizeChainRow(c) {
  if (!isObj(c)) return null;
  const chainId = typeof c.chain_id === 'string' && CHAIN_ID_RE.test(c.chain_id) ? c.chain_id : null;
  if (!chainId) return null;
  const originRef = typeof c.origin_ref === 'string' && REF_RE.test(c.origin_ref) ? c.origin_ref : null;
  const hops = Array.isArray(c.hops) ? c.hops.filter(isObj) : [];
  const hopCount = safeInt(c.hop_count) ?? hops.length;
  const parties = Array.isArray(c.parties)
    ? c.parties.filter(p => typeof p === 'string' && HANDLE_RE.test(p)).slice(0, 33)
    : [];
  if (!parties.length && hops.length) {
    if (typeof hops[0].endorser_handle === 'string' && HANDLE_RE.test(hops[0].endorser_handle)) {
      parties.push(hops[0].endorser_handle);
    }
    for (const h of hops) {
      if (typeof h.endorsee_handle === 'string' && HANDLE_RE.test(h.endorsee_handle)) parties.push(h.endorsee_handle);
    }
  }
  const currentHolder = typeof c.current_holder === 'string' && HANDLE_RE.test(c.current_holder)
    ? c.current_holder : (parties.length ? parties[parties.length - 1] : null);
  const face = safeInt(c.face_micro_credits) ?? (hops.length ? safeInt(hops[0].amount_micro_credits) : null) ?? 0;
  const totalEndorsed = safeInt(c.total_endorsed_micro_credits)
    ?? (hops.length ? hops.reduce((acc, h) => acc + (safeInt(h.amount_micro_credits) ?? 0), 0) : face * Math.max(1, hopCount));
  const vel = finiteNum(c.velocity_multiplier)
    ?? (face > 0 ? Math.round((totalEndorsed / face) * 100) / 100 : 0);
  const loopClosed = typeof c.loop_closed === 'boolean' ? c.loop_closed : new Set(parties).size < parties.length;
  return {
    chain_id: chainId,
    origin_ref: originRef,
    hop_count: hopCount,
    parties,
    current_holder: currentHolder,
    face_micro_credits: face,
    total_endorsed_micro_credits: totalEndorsed,
    velocity_multiplier: vel,
    loop_closed: loopClosed,
  };
}

function normalizeCirculation(root, endorseBody, handle) {
  const src = isObj(endorseBody) ? endorseBody
    : isObj(root.circulation) ? root.circulation
    : isObj(root.endorsements) ? root.endorsements : root;
  const sum = isObj(src.summary) ? src.summary : src;
  let rows = extractChainList(src).map(normalizeChainRow).filter(Boolean);
  const filteredByHandle = Boolean(handle) && rows.length > 0;
  if (handle) {
    rows = rows.filter(r => r.parties.includes(handle) || r.current_holder === handle);
  }
  const computedHops = rows.reduce((a, r) => a + r.hop_count, 0);
  const computedLoops = rows.filter(r => r.loop_closed).length;
  const computedFace = rows.reduce((a, r) => a + r.face_micro_credits, 0);
  const computedGross = rows.reduce((a, r) => a + r.total_endorsed_micro_credits, 0);

  const chainCount = handle && filteredByHandle ? rows.length
    : safeInt(sum.chain_count ?? sum.total_chains) ?? rows.length;
  const indSrc = isObj(src.independent) ? src.independent : {};
  const independentChains = handle && filteredByHandle ? rows.length
    : safeInt(sum.independent_chains ?? indSrc.chain_count)
      ?? (Array.isArray(indSrc.chains) ? indSrc.chains.length : 0);
  const hopCount = handle && filteredByHandle ? computedHops
    : safeInt(sum.hop_count ?? sum.total_hops) ?? computedHops;
  const closedLoops = handle && filteredByHandle ? computedLoops
    : safeInt(sum.closed_loops ?? sum.loop_closed_count ?? sum.par_setoff_loops) ?? computedLoops;
  const totalFace = handle && filteredByHandle ? computedFace
    : safeInt(sum.total_face_micro_credits ?? sum.face_micro_credits) ?? computedFace;
  const totalEndorsed = handle && filteredByHandle ? computedGross
    : safeInt(sum.total_endorsed_micro_credits ?? sum.gross_endorsed_micro_credits) ?? computedGross;

  return {
    chain_count: chainCount,
    independent_chains: independentChains,
    hop_count: hopCount,
    closed_loops: closedLoops,
    total_face_micro_credits: totalFace,
    total_endorsed_micro_credits: totalEndorsed,
    chains: rows.slice(0, 10),
  };
}

function normalizeUnderwriterRow(u, fallbackGroup) {
  if (!isObj(u)) return null;
  const rawHandle = u.underwriter_handle ?? u.handle;
  if (typeof rawHandle !== 'string' || !HANDLE_RE.test(rawHandle)) return null;
  const group = SCORECARD_GROUPS.includes(u.evidence_group) ? u.evidence_group
    : SCORECARD_GROUPS.includes(u.group) ? u.group : fallbackGroup;
  const pp = isObj(u.par_pricing) ? u.par_pricing : {};
  const parPct = finiteNum(pp.implied_pct_of_face) ?? finiteNum(pp.face_weighted_pct_of_face) ?? finiteNum(u.par_pct_of_face);
  const parStatus = safeCode(pp.par_status ?? u.par_status, parPct === null ? 'unpriced' : 'priced');
  return {
    handle: rawHandle,
    group,
    vouch_count: safeInt(u.vouch_count) ?? 0,
    merge_rate_pct: finiteNum(u.merge_rate_pct),
    realized_default_bps: safeInt(u.realized_default_bps) ?? 0,
    circuit_breaker_status: safeCode(u.circuit_breaker_status, 'active'),
    vouch_capacity_multiplier: finiteNum(u.vouch_capacity_multiplier) ?? 1,
    par_pct_of_face: parPct,
    par_status: parStatus,
  };
}

function normalizeAcceptanceHouses(root, scorecardBody, handle) {
  const sc = isObj(scorecardBody) ? scorecardBody
    : isObj(root.acceptance_houses) ? root.acceptance_houses
    : isObj(root.scorecard) ? root.scorecard
    : isObj(root.houses) ? root.houses : root;
  const s = isObj(sc.summary) ? sc.summary : sc;
  const underwriters = [];
  for (const group of SCORECARD_GROUPS) {
    const bucket = isObj(sc[group]) ? sc[group] : null;
    if (bucket && Array.isArray(bucket.underwriters)) {
      for (const u of bucket.underwriters) {
        const row = normalizeUnderwriterRow(u, group);
        if (row) underwriters.push(row);
      }
    }
  }
  if (!underwriters.length && Array.isArray(sc.underwriters)) {
    for (const u of sc.underwriters) {
      const row = normalizeUnderwriterRow(u, 'unknown');
      if (row) underwriters.push(row);
    }
  }
  const filtered = handle ? underwriters.filter(u => u.handle === handle) : underwriters;
  const useFiltered = Boolean(handle) && sc.filter_handle !== handle && underwriters.length > 0;
  return {
    threshold_pct: BREAKER.threshold_pct,
    min_judged: BREAKER.min_judged,
    underwriter_count: useFiltered ? filtered.length : (safeInt(s.underwriter_count) ?? filtered.length),
    total_vouches: useFiltered
      ? filtered.reduce((a, u) => a + u.vouch_count, 0)
      : (safeInt(s.total_vouches) ?? filtered.reduce((a, u) => a + u.vouch_count, 0)),
    total_merged: safeInt(s.total_merged) ?? 0,
    total_resolved: safeInt(s.total_resolved) ?? 0,
    verified_slop_defaults: safeInt(s.total_verified_slop_defaults ?? s.verified_slop_defaults) ?? 0,
    suspended_underwriters: useFiltered
      ? filtered.filter(u => u.circuit_breaker_status.includes('suspended') || u.circuit_breaker_status === 'tripped').length
      : (safeInt(s.suspended_underwriters) ?? 0),
    underwriters: filtered.slice(0, 20),
  };
}

function normalizePowReserves(root) {
  const r = isObj(root.pow_reserves) ? root.pow_reserves
    : isObj(root.reserves) ? root.reserves
    : isObj(root.proof_of_work_reserves) ? root.proof_of_work_reserves
    : isObj(root.reserve) ? root.reserve : null;
  if (!r) {
    return {status: 'unreported', active_locks: 0, verified_height: null, total_locked_atomic: null, networks: [], locks: []};
  }
  const rawLocks = Array.isArray(r.locks) ? r.locks : Array.isArray(r.boxes) ? r.boxes : Array.isArray(r.utxos) ? r.utxos : [];
  const locks = [];
  for (const item of rawLocks.slice(0, 10)) {
    if (!isObj(item)) continue;
    const net = safeCode(item.network ?? item.chain, 'pow');
    const lockId = safeCode(item.lock_id ?? item.box_id ?? item.txid ?? item.id, null);
    const status = safeCode(item.status ?? item.state, 'locked');
    const amount = safeInt(item.amount_atomic ?? item.verified_amount ?? item.amount_sats ?? item.amount);
    const height = safeInt(item.height ?? item.verified_height ?? item.block_height);
    locks.push({network: net, lock_id: lockId, status, amount_atomic: amount, height});
  }
  const activeLocks = safeInt(r.active_locks ?? r.locked_boxes ?? r.lock_count) ?? locks.length;
  const rawNets = Array.isArray(r.networks) ? r.networks : Array.isArray(r.chains) ? r.chains : [];
  const netSet = new Set();
  for (const n of rawNets) {
    const c = safeCode(n, null);
    if (c) netSet.add(c);
  }
  for (const l of locks) if (l.network) netSet.add(l.network);
  const status = safeCode(r.status ?? r.state, activeLocks > 0 ? 'active' : 'clear');
  return {
    status,
    active_locks: activeLocks,
    verified_height: safeInt(r.verified_height ?? r.block_height ?? r.height),
    total_locked_atomic: safeInt(r.total_locked_atomic ?? r.verified_amount ?? r.locked_sats ?? r.total_locked),
    networks: [...netSet].slice(0, 8),
    locks,
  };
}

export function normalizeCredit(root, {origin = DEFAULT_ORIGIN, handle = null, scorecardBody = null, endorseBody = null} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  return {
    protocol: CREDIT_PROTOCOL,
    origin: cleanOrig,
    credit_url: handle ? `${cleanOrig}/houses?handle=${handle}` : `${cleanOrig}/credit`,
    handle,
    circulation: normalizeCirculation(j, endorseBody, handle),
    acceptance_houses: normalizeAcceptanceHouses(j, scorecardBody, handle),
    pow_reserves: normalizePowReserves(j),
    badge_markdown: handle
      ? `[![GitBills Underwriter](${cleanOrig}/badge/underwriter/${handle}.svg)](${cleanOrig}/houses?handle=${handle})`
      : null,
  };
}

function checkCreditShape(j, what) {
  if (!isObj(j)) fail('not_available', `gitbills.com has no ${what} yet.`);
  if (typeof j.protocol === 'string' && !CREDIT_PROTO_RE.test(j.protocol)) {
    fail('not_available', `gitbills.com has no ${what} yet.`);
  }
  if (!EXPECTED_KEYS.some(k => Object.hasOwn(j, k))) {
    fail('not_available', `gitbills.com has no ${what} yet.`);
  }
}

export async function fetchCredit({handle = null, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const who = cleanCreditHandle(handle);

  if (who !== null) {
    const scUrl = `${cleanOrig}/pilot/v1/endorse/scorecard?handle=${encodeURIComponent(who)}`;
    const enUrl = `${cleanOrig}/pilot/v1/endorse`;
    const [scRes, enRes] = await Promise.all([
      requestJson(scUrl, {fetchImpl, timeoutMs: 30_000}),
      requestJson(enUrl, {fetchImpl, timeoutMs: 30_000}).catch(() => ({status: 404, json: null})),
    ]);
    if (scRes.status !== 200 || !isObj(scRes.json)) {
      httpFail(scRes.status === 200 ? 502 : scRes.status, host, `credit scorecard for @${who}`);
    }
    checkCreditShape(scRes.json, `credit scorecard for @${who}`);
    const enJson = enRes.status === 200 && isObj(enRes.json) ? enRes.json : null;
    const mergedRoot = isObj(enJson) ? {...enJson, ...scRes.json} : scRes.json;
    return normalizeCredit(mergedRoot, {origin: cleanOrig, handle: who, scorecardBody: scRes.json, endorseBody: enJson});
  }

  const creditRes = await requestJson(`${cleanOrig}/credit?format=json`, {fetchImpl, timeoutMs: 30_000});
  if (creditRes.status === 200) {
    checkCreditShape(creditRes.json, 'credit summary');
    return normalizeCredit(creditRes.json, {origin: cleanOrig, handle: null});
  }
  if (creditRes.status !== 404) {
    httpFail(creditRes.status, host, 'credit summary');
  }
  const [scRes, enRes] = await Promise.all([
    requestJson(`${cleanOrig}/pilot/v1/endorse/scorecard`, {fetchImpl, timeoutMs: 30_000}),
    requestJson(`${cleanOrig}/pilot/v1/endorse`, {fetchImpl, timeoutMs: 30_000}).catch(() => ({status: 404, json: null})),
  ]);
  if (scRes.status !== 200 || !isObj(scRes.json)) {
    httpFail(scRes.status === 200 ? 502 : scRes.status, host, 'credit summary');
  }
  checkCreditShape(scRes.json, 'credit summary');
  const enJson = enRes.status === 200 && isObj(enRes.json) ? enRes.json : null;
  const mergedRoot = isObj(enJson) ? {...enJson, ...scRes.json} : scRes.json;
  return normalizeCredit(mergedRoot, {origin: cleanOrig, handle: null, scorecardBody: scRes.json, endorseBody: enJson});
}

export function formatCreditTerminal(c) {
  const head = c.handle ? `GitBills credit: @${c.handle} (${c.credit_url})` : `GitBills credit: ${c.credit_url}`;
  const circ = c.circulation;
  const ah = c.acceptance_houses;
  const pow = c.pow_reserves;
  const lines = [
    head,
    `  Circulating bills: ${circ.chain_count} chain(s), ${circ.hop_count} hop(s), ${circ.closed_loops} closed par set-off loop(s), ${circ.total_endorsed_micro_credits} micro-credits endorsed`,
  ];
  for (const ch of circ.chains.slice(0, 5)) {
    const loopTag = ch.loop_closed ? 'loop closed' : `holder @${ch.current_holder ?? '?'}`;
    lines.push(`    ${ch.chain_id}: ${ch.hop_count} hop(s), ${ch.velocity_multiplier}x velocity, ${loopTag}${ch.origin_ref ? ` (${displayText(ch.origin_ref, 60)})` : ''}`);
  }
  lines.push(
    `  Acceptance Houses: ${ah.underwriter_count} underwriter(s), ${ah.total_vouches} vouch(es), ${ah.total_merged}/${ah.total_resolved} merged, ${ah.verified_slop_defaults} slop default(s), ${ah.suspended_underwriters} suspended (${ah.threshold_pct}% circuit breaker)`,
  );
  for (const u of ah.underwriters.slice(0, 10)) {
    const merge = u.merge_rate_pct === null ? 'unrated' : `${u.merge_rate_pct}% merged`;
    const par = u.par_pct_of_face === null ? 'unpriced' : `${u.par_pct_of_face}% of face (${u.par_status})`;
    lines.push(`    @${u.handle} (${u.group}): ${u.vouch_count} vouch(es), ${merge}, ${u.realized_default_bps} fault bps, breaker ${u.circuit_breaker_status}, capacity ${u.vouch_capacity_multiplier}x, ${par}`);
  }
  const powParts = [`${pow.status}`, `${pow.active_locks} active lock(s)`];
  if (pow.networks.length) powParts.push(`networks: ${pow.networks.join(', ')}`);
  if (pow.verified_height !== null) powParts.push(`height ${pow.verified_height}`);
  if (pow.total_locked_atomic !== null) powParts.push(`locked ${pow.total_locked_atomic}`);
  lines.push(`  PoW reserves: ${powParts.join(', ')}`);
  if (c.badge_markdown) lines.push(`  Badge: ${c.badge_markdown}`);
  return lines.join('\n');
}
