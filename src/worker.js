// Autonomous Proof-of-Useful-Work Worker (gitbills worker, gitbills-worker-feed/1). Python twin: python/gitbills/worker.py.
import fs from 'node:fs';
import path from 'node:path';
import {computeCommandSha256, createAttestationFromProof, fetchAttestations, normalizeAttestations,
  postAttestation, verifyAttestation} from './attest.js';
import {cleanBillRepo, fetchScoutBills, normalizeScoutBills} from './bill.js';
import {fetchChallenges, runChallenge} from './challenge.js';
import {CLEARING_TICK_PROTOCOL, fetchClearing, tickClearing} from './clear.js';
import {ZERO_HASH} from './endorse.js';
import {DEFAULT_HOUSE_CAP_UNITS, HOUSE_PROTOCOL, createHouse, postHouse} from './house.js';
import {HANDLE_RE, initIdentity, loadIdentity} from './identity.js';
import {READ_ERRORS, safeReadFile} from './local.js';
import {OBSERVATION_VERDICTS, compareVerifyRequests, createObservationFromProof, fetchVerifyRequests,
  normalizeVerifyRequests, postObservation} from './observatory.js';
import {compareReviewRequests, fetchReviewRequests, normalizeReviewRequests} from './review.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {provePullRequest} from './prove.js';
import {requestJson} from './remote.js';
import {resolveSandboxMode, validateRoBinds} from './sandbox.js';
import {compareScoutBills, discoverScoutBills, runScoutMiner, tryLoadOptionalIdentity} from './scout.js';
import {GitBillsError, decodeUtf8, displayText, fail} from './text.js';

export const WORKER_FEED_PROTOCOL = 'gitbills-worker-feed/1';
const HEX64_RE = /^[0-9a-f]{64}$/;
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const WORKER_PROTO_RE = /(?:worker|feed|scout|pilot|gitbills)/i;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const nonNegInt = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);
const isDir = p => { try { return fs.statSync(p).isDirectory(); } catch { return false; } };

function httpFail(status, host) {
  if (status === 404) fail('not_found', `GitBills worker feed was not found on ${host}.`);
  if (status === 403 || status === 429) {
    fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  }
  fail('http_error', `${host} answered HTTP ${status} for GitBills worker feed.`);
}

function cleanViewer(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(s)) fail('invalid_field', 'viewer must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  return s;
}

const isSelf = (h, pk, vh, vpk) => Boolean((vh && h === vh) || (vpk && typeof pk === 'string' && pk.toLowerCase() === vpk.toLowerCase()));

function normalizeClearingWindow(raw) {
  const cw = isObj(raw) ? raw : {};
  const ob = nonNegInt(cw.obligation_count) ?? 0, cy = nonNegInt(cw.cycle_count) ?? 0, rs = nonNegInt(cw.residual_count) ?? 0;
  const gr = nonNegInt(cw.gross_obligations_units) ?? 0, ex = nonNegInt(cw.total_extinguished_units) ?? 0;
  const nr = nonNegInt(cw.net_residual_units) ?? Math.max(0, gr - ex);
  const eff = nonNegInt(cw.clearing_efficiency_bps) ?? (gr === 0 ? 0 : Number((BigInt(ex) * 10000n + BigInt(gr) / 2n) / BigInt(gr)));
  return {
    clearable_now: typeof cw.clearable_now === 'boolean' ? cw.clearable_now : cy > 0,
    obligation_count: ob, cycle_count: cy, residual_count: rs, gross_obligations_units: gr,
    total_extinguished_units: ex, net_residual_units: nr, clearing_efficiency_bps: eff,
    batch_sha256: typeof cw.batch_sha256 === 'string' && HEX64_RE.test(cw.batch_sha256) ? cw.batch_sha256 : null,
  };
}

export function normalizeWorkerFeed(root, {origin = DEFAULT_ORIGIN, viewerHandle = null, viewerPubkey = null,
  repo = null, limit = 20, source = 'worker_feed', filterSelf = true} = {}) {
  const j = isObj(root) ? root : {}, cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const rawScouts = Array.isArray(j.open_scout_bills) ? j.open_scout_bills : Array.isArray(j.scout_bills) ? j.scout_bills : [];
  const scoutRows = normalizeScoutBills({scout_bills: rawScouts}, {origin: cleanOrig, repo: repoFilter, status: 'open'}).scout_bills
    .filter(b => b.status === 'open' && (b.signature === null || b.signature_valid)
      && (!filterSelf || !isSelf(b.issuer_handle, b.issuer_pubkey, viewerHandle, viewerPubkey)))
    .map(b => ({...b, tx_url: `${cleanOrig}/tx/${b.scout_bill_id}`}))
    .sort(compareScoutBills)
    .slice(0, limit);
  const rawAtts = Array.isArray(j.unchallenged_attestations) ? j.unchallenged_attestations : Array.isArray(j.attestations) ? j.attestations : [];
  const attRows = normalizeAttestations({attestations: rawAtts}, {origin: cleanOrig, repo: repoFilter}).attestations
    .filter(a => (a.signature === null || a.signature_valid)
      && (!filterSelf || !isSelf(a.attester_handle, a.attester_pubkey, viewerHandle, viewerPubkey)))
    .map(a => ({...a, tx_url: `${cleanOrig}/tx/${a.attestation_id}`}))
    .slice(0, limit);
  const rawReqs = Array.isArray(j.verification_requests) ? j.verification_requests
    : Array.isArray(j.verify_requests) ? j.verify_requests : [];
  const reqRows = normalizeVerifyRequests({verify_requests: rawReqs}, {origin: cleanOrig, repo: repoFilter, status: 'open', limit: 100})
    .verify_requests
    .filter(r => r.status === 'open' && (r.signature === null || r.signature_valid)
      && (!filterSelf || !isSelf(r.requester_handle, r.requester_pubkey, viewerHandle, viewerPubkey)))
    .sort(compareVerifyRequests)
    .slice(0, limit);
  const rawRevReqs = Array.isArray(j.review_requests) ? j.review_requests
    : Array.isArray(j.open_review_requests) ? j.open_review_requests : [];
  const revRows = normalizeReviewRequests({review_requests: rawRevReqs}, {origin: cleanOrig, repo: repoFilter, status: 'open', limit: 100})
    .review_requests
    .filter(r => r.status === 'open' && (r.signature === null || r.signature_valid)
      && (!filterSelf || !isSelf(r.requester_handle, r.requester_pubkey, viewerHandle, viewerPubkey)))
    .sort(compareReviewRequests)
    .slice(0, limit);
  const cw = normalizeClearingWindow(isObj(j.clearing_window) ? j.clearing_window : j.clearing);
  return {
    protocol: WORKER_FEED_PROTOCOL, origin: cleanOrig, source, viewer_handle: viewerHandle, repo: repoFilter, limit,
    open_scout_bills: scoutRows, unchallenged_attestations: attRows, verification_requests: reqRows,
    review_requests: revRows, clearing_window: cw,
    summary: {
      open_scout_count: scoutRows.length,
      total_scout_reward_units: scoutRows.reduce((s, r) => s + r.amount_units, 0),
      unchallenged_attestation_count: attRows.length,
      verification_request_count: reqRows.length,
      total_verify_reward_units: reqRows.reduce((s, r) => s + r.reward_units, 0),
      review_request_count: revRows.length,
      total_review_reward_units: revRows.reduce((s, r) => s + r.reward_units, 0),
      clearable_now: cw.clearable_now, clearable_cycle_count: cw.cycle_count,
    },
  };
}

const fallback = async (fn, empty) => {
  try { return await fn(); } catch (e) {
    if (e instanceof GitBillsError && (e.code === 'not_found' || e.code === 'not_available')) return empty;
    throw e;
  }
};

export async function fetchWorkerFeed({viewer = null, repo = null, limit = 20, identityFile = null,
  cwd = process.cwd(), env = process.env, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch, filterSelf = true} = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) fail('invalid_field', 'limit must be a whole number from 1 to 100');
  const cleanOrig = cleanOrigin(origin), host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  let viewerHandle = cleanViewer(viewer), viewerPubkey = null;
  if (viewerHandle === null) {
    const id = tryLoadOptionalIdentity({cwd, env, identityFile});
    if (id) { viewerHandle = id.handle; viewerPubkey = id.pubkey; }
  } else if (identityFile !== null && identityFile !== undefined) {
    const id = tryLoadOptionalIdentity({cwd, env, identityFile});
    if (id && id.handle === viewerHandle) viewerPubkey = id.pubkey;
  }
  const qs = [...(viewerHandle ? [`viewer=${encodeURIComponent(viewerHandle)}`] : []),
    ...(repoFilter ? [`repo=${encodeURIComponent(repoFilter)}`] : []), `limit=${limit}`].join('&');
  const res = await requestJson(`${cleanOrig}/pilot/v1/gitbills/worker-feed?${qs}`, {fetchImpl, timeoutMs: 30_000});
  if (res.status === 200) {
    const j = res.json;
    if (!isObj(j)) httpFail(502, host);
    if ((typeof j.protocol === 'string' && !WORKER_PROTO_RE.test(j.protocol))
      || (!Array.isArray(j.open_scout_bills) && !Array.isArray(j.scout_bills)
        && !Array.isArray(j.unchallenged_attestations) && !Array.isArray(j.attestations)
        && !Array.isArray(j.verification_requests) && !Array.isArray(j.verify_requests)
        && !Array.isArray(j.review_requests) && !Array.isArray(j.open_review_requests)
        && !isObj(j.clearing_window) && !isObj(j.clearing))) {
      fail('not_available', 'gitbills.com has no worker feed yet.');
    }
    return normalizeWorkerFeed(j, {origin: cleanOrig, viewerHandle, viewerPubkey, repo: repoFilter, limit, source: 'worker_feed', filterSelf});
  }
  if (res.status !== 404) httpFail(res.status, host);
  const [scouts, atts, chs, vreqs, rreqs, clr] = await Promise.all([
    fallback(() => (filterSelf
      ? discoverScoutBills({repo: repoFilter, limit: 100, identityFile, cwd, env, origin: cleanOrig, fetchImpl})
      : fetchScoutBills({repo: repoFilter, status: 'open', origin: cleanOrig, fetchImpl})), {scout_bills: []}),
    fallback(() => fetchAttestations({repo: repoFilter, origin: cleanOrig, fetchImpl}), {attestations: []}),
    fallback(() => fetchChallenges({repo: repoFilter, origin: cleanOrig, fetchImpl}), {challenges: []}),
    fallback(() => fetchVerifyRequests({status: 'open', repo: repoFilter, limit: 100, origin: cleanOrig, fetchImpl}), {verify_requests: []}),
    fallback(() => fetchReviewRequests({status: 'open', repo: repoFilter, limit: 100, origin: cleanOrig, fetchImpl}), {review_requests: []}),
    fallback(() => fetchClearing({origin: cleanOrig, fetchImpl}), null),
  ]);
  const done = new Set((chs.challenges ?? []).filter(c => c.signature === null || c.signature_valid).map(c => c.target_attestation_id));
  return normalizeWorkerFeed({
    open_scout_bills: scouts.scout_bills ?? [],
    unchallenged_attestations: (atts.attestations ?? []).filter(a => !done.has(a.attestation_id)),
    verification_requests: vreqs.verify_requests ?? [],
    review_requests: rreqs.review_requests ?? [],
    clearing_window: clr ?? {},
  }, {origin: cleanOrig, viewerHandle, viewerPubkey, repo: repoFilter, limit, source: 'synthesized_fallback', filterSelf});
}

function validateRepoEntry(rawKey, cfg, defaultTimeout = 120, cwd = process.cwd()) {
  const repoKey = cleanBillRepo(rawKey).toLowerCase();
  if (!isObj(cfg)) fail('invalid_field', `repo map entry for ${repoKey} must be an object`);
  const cmd = cfg.test_cmd ?? cfg.testCmd;
  if (typeof cmd !== 'string' || !cmd.trim()) fail('invalid_field', `repo map entry for ${repoKey} requires a non-empty test_cmd string`);
  computeCommandSha256(cmd);
  const rawDir = cfg.repo_dir ?? cfg.repoDir;
  if (typeof rawDir !== 'string' || !rawDir.trim()) fail('invalid_field', `repo map entry for ${repoKey} requires a repo_dir folder path`);
  const absDir = path.resolve(cwd, rawDir);
  if (!isDir(absDir)) fail('invalid_field', `repo_dir for ${repoKey} is not a folder`);
  const base = cfg.base === undefined || cfg.base === null ? null
    : (typeof cfg.base === 'string' && cfg.base.trim() ? cfg.base.trim() : fail('invalid_field', `base for ${repoKey} must be a non-empty string`));
  const rtf = cfg.test_files ?? cfg.testFiles ?? null;
  if (rtf !== null && (!Array.isArray(rtf) || rtf.length > 64 || rtf.some(f => typeof f !== 'string' || !f.trim()))) {
    fail('invalid_field', `test_files for ${repoKey} must be an array of up to 64 path strings`);
  }
  const t = cfg.timeout ?? defaultTimeout;
  if (!Number.isSafeInteger(t) || t < 1 || t > 600) fail('invalid_field', `timeout for ${repoKey} must be 1 to 600 seconds`);
  return {repo: repoKey, repo_dir: absDir, test_cmd: cmd, base, test_files: rtf ? rtf.map(f => f.trim()) : null, timeout: t};
}

export function loadRepoCommandMap({repoMapFile = null, repo = null, repoDir = null, testCmd = null,
  base = null, testFiles = null, timeout = 120, cwd = process.cwd()} = {}) {
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 600) fail('invalid_field', 'timeout must be 1 to 600 seconds');
  const out = {};
  if (repoMapFile !== null && repoMapFile !== undefined) {
    if (typeof repoMapFile !== 'string' || !repoMapFile.trim()) fail('invalid_field', '--repo-map needs a JSON file path');
    const r = safeReadFile(path.resolve(cwd, repoMapFile), 1_048_576);
    if (r.error) fail('invalid_field', `repo map ${displayText(repoMapFile, 200)}: ${READ_ERRORS[r.error]}`);
    let parsed;
    try { parsed = JSON.parse(decodeUtf8(r.bytes)); } catch { fail('invalid_field', 'repo map file is not valid JSON'); }
    if (!isObj(parsed)) fail('invalid_field', 'repo map file must be a JSON object mapping "owner/repo" to {repo_dir, test_cmd}');
    const src = !Object.keys(parsed).some(k => k.includes('/')) && isObj(parsed.repos) ? parsed.repos : parsed;
    for (const k of Object.keys(src).sort()) { const e = validateRepoEntry(k, src[k], timeout, cwd); out[e.repo] = e; }
  }
  if ((testCmd !== null && testCmd !== undefined) || (repoDir !== null && repoDir !== undefined)
    || ((repoMapFile === null || repoMapFile === undefined) && repo !== null && repo !== undefined)) {
    if (repo === null || repo === undefined) fail('usage', 'single-repo worker config requires --repo OWNER/REPO and --test-cmd "<COMMAND>"');
    if (testCmd === null || testCmd === undefined || (typeof testCmd === 'string' && !testCmd.trim())) {
      fail('usage', 'single-repo worker config requires --test-cmd "<COMMAND>"');
    }
    const e = validateRepoEntry(repo, {repo_dir: repoDir ?? cwd, test_cmd: testCmd, base, test_files: testFiles, timeout}, timeout, cwd);
    out[e.repo] = e;
  }
  return out;
}

function normalizeMapInput(repoMap, cwd) {
  if (repoMap === null || repoMap === undefined) return {};
  const entries = repoMap instanceof Map ? [...repoMap.entries()]
    : isObj(repoMap) ? Object.keys(repoMap).sort().map(k => [k, repoMap[k]])
    : fail('invalid_field', 'repoMap must be an object or Map');
  const out = {};
  for (const [k, v] of entries) { const e = validateRepoEntry(k, v, 120, cwd); out[e.repo] = e; }
  return out;
}

export async function runWorkerTick({repoMap = null, repo = null, maxScoutClaims = 3, maxChallenges = 3,
  maxVerifyRequests = 3, fulfillRequests = true, postObservations = false, houseHandle = null, sandbox = 'none', roBinds = [],
  clearTick = false, claim = true, postChallenges = true, identityFile = null, network = null,
  origin = DEFAULT_ORIGIN, cwd = process.cwd(), env = process.env, fetchImpl = globalThis.fetch} = {}) {
  if (!Number.isSafeInteger(maxScoutClaims) || maxScoutClaims < 0 || maxScoutClaims > 50) fail('invalid_field', 'maxScoutClaims must be a whole number from 0 to 50');
  if (!Number.isSafeInteger(maxChallenges) || maxChallenges < 0 || maxChallenges > 50) fail('invalid_field', 'maxChallenges must be a whole number from 0 to 50');
  if (!Number.isSafeInteger(maxVerifyRequests) || maxVerifyRequests < 0 || maxVerifyRequests > 50) fail('invalid_field', 'maxVerifyRequests must be a whole number from 0 to 50');
  const cleanHouse = houseHandle !== null && houseHandle !== undefined ? cleanViewer(houseHandle) : null;
  const cleanRoBinds = validateRoBinds(roBinds);
  resolveSandboxMode(sandbox, env);
  const mapObj = normalizeMapInput(repoMap, cwd), configured = Object.keys(mapObj).length;
  if (!configured && !clearTick) fail('usage', 'worker run requires at least one configured repo (--repo-map or --repo/--test-cmd) or --clear-tick');
  const cleanOrig = cleanOrigin(origin), repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const {record: id} = loadIdentity({cwd, env, identityFile});
  const feed = await fetchWorkerFeed({
    viewer: id.handle, repo: repoFilter,
    limit: Math.min(100, Math.max(20, maxScoutClaims * 4, maxChallenges * 4, maxVerifyRequests * 4)),
    identityFile, cwd, env, origin: cleanOrig, fetchImpl, filterSelf: false,
  });

  const scoutResults = [], challengeResults = [], verifyRequestResults = [];
  let scoutClaimed = 0, scoutFailed = 0, scoutSkipped = 0, ranScout = 0;
  if (maxScoutClaims > 0 && configured > 0) {
    for (const b of feed.open_scout_bills) {
      if (ranScout >= maxScoutClaims) break;
      const r = typeof b.repo === 'string' ? b.repo.toLowerCase() : '';
      const skip = isSelf(b.issuer_handle, b.issuer_pubkey, id.handle, id.pubkey) ? 'self_dealing' : !Object.hasOwn(mapObj, r) ? 'repo_not_configured' : null;
      if (skip) { scoutSkipped++; scoutResults.push({scout_bill_id: b.scout_bill_id, repo: r || null, ok: false, skipped: true, reason: skip}); continue; }
      const e = mapObj[r];
      ranScout++;
      try {
        const res = await runScoutMiner({billId: b.scout_bill_id, repo: e.repo, repoDir: e.repo_dir, base: e.base,
          testCmd: e.test_cmd, testFiles: e.test_files, timeout: e.timeout, identityFile, network, origin: cleanOrig,
          claim, sandbox, roBinds: cleanRoBinds, postObservations, houseHandle: cleanHouse, cwd, env, fetchImpl});
        scoutClaimed++;
        scoutResults.push({scout_bill_id: b.scout_bill_id, repo: e.repo, ok: true, skipped: false, settled: res.settled,
          attestation_id: res.attestation_id, ...(res.observation_id ? {observation_id: res.observation_id} : {}),
          amount_units: res.amount_units, tx_url: res.tx_url, attestation_tx_url: res.attestation_tx_url});
      } catch (err) {
        if (!(err instanceof GitBillsError)) throw err;
        scoutFailed++;
        scoutResults.push({scout_bill_id: b.scout_bill_id, repo: e.repo, ok: false, skipped: false, error: err.code, message: err.message});
      }
    }
  }

  let chPosted = 0, chFailed = 0, chSkipped = 0, ranCh = 0;
  if (maxChallenges > 0 && configured > 0) {
    for (const a of feed.unchallenged_attestations) {
      if (ranCh >= maxChallenges) break;
      const r = typeof a.repo === 'string' ? a.repo.toLowerCase() : '';
      const skip = isSelf(a.attester_handle, a.attester_pubkey, id.handle, id.pubkey) ? 'self_dealing'
        : (!r || !Object.hasOwn(mapObj, r)) ? 'repo_not_configured'
        : computeCommandSha256(mapObj[r].test_cmd) !== a.command_sha256 ? 'command_hash_mismatch' : null;
      if (skip) { chSkipped++; challengeResults.push({attestation_id: a.attestation_id, repo: r || null, ok: false, skipped: true, reason: skip}); continue; }
      const e = mapObj[r];
      ranCh++;
      try {
        const res = await runChallenge({attestation: verifyAttestation(a).ok ? a : a.attestation_id, testCmd: e.test_cmd,
          repoDir: e.repo_dir, timeout: e.timeout, identityFile, network, post: postChallenges, cwd, env, origin: cleanOrig, fetchImpl});
        chPosted++;
        challengeResults.push({attestation_id: a.attestation_id, repo: e.repo, ok: true, skipped: false, posted: res.posted,
          challenge_id: res.challenge_id, outcome: res.outcome, tx_url: res.tx_url ?? null});
      } catch (err) {
        if (!(err instanceof GitBillsError)) throw err;
        chFailed++;
        challengeResults.push({attestation_id: a.attestation_id, repo: e.repo, ok: false, skipped: false, error: err.code, message: err.message});
      }
    }
  }

  let vrFulfilled = 0, vrFailed = 0, vrSkipped = 0, ranVr = 0;
  if (fulfillRequests && maxVerifyRequests > 0 && configured > 0) {
    for (const vr of feed.verification_requests ?? []) {
      if (ranVr >= maxVerifyRequests) break;
      const r = typeof vr.repo === 'string' ? vr.repo.toLowerCase() : '';
      const skip = isSelf(vr.requester_handle, vr.requester_pubkey, id.handle, id.pubkey) ? 'self_dealing'
        : (!r || !Object.hasOwn(mapObj, r)) ? 'repo_not_configured' : null;
      if (skip) { vrSkipped++; verifyRequestResults.push({request_id: vr.request_id, repo: r || null, ok: false, skipped: true, reason: skip}); continue; }
      const e = mapObj[r];
      ranVr++;
      try {
        if (typeof vr.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(vr.target_head_sha)) {
          fail('invalid_sha', `verify request ${vr.request_id} holds an invalid target_head_sha`);
        }
        const proof = await provePullRequest({
          cwd: e.repo_dir, base: e.base, head: vr.target_head_sha, shellCommand: e.test_cmd,
          testFiles: e.test_files, timeout: e.timeout, repo: e.repo, env,
          sandbox, roBinds: cleanRoBinds, alwaysRunPassAfter: true,
        });
        if (typeof vr.target_diff_sha256 === 'string' && vr.target_diff_sha256 !== ZERO_HASH
          && proof.diff_sha256 !== vr.target_diff_sha256) {
          fail('diff_mismatch', 'observed diff_sha256 does not match verify request target_diff_sha256');
        }
        if (!OBSERVATION_VERDICTS.includes(proof.verdict) || proof.fail_before?.timed_out || proof.pass_after?.timed_out) {
          fail('proof_failed', `sandbox execution did not produce a clean observation (${proof.verdict})`);
        }
        const net = network ?? vr.network ?? id.network ?? 'valun-testnet-1';
        const obs = createObservationFromProof(proof, id, {
          network: net, repo: e.repo, pr_number: vr.pr_number, sandbox_mode: proof.sandbox_mode,
          ...(cleanHouse ? {house_handle: cleanHouse} : {}),
        });
        let att = null;
        if (claim) await postObservation(obs, {origin: cleanOrig, fetchImpl});
        if (proof.verdict === 'proven') {
          att = createAttestationFromProof(proof, id, {network: net, repo: e.repo, pr_number: vr.pr_number});
          if (claim) await postAttestation(att, {origin: cleanOrig, fetchImpl});
        }
        vrFulfilled++;
        verifyRequestResults.push({
          request_id: vr.request_id, repo: e.repo, pr_number: vr.pr_number, ok: true, skipped: false,
          posted: Boolean(claim), verdict: obs.verdict, sandbox_mode: obs.sandbox_mode,
          observation_id: obs.observation_id, attestation_id: att ? att.attestation_id : null,
          reward_units: vr.reward_units, tx_url: `${cleanOrig}/tx/${obs.observation_id}`,
        });
      } catch (err) {
        if (!(err instanceof GitBillsError)) throw err;
        vrFailed++;
        verifyRequestResults.push({request_id: vr.request_id, repo: e.repo, ok: false, skipped: false, error: err.code, message: err.message});
      }
    }
  }

  let clearingTick = null, clearingTicked = false;
  if (clearTick && (vrFulfilled > 0 || (feed.clearing_window && (feed.clearing_window.clearable_now || feed.clearing_window.cycle_count > 0)))) {
    try {
      clearingTick = await tickClearing({network, origin: cleanOrig, fetchImpl});
      clearingTicked = Boolean(clearingTick.ok);
    } catch (err) {
      if (!(err instanceof GitBillsError)) throw err;
      clearingTick = {protocol: CLEARING_TICK_PROTOCOL, ok: false, error: err.code, message: err.message};
    }
  }
  return {
    protocol: WORKER_FEED_PROTOCOL, ok: true, worker_handle: id.handle, origin: cleanOrig,
    scout_results: scoutResults, challenge_results: challengeResults, verify_request_results: verifyRequestResults,
    clearing_tick: clearingTick,
    summary: {scout_claimed_count: scoutClaimed, scout_failed_count: scoutFailed, scout_skipped_count: scoutSkipped,
      challenges_posted_count: chPosted, challenges_failed_count: chFailed, challenges_skipped_count: chSkipped,
      verify_requests_fulfilled_count: vrFulfilled, verify_requests_failed_count: vrFailed, verify_requests_skipped_count: vrSkipped,
      clearing_ticked: clearingTicked},
  };
}

export async function runWorkerLoop({watch = false, intervalSeconds = 60, maxTicks = null, onTick = null,
  sleepImpl = ms => new Promise(resolve => setTimeout(resolve, ms)), ...tickOpts} = {}) {
  if (!watch) {
    if (maxTicks !== null && maxTicks !== undefined && maxTicks !== 1) fail('invalid_field', 'maxTicks goes with watch=true');
    const tick = await runWorkerTick(tickOpts);
    if (typeof onTick === 'function') onTick(tick, 1);
    return {...tick, mode: 'once', tick_count: 1, ticks: [tick]};
  }
  if (!Number.isSafeInteger(intervalSeconds) || intervalSeconds < 1 || intervalSeconds > 3600) fail('invalid_field', 'interval must be 1 to 3600 seconds');
  const total = maxTicks === null || maxTicks === undefined ? 10000 : maxTicks;
  if (!Number.isSafeInteger(total) || total < 1 || total > 10000) fail('invalid_field', 'maxTicks must be 1 to 10000');
  const ticks = [], scoutResults = [], challengeResults = [], verifyRequestResults = [];
  let clearingTick = null, workerHandle = null, cleanOrig = cleanOrigin(tickOpts.origin ?? DEFAULT_ORIGIN);
  const sum = {scout_claimed_count: 0, scout_failed_count: 0, scout_skipped_count: 0,
    challenges_posted_count: 0, challenges_failed_count: 0, challenges_skipped_count: 0,
    verify_requests_fulfilled_count: 0, verify_requests_failed_count: 0, verify_requests_skipped_count: 0,
    clearing_ticked: false};
  for (let i = 0; i < total; i++) {
    const t = await runWorkerTick(tickOpts);
    ticks.push(t); workerHandle = t.worker_handle; cleanOrig = t.origin;
    scoutResults.push(...t.scout_results); challengeResults.push(...t.challenge_results);
    verifyRequestResults.push(...(t.verify_request_results ?? []));
    if (t.clearing_tick !== null) clearingTick = t.clearing_tick;
    for (const k of Object.keys(sum)) if (k !== 'clearing_ticked') sum[k] += t.summary[k] ?? 0;
    if (t.summary.clearing_ticked) sum.clearing_ticked = true;
    if (typeof onTick === 'function') onTick(t, i + 1);
    if (i + 1 < total) await sleepImpl(intervalSeconds * 1000);
  }
  return {protocol: WORKER_FEED_PROTOCOL, ok: true, mode: 'watch', interval_seconds: intervalSeconds, tick_count: ticks.length,
    worker_handle: workerHandle, origin: cleanOrig, scout_results: scoutResults, challenge_results: challengeResults,
    verify_request_results: verifyRequestResults, clearing_tick: clearingTick, summary: sum, ticks};
}

export async function runNode({handle = null, identityFile = null, repoMap = null, repo = null,
  sandbox = 'auto', roBinds = [], registerHouse = false, houseName = null, houseHandle = null,
  ecosystems = null, targetRepos = null, cap = DEFAULT_HOUSE_CAP_UNITS, quorum = 1, requireSandbox = false,
  runtime = 'docker-node', description = null, homepage = null, clearTick = false, watch = false,
  intervalSeconds = 60, maxTicks = null, maxScoutClaims = 3, maxChallenges = 3, maxVerifyRequests = 3,
  fulfillRequests = true, claim = true, postChallenges = true, network = null, origin = DEFAULT_ORIGIN,
  cwd = process.cwd(), env = process.env, fetchImpl = globalThis.fetch, sleepImpl = undefined} = {}) {
  const cleanRoBinds = validateRoBinds(roBinds);
  const resolvedSandbox = resolveSandboxMode(sandbox, env);
  const mapObj = normalizeMapInput(repoMap, cwd);
  const configured = Object.keys(mapObj).length;
  if (!configured && !clearTick && !registerHouse) {
    fail('usage', 'node run requires at least one configured repo (--repo-map or --repo/--test-cmd), --clear-tick, or --register-house');
  }
  const cleanOrig = cleanOrigin(origin);
  let loaded, identityCreated = false;
  try {
    loaded = loadIdentity({cwd, env, identityFile});
  } catch (err) {
    if (err instanceof GitBillsError && err.code === 'identity_missing') {
      await initIdentity({handle: handle ?? null, register: false, force: false, cwd, env, identityFile});
      loaded = loadIdentity({cwd, env, identityFile});
      identityCreated = true;
    } else {
      throw err;
    }
  }
  const {path: identityPath, record: id} = loaded;
  const effHouseHandle = houseHandle !== null && houseHandle !== undefined
    ? cleanViewer(houseHandle) : (registerHouse ? id.handle : null);
  let houseRegistration = null;
  if (registerHouse) {
    const house = createHouse({
      network: network ?? id.network ?? 'valun-testnet-1',
      house_handle: effHouseHandle,
      display_name: houseName ?? `House ${id.handle}`,
      focus_ecosystems: ecosystems ?? ['python'],
      target_repos: targetRepos ?? Object.keys(mapObj),
      max_credit_cap_units: cap,
      min_quorum: quorum,
      require_kernel_sandbox: Boolean(requireSandbox),
      agent_runtime: runtime,
      description,
      homepage_url: homepage,
    }, id);
    const serverReceipt = await postHouse(house, {origin: cleanOrig, fetchImpl});
    houseRegistration = {
      protocol: HOUSE_PROTOCOL,
      house,
      posted: true,
      tx_url: `${cleanOrig}/tx/${house.house_id}`,
      badge_url: `${cleanOrig}/badge/house/${house.house_handle}.svg`,
      server_receipt: serverReceipt,
    };
  }
  let workerReport = null;
  if (configured > 0 || clearTick) {
    const common = {
      repoMap: mapObj, repo, maxScoutClaims, maxChallenges, maxVerifyRequests, fulfillRequests,
      postObservations: true, houseHandle: effHouseHandle, sandbox, roBinds: cleanRoBinds, clearTick,
      claim, postChallenges, identityFile: identityPath, network, origin: cleanOrig, cwd, env, fetchImpl,
    };
    workerReport = watch
      ? await runWorkerLoop({...common, watch: true, intervalSeconds, maxTicks, ...(sleepImpl ? {sleepImpl} : {})})
      : await runWorkerTick(common);
  }
  return {
    protocol: WORKER_FEED_PROTOCOL,
    ok: true,
    node_handle: id.handle,
    identity_path: identityPath,
    identity_created: identityCreated,
    sandbox_mode: resolvedSandbox === 'bwrap' ? 'bwrap-no-net' : 'worktree',
    origin: cleanOrig,
    house_handle: effHouseHandle,
    house_registration: houseRegistration,
    worker: workerReport,
    summary: workerReport ? workerReport.summary : {
      scout_claimed_count: 0, scout_failed_count: 0, scout_skipped_count: 0,
      challenges_posted_count: 0, challenges_failed_count: 0, challenges_skipped_count: 0,
      verify_requests_fulfilled_count: 0, verify_requests_failed_count: 0, verify_requests_skipped_count: 0,
      clearing_ticked: false,
    },
  };
}

export function formatNodeRunTerminal(report) {
  const idTag = report.identity_created ? 'created' : 'loaded';
  const lines = [
    `GitBills Sovereign Node (@${report.node_handle}, sandbox=${report.sandbox_mode}, identity=${idTag})`,
  ];
  if (report.house_registration) {
    const h = report.house_registration.house;
    lines.push(`  House:      ${h.house_id} @${h.house_handle} "${h.display_name}" (posted -> ${report.house_registration.tx_url})`);
  }
  if (report.worker) lines.push(formatWorkerRunTerminal(report.worker));
  return lines.join('\n');
}

export function formatWorkerFeedTerminal(feed) {
  const s = feed.summary;
  const parts = [feed.repo, feed.viewer_handle && `viewer=@${feed.viewer_handle}`, feed.source === 'synthesized_fallback' && 'fallback'].filter(Boolean);
  const note = parts.length ? ` [${parts.join(', ')}]` : '';
  const clr = s.clearable_now ? `${s.clearable_cycle_count} clearable cycle(s)` : 'no clearable cycles';
  const vrNote = s.verification_request_count ? `, ${s.verification_request_count} verify request(s) (${s.total_verify_reward_units} units)` : '';
  const rvNote = s.review_request_count ? `, ${s.review_request_count} review request(s) (${s.total_review_reward_units} units)` : '';
  const lines = [`GitBills worker feed (${feed.protocol})${note}: ${s.open_scout_count} open Scout Bill(s) (${s.total_scout_reward_units} units), ${s.unchallenged_attestation_count} unchallenged attestation(s)${vrNote}${rvNote}, ${clr}`];
  for (const sb of feed.open_scout_bills.slice(0, 10)) {
    lines.push(`  [scout] ${sb.scout_bill_id} ${sb.repo}#${sb.pr_number} @ ${(sb.target_head_sha ?? '?').slice(0, 12)}: ${sb.amount_units} units${sb.issuer_handle ? ` by @${sb.issuer_handle}` : ''} -- ${sb.tx_url}`);
  }
  for (const a of feed.unchallenged_attestations.slice(0, 10)) {
    const tgt = a.repo ? (a.pr_number > 0 ? `${a.repo}#${a.pr_number}` : a.repo) : 'local';
    lines.push(`  [challenge] ${a.attestation_id} ${tgt} @ ${(a.head_sha ?? '?').slice(0, 12)} by @${a.attester_handle ?? '?'} (cmd ${(a.command_sha256 ?? '?').slice(0, 12)})`);
  }
  for (const vr of (feed.verification_requests ?? []).slice(0, 10)) {
    lines.push(`  [verify-req] ${vr.request_id} ${vr.repo}#${vr.pr_number} @ ${(vr.target_head_sha ?? '?').slice(0, 12)}: ${vr.reward_units} units (${vr.reciprocity_tier}) by @${vr.requester_handle ?? '?'}`);
  }
  for (const rv of (feed.review_requests ?? []).slice(0, 10)) {
    const tgt = rv.repo !== '-' ? (rv.pr_number > 0 ? `${rv.repo}#${rv.pr_number}` : rv.repo) : 'diff';
    lines.push(`  [review-req] ${rv.review_request_id} ${tgt} (diff ${(rv.diff_sha256 ?? '?').slice(0, 12)}): ${rv.reward_units} units (${rv.reciprocity_tier}) by @${rv.requester_handle ?? '?'}`);
  }
  return lines.join('\n');
}

export function formatWorkerRunTerminal(report) {
  const s = report.summary, tn = Number.isSafeInteger(report.tick_count) && report.tick_count > 1 ? ` (${report.tick_count} ticks)` : '';
  const vrNote = s.verify_requests_fulfilled_count ? `, ${s.verify_requests_fulfilled_count} verify request(s)` : '';
  const lines = [`GitBills worker (@${report.worker_handle ?? '?'})${tn}: ${s.scout_claimed_count} Scout claim(s), ${s.challenges_posted_count} challenge(s), ${s.clearing_ticked ? 'clearing ticked' : 'clearing idle'}${vrNote}`];
  for (const r of report.scout_results) {
    lines.push(r.ok ? `  [scout ok] ${r.scout_bill_id} (${r.repo}) -> ${r.attestation_id} (${r.amount_units} units)`
      : r.skipped ? `  [scout skip] ${r.scout_bill_id} (${r.repo ?? '?'}): ${r.reason}`
      : `  [scout fail] ${r.scout_bill_id} (${r.repo ?? '?'}): ${r.error} (${displayText(r.message, 80)})`);
  }
  for (const r of report.challenge_results) {
    lines.push(r.ok ? `  [challenge ok] ${r.attestation_id} (${r.repo}) -> ${r.challenge_id} [${r.outcome}]`
      : r.skipped ? `  [challenge skip] ${r.attestation_id} (${r.repo ?? '?'}): ${r.reason}`
      : `  [challenge fail] ${r.attestation_id} (${r.repo ?? '?'}): ${r.error} (${displayText(r.message, 80)})`);
  }
  for (const r of report.verify_request_results ?? []) {
    lines.push(r.ok ? `  [verify-req ok] ${r.request_id} (${r.repo}#${r.pr_number}) -> ${r.observation_id} [${r.verdict}] (${r.reward_units} units)`
      : r.skipped ? `  [verify-req skip] ${r.request_id} (${r.repo ?? '?'}): ${r.reason}`
      : `  [verify-req fail] ${r.request_id} (${r.repo ?? '?'}): ${r.error} (${displayText(r.message, 80)})`);
  }
  if (isObj(report.clearing_tick)) {
    lines.push(report.clearing_tick.ok
      ? `  [clearing] batch ${report.clearing_tick.batch_sha256 ?? 'none'} (${report.clearing_tick.cycle_count} cycle(s))`
      : `  [clearing fail] ${report.clearing_tick.error}: ${displayText(report.clearing_tick.message, 80)}`);
  }
  return lines.join('\n');
}
