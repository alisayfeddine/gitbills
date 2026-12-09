// 1-command cold-start Scout Proof Miner (gitbills scout):
// discover open non-self Scout Verification Bills sorted by reward, run isolated two-worktree FAIL->PASS execution proofs
// with caller-supplied --test-cmd (zero remote command auto-exec), sign gitbills-attestation/1, and claim par credit.
// Python twin: python/gitbills/scout.py.
import fs from 'node:fs';
import path from 'node:path';
import {computeCommandSha256, createAttestationFromProof} from './attest.js';
import {createObservationFromProof, postObservation} from './observatory.js';
import {SCOUT_BILL_ID_RE, SCOUT_BILL_PROTOCOL, claimScoutBill, cleanBillRepo, fetchScoutBills,
  verifyScoutBundle} from './bill.js';
import {ZERO_HASH} from './endorse.js';
import {loadIdentity} from './identity.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {provePullRequest} from './prove.js';
import {GitBillsError, fail} from './text.js';

const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);

function createdMs(iso) {
  if (typeof iso !== 'string' || !iso) return 0;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : 0;
}

export function isSelfBill(bill, id) {
  if (!id) return false;
  if (typeof bill.issuer_handle === 'string' && bill.issuer_handle === id.handle) return true;
  if (typeof bill.issuer_pubkey === 'string' && bill.issuer_pubkey.toLowerCase() === id.pubkey.toLowerCase()) return true;
  return false;
}

export function compareScoutBills(a, b) {
  if (b.amount_units !== a.amount_units) return b.amount_units - a.amount_units;
  const diffMs = createdMs(b.created_at) - createdMs(a.created_at);
  if (diffMs !== 0) return diffMs > 0 ? 1 : -1;
  const ac = a.created_at ?? '', bc = b.created_at ?? '';
  if (bc !== ac) return bc > ac ? 1 : -1;
  return a.scout_bill_id < b.scout_bill_id ? -1 : a.scout_bill_id > b.scout_bill_id ? 1 : 0;
}

export function tryLoadOptionalIdentity({cwd, env, identityFile}) {
  try {
    return loadIdentity({cwd, env, identityFile}).record;
  } catch (e) {
    if (identityFile === null || identityFile === undefined) {
      if (e instanceof GitBillsError && e.code === 'identity_missing') return null;
    }
    throw e;
  }
}

export async function discoverScoutBills({repo = null, limit = 20, identityFile = null, cwd = process.cwd(),
  env = process.env, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    fail('invalid_field', 'limit must be a whole number from 1 to 100');
  }
  const cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const id = tryLoadOptionalIdentity({cwd, env, identityFile});
  const view = await fetchScoutBills({repo: repoFilter, status: 'open', origin: cleanOrig, fetchImpl});

  let filteredSelfCount = 0;
  const eligible = [];
  for (const b of view.scout_bills) {
    if (b.status !== 'open') continue;
    if (b.signature !== null && !b.signature_valid) continue;
    if (isSelfBill(b, id)) {
      filteredSelfCount += 1;
      continue;
    }
    eligible.push({
      ...b,
      tx_url: `${cleanOrig}/tx/${b.scout_bill_id}`,
    });
  }
  eligible.sort(compareScoutBills);
  const rows = eligible.slice(0, limit);
  const totalAmountUnits = rows.reduce((acc, r) => acc + r.amount_units, 0);
  return {
    protocol: SCOUT_BILL_PROTOCOL,
    origin: cleanOrig,
    repo: repoFilter,
    viewer_handle: id ? id.handle : null,
    summary: {
      eligible_count: rows.length,
      filtered_self_count: filteredSelfCount,
      total_amount_units: totalAmountUnits,
    },
    scout_bills: rows,
  };
}

export function verifyScoutClaimReady(bundle, options = {}) {
  const res = verifyScoutBundle(bundle, options);
  if (!res.ok) return {...res, claim_ready: false};
  if (res.issuer_pubkey.toLowerCase() === res.attester_pubkey.toLowerCase()
    || res.issuer_handle === res.attester_handle) {
    return {
      protocol: SCOUT_BILL_PROTOCOL,
      kind: 'scout_bundle',
      ok: false,
      claim_ready: false,
      reason: 'self_dealing',
    };
  }
  return {
    ...res,
    claim_ready: true,
  };
}

export async function runScoutMiner({billId = null, repo = null, repoDir = null, base = null, testCmd,
  testFiles = null, timeout = 120, identityFile = null, network = null, origin = DEFAULT_ORIGIN,
  claim = true, sandbox = 'none', roBinds = [], postObservations = false, houseHandle = null,
  cwd = process.cwd(), env = process.env, fetchImpl = globalThis.fetch} = {}) {
  if (typeof testCmd !== 'string' || !testCmd.trim()) {
    fail('usage', 'scout run requires explicit local --test-cmd "<COMMAND>"');
  }
  computeCommandSha256(testCmd);
  if (billId !== null && billId !== undefined && (typeof billId !== 'string' || !SCOUT_BILL_ID_RE.test(billId))) {
    fail('invalid_field', '--bill-id must match gbs_<16 lowercase hex>');
  }
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > 600) {
    fail('invalid_field', '--timeout must be 1 to 600 seconds');
  }
  const workDir = repoDir !== null && repoDir !== undefined ? path.resolve(cwd, repoDir) : cwd;
  let isDir = false;
  try { isDir = fs.statSync(workDir).isDirectory(); } catch { isDir = false; }
  if (!isDir) fail('invalid_field', '--repo-dir is not a folder');

  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const {record: id} = loadIdentity({cwd, env, identityFile});

  const view = await fetchScoutBills({repo: repoFilter, status: 'open', origin: cleanOrig, fetchImpl});
  let targetBill = null;
  if (billId !== null && billId !== undefined) {
    const match = view.scout_bills.find(b => b.scout_bill_id === billId && b.status === 'open');
    if (!match) fail('not_found', `open Scout Bill ${billId} was not found on ${host}.`);
    if (match.signature !== null && !match.signature_valid) {
      fail('invalid_field', `Scout Bill ${billId} failed signature verification`);
    }
    if (isSelfBill(match, id)) {
      fail('invalid_field', 'self-dealing refused: cannot claim a Scout Bill issued by your own identity');
    }
    targetBill = match;
  } else {
    const eligible = view.scout_bills.filter(b => (
      b.status === 'open'
      && (b.signature === null || b.signature_valid)
      && !isSelfBill(b, id)
    ));
    eligible.sort(compareScoutBills);
    if (!eligible.length) {
      fail('not_found', `no eligible open Scout Bills found on ${host}.`);
    }
    targetBill = eligible[0];
  }

  if (typeof targetBill.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(targetBill.target_head_sha)) {
    fail('invalid_sha', `Scout Bill ${targetBill.scout_bill_id} holds an invalid target_head_sha`);
  }

  const proof = await provePullRequest({
    cwd: workDir,
    base: base ?? null,
    head: targetBill.target_head_sha,
    shellCommand: testCmd,
    testFiles: testFiles ?? null,
    timeout,
    repo: targetBill.repo,
    env,
    sandbox,
    roBinds,
  });

  if (proof.verdict !== 'proven') {
    fail('proof_failed', `Scout execution proof was not proven (${proof.verdict})`);
  }
  if (typeof targetBill.target_diff_sha256 === 'string'
    && targetBill.target_diff_sha256 !== ZERO_HASH
    && proof.diff_sha256 !== targetBill.target_diff_sha256) {
    fail('diff_mismatch', 'proven diff_sha256 does not match Scout Bill target_diff_sha256');
  }

  const attestation = createAttestationFromProof(proof, id, {
    network: network ?? targetBill.network ?? id.network ?? 'valun-testnet-1',
    repo: targetBill.repo,
    pr_number: targetBill.pr_number,
  });

  const txUrl = `${cleanOrig}/tx/${targetBill.scout_bill_id}`;
  const attestationTxUrl = `${cleanOrig}/tx/${attestation.attestation_id}`;

  if (claim) {
    const claimResponse = await claimScoutBill(
      {scout_bill_id: targetBill.scout_bill_id, attestation},
      {origin: cleanOrig, fetchImpl},
    );
    let observationId = null;
    if (postObservations) {
      const obs = createObservationFromProof(proof, id, {
        network: attestation.network,
        repo: targetBill.repo,
        pr_number: targetBill.pr_number,
        sandbox_mode: proof.sandbox_mode,
        ...(houseHandle ? {house_handle: houseHandle} : {}),
      });
      await postObservation(obs, {origin: cleanOrig, fetchImpl});
      observationId = obs.observation_id;
    }
    return {
      ok: true,
      settled: true,
      scout_bill_id: targetBill.scout_bill_id,
      attestation_id: attestation.attestation_id,
      ...(observationId ? {observation_id: observationId} : {}),
      amount_units: targetBill.amount_units,
      tx_url: txUrl,
      attestation_tx_url: attestationTxUrl,
      claim_response: claimResponse,
      attestation,
    };
  }

  return {
    ok: true,
    settled: false,
    scout_bill_id: targetBill.scout_bill_id,
    attestation_id: attestation.attestation_id,
    amount_units: targetBill.amount_units,
    tx_url: txUrl,
    attestation_tx_url: attestationTxUrl,
    claim_response: null,
    attestation,
  };
}

export function formatScoutDiscoverTerminal(view) {
  const s = view.summary;
  const filterParts = [];
  if (view.repo) filterParts.push(view.repo);
  if (view.viewer_handle) filterParts.push(`viewer=@${view.viewer_handle}`);
  const filterNote = filterParts.length ? ` [${filterParts.join(', ')}]` : '';
  const selfNote = s.filtered_self_count > 0 ? `, ${s.filtered_self_count} self-issued filtered` : '';
  const lines = [
    `GitBills scout discover${filterNote}: ${s.eligible_count} eligible open bill(s) (${s.total_amount_units} units${selfNote})`,
  ];
  if (!view.scout_bills.length) {
    lines.push('  No eligible open Scout Verification Bills found.');
    return lines.join('\n');
  }
  for (const sb of view.scout_bills) {
    const head12 = sb.target_head_sha ? sb.target_head_sha.slice(0, 12) : '?';
    const issuer = sb.issuer_handle ? ` by @${sb.issuer_handle}` : '';
    lines.push(
      `  ${sb.scout_bill_id} ${sb.repo}#${sb.pr_number} @ ${head12}: ${sb.amount_units} units (${sb.backing_tier})${issuer} -- ${sb.tx_url}`,
    );
  }
  return lines.join('\n');
}

export function formatScoutRunTerminal(result) {
  const a = isObj(result.attestation) ? result.attestation : {};
  const state = result.settled ? 'claimed & settled' : 'proven offline (--no-claim)';
  return [
    `GitBills scout miner: ${result.scout_bill_id} <- ${result.attestation_id} (${state}, ${result.amount_units} units)`,
    `  Scout Tx:    ${result.tx_url}`,
    `  Attest Tx:   ${result.attestation_tx_url}`,
    `  Commits:     base ${(a.base_sha ?? '').slice(0, 12)} -> head ${(a.head_sha ?? '').slice(0, 12)} (grade ${a.risk_grade ?? '?'})`,
    `  Attester:    @${a.attester_handle ?? '?'}`,
  ].join('\n');
}
