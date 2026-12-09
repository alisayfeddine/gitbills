// Fraud-proof execution challenges (gitbills-challenge/1):
// deterministic two-worktree re-execution against diff-bound execution attestations (gitbills-attestation/1),
// zero-remote-command-injection SHA-256 command lock, anti-self-challenge enforcement, offline verification, and live queries.
// Python twin: python/gitbills/challenge.py.
import fs from 'node:fs';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {ATTESTATION_ID_RE, computeCommandSha256, extractAttestationObject, verifyAttestation} from './attest.js';
import {cleanBillRepo, isValidBillRepo} from './bill.js';
import {ZERO_HASH} from './endorse.js';
import {loadIdentity} from './identity.js';
import {READ_ERRORS, safeReadFile} from './local.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {provePullRequest} from './prove.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {decodeUtf8, displayText, fail} from './text.js';

export const CHALLENGE_PROTOCOL = 'gitbills-challenge/1';
export const CHALLENGE_ID_RE = /^gbc_[0-9a-f]{16}$/;
export const CHALLENGE_OUTCOMES = Object.freeze(['corroborated', 'disputed']);

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const CHALLENGE_PROTO_RE = /(?:challenge|pilot|gitbills)/i;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const isExitInt = v => Number.isSafeInteger(v) && v >= 0 && v <= 255;

function isValidIsoUtc(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) return false;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return false;
  const iso = new Date(ms).toISOString();
  return iso === value || iso.replace('.000Z', 'Z') === value;
}

export function createChallengeId() {
  return 'gbc_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function classifyChallengeOutcome(fields) {
  if (!isObj(fields)) fail('invalid_field', 'classifyChallengeOutcome requires a fields object');
  const fb = fields.observed_fail_before_exit ?? fields.observedFailBeforeExit;
  const pa = fields.observed_pass_after_exit ?? fields.observedPassAfterExit;
  const obsDiff = fields.observed_diff_sha256 ?? fields.observedDiffSha256;
  const targetDiff = fields.target_diff_sha256 ?? fields.targetDiffSha256 ?? null;
  if (!isExitInt(fb)) fail('invalid_field', 'observed_fail_before_exit must be an integer from 0 to 255');
  if (!isExitInt(pa)) fail('invalid_field', 'observed_pass_after_exit must be an integer from 0 to 255');
  if (typeof obsDiff !== 'string' || !HEX64_RE.test(obsDiff)) {
    fail('invalid_field', 'observed_diff_sha256 must be 64 lowercase hex characters');
  }
  if (targetDiff !== null && targetDiff !== undefined) {
    if (typeof targetDiff !== 'string' || !HEX64_RE.test(targetDiff)) {
      fail('invalid_field', 'target_diff_sha256 must be 64 lowercase hex characters');
    }
    return fb !== 0 && pa === 0 && obsDiff === targetDiff ? 'corroborated' : 'disputed';
  }
  return fb !== 0 && pa === 0 ? 'corroborated' : 'disputed';
}

export function challengeStatement(ch) {
  if (!isObj(ch)) fail('invalid_field', 'invalid challenge');
  if (typeof ch.network !== 'string' || !NET_RE.test(ch.network)) fail('invalid_field', 'invalid network');
  if (typeof ch.challenge_id !== 'string' || !CHALLENGE_ID_RE.test(ch.challenge_id)) {
    fail('invalid_field', 'invalid challenge_id');
  }
  if (typeof ch.target_attestation_id !== 'string' || !ATTESTATION_ID_RE.test(ch.target_attestation_id)) {
    fail('invalid_field', 'invalid target_attestation_id');
  }
  if (typeof ch.challenger_handle !== 'string' || !HANDLE_RE.test(ch.challenger_handle)) {
    fail('invalid_field', 'invalid challenger_handle');
  }
  if (typeof ch.challenger_pubkey !== 'string' || !PUBKEY_RE.test(ch.challenger_pubkey)) {
    fail('invalid_field', 'invalid challenger_pubkey');
  }
  if (typeof ch.base_sha !== 'string' || !SHA40_LOWER_RE.test(ch.base_sha)) {
    fail('invalid_sha', 'invalid base_sha');
  }
  if (typeof ch.head_sha !== 'string' || !SHA40_LOWER_RE.test(ch.head_sha)) {
    fail('invalid_sha', 'invalid head_sha');
  }
  if (typeof ch.observed_diff_sha256 !== 'string' || !HEX64_RE.test(ch.observed_diff_sha256)) {
    fail('invalid_field', 'invalid observed_diff_sha256');
  }
  if (typeof ch.command_sha256 !== 'string' || !HEX64_RE.test(ch.command_sha256)) {
    fail('invalid_field', 'invalid command_sha256');
  }
  if (!isExitInt(ch.observed_fail_before_exit)) {
    fail('invalid_field', 'invalid observed_fail_before_exit');
  }
  if (!isExitInt(ch.observed_pass_after_exit)) {
    fail('invalid_field', 'invalid observed_pass_after_exit');
  }
  if (!CHALLENGE_OUTCOMES.includes(ch.outcome)) {
    fail('invalid_field', 'invalid outcome');
  }
  if (!isValidIsoUtc(ch.created_at)) {
    fail('invalid_field', 'invalid created_at');
  }
  return [
    CHALLENGE_PROTOCOL,
    ch.network,
    ch.challenge_id,
    ch.target_attestation_id,
    ch.challenger_handle,
    ch.challenger_pubkey,
    ch.base_sha,
    ch.head_sha,
    ch.observed_diff_sha256,
    ch.command_sha256,
    String(ch.observed_fail_before_exit),
    String(ch.observed_pass_after_exit),
    ch.outcome,
    ch.created_at,
  ].join('|');
}

export function createChallenge(fields, secretKey = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'createChallenge requires a fields object');
  const rawIdObj = isObj(secretKey) ? secretKey : (isObj(fields.identity) ? fields.identity : null);
  const idRec = isObj(rawIdObj) && isObj(rawIdObj.record) ? rawIdObj.record : rawIdObj;
  const sk = typeof secretKey === 'string' || secretKey instanceof Uint8Array
    ? secretKey
    : (idRec?.secret_key ?? idRec?.secretKey ?? fields.secret_key ?? fields.secretKey);
  const challengerPubkey = derivePublicKey(sk);
  if (fields.challenger_pubkey !== undefined && fields.challenger_pubkey !== null
    && fields.challenger_pubkey !== challengerPubkey) {
    fail('invalid_field', 'challenger_pubkey does not match secret_key');
  }
  const target = isObj(fields.target) ? fields.target
    : isObj(fields.target_attestation) ? fields.target_attestation
    : isObj(fields.targetAttestation) ? fields.targetAttestation : null;

  const network = fields.network ?? target?.network ?? (isObj(idRec) && idRec.network ? idRec.network : 'valun-testnet-1');
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const challengeId = fields.challenge_id ?? fields.challengeId ?? createChallengeId();
  if (typeof challengeId !== 'string' || !CHALLENGE_ID_RE.test(challengeId)) {
    fail('invalid_field', 'challenge_id must match gbc_<16 lowercase hex>');
  }
  const targetAttestationId = fields.target_attestation_id ?? fields.targetAttestationId ?? target?.attestation_id;
  if (typeof targetAttestationId !== 'string' || !ATTESTATION_ID_RE.test(targetAttestationId)) {
    fail('invalid_field', 'target_attestation_id must match gba_<16 lowercase hex>');
  }
  const challengerHandle = fields.challenger_handle ?? fields.challengerHandle
    ?? (isObj(idRec) ? idRec.handle : undefined) ?? fields.handle;
  if (typeof challengerHandle !== 'string' || !HANDLE_RE.test(challengerHandle)) {
    fail('invalid_field', 'challenger_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }

  const targetAttesterPubkey = fields.attester_pubkey ?? fields.attesterPubkey ?? target?.attester_pubkey ?? null;
  const targetAttesterHandle = fields.attester_handle ?? fields.attesterHandle ?? target?.attester_handle ?? null;
  if (typeof targetAttesterPubkey === 'string' && targetAttesterPubkey.toLowerCase() === challengerPubkey) {
    fail('invalid_field', 'self-challenge refused: challenger_pubkey must differ from target attester_pubkey');
  }
  if (typeof targetAttesterHandle === 'string' && targetAttesterHandle === challengerHandle) {
    fail('invalid_field', 'self-challenge refused: challenger_handle must differ from target attester_handle');
  }

  const rawRepo = fields.repo !== undefined ? fields.repo : (target ? target.repo : null);
  const repo = rawRepo === null || rawRepo === undefined ? null : cleanBillRepo(rawRepo).toLowerCase();

  const baseSha = fields.base_sha ?? fields.baseSha ?? target?.base_sha;
  if (typeof baseSha !== 'string' || !SHA40_LOWER_RE.test(baseSha)) {
    fail('invalid_sha', 'base_sha must be 40 lowercase hex characters');
  }
  const headSha = fields.head_sha ?? fields.headSha ?? target?.head_sha;
  if (typeof headSha !== 'string' || !SHA40_LOWER_RE.test(headSha)) {
    fail('invalid_sha', 'head_sha must be 40 lowercase hex characters');
  }
  const observedDiffSha256 = fields.observed_diff_sha256 ?? fields.observedDiffSha256;
  if (typeof observedDiffSha256 !== 'string' || !HEX64_RE.test(observedDiffSha256)) {
    fail('invalid_field', 'observed_diff_sha256 must be 64 lowercase hex characters');
  }
  const commandSha256 = fields.command_sha256 ?? fields.commandSha256 ?? target?.command_sha256;
  if (typeof commandSha256 !== 'string' || !HEX64_RE.test(commandSha256)) {
    fail('invalid_field', 'command_sha256 must be 64 lowercase hex characters');
  }
  if (target && typeof target.command_sha256 === 'string' && commandSha256 !== target.command_sha256) {
    fail('invalid_field', 'command_sha256 does not match target attestation command_sha256');
  }
  const observedFailBeforeExit = fields.observed_fail_before_exit ?? fields.observedFailBeforeExit;
  if (!isExitInt(observedFailBeforeExit)) {
    fail('invalid_field', 'observed_fail_before_exit must be an integer from 0 to 255');
  }
  const observedPassAfterExit = fields.observed_pass_after_exit ?? fields.observedPassAfterExit;
  if (!isExitInt(observedPassAfterExit)) {
    fail('invalid_field', 'observed_pass_after_exit must be an integer from 0 to 255');
  }

  const targetDiffSha256 = fields.target_diff_sha256 ?? fields.targetDiffSha256 ?? target?.diff_sha256 ?? null;
  if (targetDiffSha256 !== null && (typeof targetDiffSha256 !== 'string' || !HEX64_RE.test(targetDiffSha256))) {
    fail('invalid_field', 'target_diff_sha256 must be 64 lowercase hex characters');
  }
  const expectedOutcome = classifyChallengeOutcome({
    observed_fail_before_exit: observedFailBeforeExit,
    observed_pass_after_exit: observedPassAfterExit,
    observed_diff_sha256: observedDiffSha256,
    target_diff_sha256: targetDiffSha256,
  });
  let outcome = expectedOutcome;
  if (fields.outcome !== undefined && fields.outcome !== null) {
    if (!CHALLENGE_OUTCOMES.includes(fields.outcome)) {
      fail('invalid_field', `outcome must be one of ${CHALLENGE_OUTCOMES.join(', ')}`);
    }
    if (targetDiffSha256 !== null && fields.outcome !== expectedOutcome) {
      fail('invalid_field', `outcome ${fields.outcome} contradicts observed execution and target_diff_sha256`);
    }
    if (fields.outcome === 'corroborated' && !(observedFailBeforeExit !== 0 && observedPassAfterExit === 0)) {
      fail('invalid_field', 'corroborated outcome requires observed_fail_before_exit != 0 and observed_pass_after_exit == 0');
    }
    if ((observedFailBeforeExit === 0 || observedPassAfterExit !== 0) && fields.outcome !== 'disputed') {
      fail('invalid_field', 'failed execution checks must have outcome disputed');
    }
    outcome = fields.outcome;
  }

  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  if (!isValidIsoUtc(createdAt)) {
    fail('invalid_field', 'invalid created_at');
  }
  const draft = {
    protocol: CHALLENGE_PROTOCOL,
    network,
    challenge_id: challengeId,
    target_attestation_id: targetAttestationId,
    repo,
    challenger_handle: challengerHandle,
    challenger_pubkey: challengerPubkey,
    base_sha: baseSha,
    head_sha: headSha,
    observed_diff_sha256: observedDiffSha256,
    command_sha256: commandSha256,
    observed_fail_before_exit: observedFailBeforeExit,
    observed_pass_after_exit: observedPassAfterExit,
    outcome,
    created_at: createdAt,
  };
  const stmt = challengeStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, {
      deterministic: opts.deterministic === true || fields.deterministic === true,
      ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
    }),
  };
}

export const signChallenge = createChallenge;

export function verifyChallenge(input, {targetDiffSha256 = null, targetAttestation = null} = {}) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_challenge'}; }
  }
  const ch = isObj(raw) && raw.signature === undefined && isObj(raw.challenge) ? raw.challenge : raw;
  if (!isObj(ch)) return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_challenge'};
  if (ch.protocol !== CHALLENGE_PROTOCOL) return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof ch.network !== 'string' || !NET_RE.test(ch.network)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof ch.challenge_id !== 'string' || !CHALLENGE_ID_RE.test(ch.challenge_id)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_challenge_id'};
  }
  if (typeof ch.target_attestation_id !== 'string' || !ATTESTATION_ID_RE.test(ch.target_attestation_id)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_target_attestation_id'};
  }
  if (ch.repo !== undefined && ch.repo !== null && !isValidBillRepo(ch.repo)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_repo'};
  }
  if (typeof ch.challenger_handle !== 'string' || !HANDLE_RE.test(ch.challenger_handle)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_challenger_handle'};
  }
  if (typeof ch.challenger_pubkey !== 'string' || !PUBKEY_RE.test(ch.challenger_pubkey) || !isValidPublicKey(ch.challenger_pubkey)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_challenger_pubkey'};
  }
  if (typeof ch.base_sha !== 'string' || !SHA40_LOWER_RE.test(ch.base_sha)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_base_sha'};
  }
  if (typeof ch.head_sha !== 'string' || !SHA40_LOWER_RE.test(ch.head_sha)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_head_sha'};
  }
  if (typeof ch.observed_diff_sha256 !== 'string' || !HEX64_RE.test(ch.observed_diff_sha256)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_observed_diff_sha256'};
  }
  if (typeof ch.command_sha256 !== 'string' || !HEX64_RE.test(ch.command_sha256)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_command_sha256'};
  }
  if (!isExitInt(ch.observed_fail_before_exit)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_observed_fail_before_exit'};
  }
  if (!isExitInt(ch.observed_pass_after_exit)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_observed_pass_after_exit'};
  }
  if (!CHALLENGE_OUTCOMES.includes(ch.outcome)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_outcome'};
  }
  if (!isValidIsoUtc(ch.created_at)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  }
  if (ch.outcome === 'corroborated' && !(ch.observed_fail_before_exit !== 0 && ch.observed_pass_after_exit === 0)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'outcome_mismatch'};
  }
  if ((ch.observed_fail_before_exit === 0 || ch.observed_pass_after_exit !== 0) && ch.outcome !== 'disputed') {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'outcome_mismatch'};
  }
  const tDiff = targetDiffSha256 ?? (isObj(targetAttestation) ? targetAttestation.diff_sha256 : null);
  if (tDiff !== null && tDiff !== undefined) {
    if (typeof tDiff !== 'string' || !HEX64_RE.test(tDiff)) {
      return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_target_diff_sha256'};
    }
    const expected = ch.observed_fail_before_exit !== 0 && ch.observed_pass_after_exit === 0
      && ch.observed_diff_sha256 === tDiff ? 'corroborated' : 'disputed';
    if (ch.outcome !== expected) {
      return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'outcome_mismatch'};
    }
  }
  if (isObj(targetAttestation)) {
    if ((typeof targetAttestation.attester_pubkey === 'string'
      && targetAttestation.attester_pubkey.toLowerCase() === ch.challenger_pubkey)
      || (typeof targetAttestation.attester_handle === 'string'
        && targetAttestation.attester_handle === ch.challenger_handle)) {
      return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'self_challenge'};
    }
    if (typeof targetAttestation.attestation_id === 'string'
      && ch.target_attestation_id !== targetAttestation.attestation_id) {
      return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'attestation_id_mismatch'};
    }
    if (typeof targetAttestation.command_sha256 === 'string'
      && ch.command_sha256 !== targetAttestation.command_sha256) {
      return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'command_sha256_mismatch'};
    }
  }
  if (typeof ch.signature !== 'string' || !SIG_RE.test(ch.signature)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = challengeStatement(ch);
  if (!schnorrVerify(ch.signature, stmt, ch.challenger_pubkey)) {
    return {protocol: CHALLENGE_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: CHALLENGE_PROTOCOL,
    ok: true,
    network: ch.network,
    challenge_id: ch.challenge_id,
    target_attestation_id: ch.target_attestation_id,
    repo: typeof ch.repo === 'string' ? ch.repo.toLowerCase() : null,
    challenger_handle: ch.challenger_handle,
    challenger_pubkey: ch.challenger_pubkey,
    base_sha: ch.base_sha,
    head_sha: ch.head_sha,
    observed_diff_sha256: ch.observed_diff_sha256,
    command_sha256: ch.command_sha256,
    observed_fail_before_exit: ch.observed_fail_before_exit,
    observed_pass_after_exit: ch.observed_pass_after_exit,
    outcome: ch.outcome,
    created_at: ch.created_at,
  };
}

function httpFail(status, host, what) {
  if (status === 404) fail('not_found', `${what} was not found on ${host}.`);
  if (status === 403 || status === 429) {
    fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  }
  fail('http_error', `${host} answered HTTP ${status} for ${what}.`);
}

export async function resolveTargetAttestation(attestationRef, {cwd = process.cwd(), origin = DEFAULT_ORIGIN,
  fetchImpl = globalThis.fetch, readText = null} = {}) {
  if (isObj(attestationRef)) {
    const obj = extractAttestationObject(attestationRef);
    const vRes = verifyAttestation(obj);
    if (!vRes.ok) fail('invalid_field', `invalid target attestation (${vRes.reason})`);
    return obj;
  }
  if (typeof attestationRef !== 'string' || !attestationRef.trim()) {
    fail('usage', 'challenge requires --attestation <gba_id_or_file>');
  }
  const ref = attestationRef.trim();
  const absCandidate = ref === '-' ? null : path.resolve(cwd, ref);
  const existsLocally = absCandidate !== null && (() => {
    try { return fs.lstatSync(absCandidate).isFile(); } catch { return false; }
  })();
  if (ATTESTATION_ID_RE.test(ref) && !existsLocally) {
    const cleanOrig = cleanOrigin(origin);
    const host = new URL(cleanOrig).host;
    const url = `${cleanOrig}/pilot/v1/gitbills/attestations?attestation_id=${encodeURIComponent(ref)}`;
    const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
    if (res.status !== 200 || !isObj(res.json)) {
      httpFail(res.status === 200 ? 502 : res.status, host, `attestation ${ref}`);
    }
    const j = res.json;
    let found = null;
    if (isObj(j.attestation) && j.attestation.attestation_id === ref) {
      found = j.attestation;
    } else {
      const list = Array.isArray(j.attestations) ? j.attestations
        : Array.isArray(j.items) ? j.items
        : Array.isArray(j.rows) ? j.rows : [];
      for (const item of list) {
        const cand = isObj(item) && isObj(item.attestation) ? item.attestation : item;
        if (isObj(cand) && cand.attestation_id === ref) { found = cand; break; }
      }
    }
    if (!found) fail('not_found', `attestation ${ref} was not found on ${host}.`);
    const vRes = verifyAttestation(found);
    if (!vRes.ok) fail('invalid_field', `remote attestation ${ref} failed verification (${vRes.reason})`);
    return found;
  }
  let rawText;
  if (typeof readText === 'function') {
    rawText = readText(ref);
  } else {
    const r = safeReadFile(absCandidate, 1_048_576);
    if (r.error) fail('invalid_field', `attestation file ${displayText(ref, 200)}: ${READ_ERRORS[r.error]}`);
    rawText = decodeUtf8(r.bytes);
  }
  const obj = extractAttestationObject(rawText);
  const vRes = verifyAttestation(obj);
  if (!vRes.ok) fail('invalid_field', `target attestation failed verification (${vRes.reason})`);
  return obj;
}

function clampExit(code, fallback) {
  if (!Number.isSafeInteger(code)) return fallback;
  if (code < 0 || code > 255) return 1;
  return code;
}

export async function postChallenge(ch, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const vRes = verifyChallenge(ch);
  if (!vRes.ok) fail('invalid_field', `invalid challenge (${vRes.reason})`);
  const payload = isObj(ch) && ch.signature === undefined && isObj(ch.challenge) ? ch.challenge : ch;
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/challenges`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/challenges failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export async function runChallenge({attestation, testCmd, repoDir = null, timeout = 120, identityFile = null,
  network = null, challengeId = null, post = false, cwd = process.cwd(), env = process.env,
  origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch, readText = null} = {}) {
  if (typeof testCmd !== 'string' || !testCmd.trim()) {
    fail('usage', 'challenge requires explicit local --test-cmd "<COMMAND>"');
  }
  const callerCmdSha256 = computeCommandSha256(testCmd);
  const workDir = repoDir !== null && repoDir !== undefined ? path.resolve(cwd, repoDir) : cwd;
  let isDir = false;
  try { isDir = fs.statSync(workDir).isDirectory(); } catch { isDir = false; }
  if (!isDir) fail('invalid_field', '--repo-dir is not a folder');

  const cleanOrig = cleanOrigin(origin);
  const target = await resolveTargetAttestation(attestation, {cwd, origin: cleanOrig, fetchImpl, readText});

  // Security gate: caller-supplied --test-cmd MUST hash-match target.command_sha256 BEFORE any execution!
  if (callerCmdSha256 !== target.command_sha256) {
    fail('invalid_field', 'caller --test-cmd SHA-256 does not match target attestation command_sha256');
  }

  // Load challenger identity and enforce anti-self-challenge BEFORE any execution!
  const {record: id} = loadIdentity({cwd, env, identityFile});
  if (id.pubkey.toLowerCase() === target.attester_pubkey.toLowerCase()) {
    fail('invalid_field', 'self-challenge refused: challenger_pubkey must differ from target attester_pubkey');
  }
  if (id.handle === target.attester_handle) {
    fail('invalid_field', 'self-challenge refused: challenger_handle must differ from target attester_handle');
  }

  const proof = await provePullRequest({
    cwd: workDir,
    base: target.base_sha,
    head: target.head_sha,
    shellCommand: testCmd,
    testFiles: Array.isArray(target.test_files) && target.test_files.length ? target.test_files : null,
    timeout,
    repo: target.repo,
    env,
    alwaysRunPassAfter: true,
  });

  const observedDiffSha256 = typeof proof.diff_sha256 === 'string' && HEX64_RE.test(proof.diff_sha256)
    ? proof.diff_sha256 : ZERO_HASH;
  const fb = proof.fail_before;
  const pa = proof.pass_after;
  const observedFailBeforeExit = fb && !fb.timed_out && Number.isSafeInteger(fb.exit_code)
    ? clampExit(fb.exit_code, 0) : 0;
  const observedPassAfterExit = pa && !pa.timed_out && Number.isSafeInteger(pa.exit_code)
    ? clampExit(pa.exit_code, 1) : (pa && pa.timed_out ? 124 : 1);

  const ch = createChallenge({
    target,
    network: network ?? target.network ?? id.network ?? 'valun-testnet-1',
    challenge_id: challengeId ?? undefined,
    challenger_handle: id.handle,
    base_sha: target.base_sha,
    head_sha: target.head_sha,
    observed_diff_sha256: observedDiffSha256,
    command_sha256: callerCmdSha256,
    observed_fail_before_exit: observedFailBeforeExit,
    observed_pass_after_exit: observedPassAfterExit,
    target_diff_sha256: target.diff_sha256,
  }, id.secret_key);

  if (post) {
    const serverReceipt = await postChallenge(ch, {origin: cleanOrig, fetchImpl});
    return {
      ...ch,
      challenge: ch,
      posted: true,
      tx_url: `${cleanOrig}/tx/${ch.challenge_id}`,
      server_receipt: serverReceipt,
    };
  }
  return {
    ...ch,
    challenge: ch,
    posted: false,
  };
}

function normalizeChallengeRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const c = isObj(item.challenge) ? item.challenge : item;
  const challengeId = typeof c.challenge_id === 'string' && CHALLENGE_ID_RE.test(c.challenge_id) ? c.challenge_id : null;
  if (!challengeId) return null;
  const targetAttestationId = typeof c.target_attestation_id === 'string' && ATTESTATION_ID_RE.test(c.target_attestation_id)
    ? c.target_attestation_id : null;
  if (!targetAttestationId) return null;
  const network = typeof c.network === 'string' && NET_RE.test(c.network) ? c.network : 'valun-testnet-1';
  const repo = typeof c.repo === 'string' && isValidBillRepo(c.repo.trim()) ? c.repo.trim().toLowerCase() : null;
  const challengerHandle = typeof c.challenger_handle === 'string' && HANDLE_RE.test(c.challenger_handle)
    ? c.challenger_handle : null;
  const challengerPubkey = typeof c.challenger_pubkey === 'string' && PUBKEY_RE.test(c.challenger_pubkey)
    ? c.challenger_pubkey : null;
  const baseSha = typeof c.base_sha === 'string' && SHA40_LOWER_RE.test(c.base_sha) ? c.base_sha : null;
  const headSha = typeof c.head_sha === 'string' && SHA40_LOWER_RE.test(c.head_sha) ? c.head_sha : null;
  const observedDiffSha256 = typeof c.observed_diff_sha256 === 'string' && HEX64_RE.test(c.observed_diff_sha256)
    ? c.observed_diff_sha256 : null;
  const commandSha256 = typeof c.command_sha256 === 'string' && HEX64_RE.test(c.command_sha256)
    ? c.command_sha256 : null;
  const observedFailBeforeExit = isExitInt(c.observed_fail_before_exit) ? c.observed_fail_before_exit : null;
  const observedPassAfterExit = isExitInt(c.observed_pass_after_exit) ? c.observed_pass_after_exit : null;
  const outcome = CHALLENGE_OUTCOMES.includes(c.outcome) ? c.outcome : null;
  const createdAt = typeof c.created_at === 'string' && isValidIsoUtc(c.created_at) ? c.created_at : null;
  const signature = typeof c.signature === 'string' && SIG_RE.test(c.signature) ? c.signature : null;
  const candidate = {
    protocol: CHALLENGE_PROTOCOL,
    network,
    challenge_id: challengeId,
    target_attestation_id: targetAttestationId,
    repo,
    challenger_handle: challengerHandle,
    challenger_pubkey: challengerPubkey,
    base_sha: baseSha,
    head_sha: headSha,
    observed_diff_sha256: observedDiffSha256,
    command_sha256: commandSha256,
    observed_fail_before_exit: observedFailBeforeExit,
    observed_pass_after_exit: observedPassAfterExit,
    outcome,
    created_at: createdAt,
    signature,
  };
  return {
    ...candidate,
    tx_url: `${cleanOrig}/tx/${challengeId}`,
    signature_valid: verifyChallenge(candidate).ok,
  };
}

export function normalizeChallenges(root, {origin = DEFAULT_ORIGIN, attestationId = null, repo = null,
  outcome = null} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  if (attestationId !== null && attestationId !== undefined
    && (typeof attestationId !== 'string' || !ATTESTATION_ID_RE.test(attestationId))) {
    fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>');
  }
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  if (outcome !== null && outcome !== undefined && !CHALLENGE_OUTCOMES.includes(outcome)) {
    fail('invalid_field', 'outcome must be corroborated or disputed');
  }
  const rawList = Array.isArray(j.challenges) ? j.challenges
    : Array.isArray(j.items) ? j.items
    : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(item => normalizeChallengeRow(item, cleanOrig)).filter(Boolean);
  if (attestationId) rows = rows.filter(r => r.target_attestation_id === attestationId);
  if (repoFilter) rows = rows.filter(r => r.repo === repoFilter);
  if (outcome) rows = rows.filter(r => r.outcome === outcome);
  rows = rows.slice(0, 100);
  const validCount = rows.filter(r => r.signature_valid).length;
  const corroboratedCount = rows.filter(r => r.outcome === 'corroborated').length;
  const disputedCount = rows.filter(r => r.outcome === 'disputed').length;
  return {
    protocol: CHALLENGE_PROTOCOL,
    origin: cleanOrig,
    attestation_id: attestationId ?? null,
    repo: repoFilter,
    outcome: outcome ?? null,
    summary: {
      total_count: rows.length,
      valid_count: validCount,
      corroborated_count: corroboratedCount,
      disputed_count: disputedCount,
    },
    challenges: rows,
  };
}

function checkChallengesShape(j) {
  if (!isObj(j)) fail('not_available', 'gitbills.com has no execution challenges list yet.');
  if (typeof j.protocol === 'string' && !CHALLENGE_PROTO_RE.test(j.protocol)) {
    fail('not_available', 'gitbills.com has no execution challenges list yet.');
  }
  if (!Array.isArray(j.challenges) && !Array.isArray(j.items) && !Array.isArray(j.rows)) {
    fail('not_available', 'gitbills.com has no execution challenges list yet.');
  }
}

export async function fetchChallenges({attestationId = null, repo = null, outcome = null,
  origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  if (attestationId !== null && attestationId !== undefined
    && (typeof attestationId !== 'string' || !ATTESTATION_ID_RE.test(attestationId))) {
    fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>');
  }
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  if (outcome !== null && outcome !== undefined && !CHALLENGE_OUTCOMES.includes(outcome)) {
    fail('invalid_field', 'outcome must be corroborated or disputed');
  }
  const qs = [];
  if (attestationId) qs.push(`attestation_id=${encodeURIComponent(attestationId)}`);
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (outcome) qs.push(`outcome=${encodeURIComponent(outcome)}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/challenges${qs.length ? `?${qs.join('&')}` : ''}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills challenges list');
  }
  checkChallengesShape(res.json);
  return normalizeChallenges(res.json, {origin: cleanOrig, attestationId, repo: repoFilter, outcome});
}

export function formatChallengeRunTerminal(result) {
  const c = isObj(result.challenge) ? result.challenge : result;
  const lines = [
    `GitBills execution challenge (${CHALLENGE_PROTOCOL}): ${c.challenge_id} -> ${c.target_attestation_id} [${c.outcome.toUpperCase()}] (${result.posted ? 'posted' : 'offline'})`,
    `  Challenger: @${c.challenger_handle} (${c.challenger_pubkey})`,
    `  Commits:    base ${c.base_sha.slice(0, 12)} -> head ${c.head_sha.slice(0, 12)} (observed diff ${c.observed_diff_sha256.slice(0, 12)})`,
    `  Execution:  fail-before exit ${c.observed_fail_before_exit} -> pass-after exit ${c.observed_pass_after_exit}`,
  ];
  if (result.tx_url) lines.push(`  Tx URL:     ${result.tx_url}`);
  return lines.join('\n');
}

export function formatChallengeVerifyTerminal(res) {
  if (!res.ok) {
    return `GitBills challenge verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  }
  return [
    `GitBills challenge verification: valid (${res.protocol}, ${res.outcome})`,
    `  Challenge:  ${res.challenge_id} -> ${res.target_attestation_id}`,
    `  Challenger: @${res.challenger_handle} (${res.challenger_pubkey})`,
    `  Commits:    base ${res.base_sha.slice(0, 12)} -> head ${res.head_sha.slice(0, 12)} (diff ${res.observed_diff_sha256.slice(0, 12)})`,
    `  Execution:  fail-before exit ${res.observed_fail_before_exit} -> pass-after exit ${res.observed_pass_after_exit}`,
  ].join('\n');
}

export function formatChallengeListTerminal(view) {
  const s = view.summary;
  const filterParts = [];
  if (view.attestation_id) filterParts.push(view.attestation_id);
  if (view.repo) filterParts.push(view.repo);
  if (view.outcome) filterParts.push(`outcome=${view.outcome}`);
  const filterNote = filterParts.length ? ` [${filterParts.join(', ')}]` : '';
  const lines = [
    `GitBills challenges${filterNote}: ${s.total_count} challenge(s) (${s.corroborated_count} corroborated, ${s.disputed_count} disputed, ${s.valid_count} valid)`,
  ];
  if (!view.challenges.length) {
    lines.push('  No matching execution challenges found.');
    return lines.join('\n');
  }
  for (const c of view.challenges) {
    const tag = c.signature_valid ? 'valid' : 'invalid';
    lines.push(
      `  [${tag}] ${c.challenge_id} -> ${c.target_attestation_id} outcome=${c.outcome ?? '?'} by @${c.challenger_handle ?? '?'} (${c.tx_url})`,
    );
  }
  return lines.join('\n');
}
