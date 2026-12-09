// Empirical Sandbox Execution Observations (gitbills-observation/1), Live Observatory (gitbills-observatory/1),
// and Reciprocal Peer Verification Requests (gitbills-verify-request/1). Python twin: python/gitbills/observatory.py.
import {randomBytes} from 'node:crypto';
import {ATTESTATION_RISK_GRADES, computeCommandSha256, computeTestFilesSha256} from './attest.js';
import {cleanBillRepo, isValidBillRepo} from './bill.js';
import {ZERO_HASH} from './endorse.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {PROOF_PROTOCOL} from './prove.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {GitBillsError, displayText, fail, hasLoneSurrogate} from './text.js';
import {cleanSha} from './vouch.js';

export const OBSERVATION_PROTOCOL = 'gitbills-observation/1';
export const OBSERVATION_ID_RE = /^gbo_[0-9a-f]{16}$/;
export const OBSERVATION_SANDBOX_MODES = Object.freeze(['bwrap-no-net', 'docker-no-net', 'worktree']);
export const OBSERVATION_VERDICTS = Object.freeze(['proven', 'tautological_test', 'fix_failed']);
export const AGENT_ATTRIBUTIONS = Object.freeze(['human', 'claude', 'codex', 'copilot', 'cursor', 'devin', 'sweep', 'hermes', 'bot_other', 'unknown']);
export const OBSERVATION_ECOSYSTEMS = Object.freeze(['python', 'javascript', 'typescript', 'rust', 'go', 'other']);
export const AGENT_LABELS = Object.freeze({
  human: 'Human',
  claude: 'Claude Code',
  codex: 'Codex',
  copilot: 'GitHub Copilot',
  cursor: 'Cursor',
  devin: 'Devin',
  sweep: 'Sweep',
  hermes: 'Hermes',
  bot_other: 'Other Bot',
  unknown: 'Unknown',
});
export const OBSERVATORY_PROTOCOL = 'gitbills-observatory/1';

export const VERIFY_REQUEST_PROTOCOL = 'gitbills-verify-request/1';
export const VERIFY_REQUEST_ID_RE = /^gbrq_[0-9a-f]{16}$/;
export const VERIFY_REQUEST_STATUSES = Object.freeze(['open', 'fulfilled']);
export const RECIPROCITY_TIERS = Object.freeze(['reciprocal_peer', 'cold_start']);
export const DEFAULT_VERIFY_REWARD_UNITS = 50_000;

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/;
const COMMAND_RE = /^[\x20-\x7e]{1,500}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const OBS_PROTO_RE = /(?:observ|verify|request|pilot|gitbills)/i;
const RECEIPT_ID_RE = /^gb(?:o|a)_[0-9a-f]{16}$/;

const MAX_PR_NUMBER = 10_000_000;
const MAX_TEST_FILES = 64;
const MAX_TEST_PATH_LEN = 1024;
const MAX_REWARD_UNITS = 1_000_000_000_000;
const MAX_EXPIRES_MS = 90 * 86_400_000;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const boundedInt = (v, min, max) => (safeInt(v, min, max) ? v : null);

export function createObservationId() {
  return 'gbo_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function createVerifyRequestId() {
  return 'gbrq_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

function parseIsoMs(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const iso = new Date(ms).toISOString();
  return iso === value || iso.replace('.000Z', 'Z') === value ? ms : null;
}

const isValidIsoUtc = v => parseIsoMs(v) !== null;

function isValidRelativeTestPath(p) {
  if (typeof p !== 'string' || p.length < 1 || p.length > MAX_TEST_PATH_LEN) return false;
  if (p.includes('\0') || p.includes('\r') || p.includes('\n') || p.includes('\\') || hasLoneSurrogate(p)) return false;
  if (/^[A-Za-z]:/.test(p)) return false;
  const segs = p.split('/');
  return segs.length >= 1 && segs.every(s => s !== '' && s !== '.' && s !== '..');
}

const isValidTestFiles = files => Array.isArray(files) && files.length >= 1 && files.length <= MAX_TEST_FILES
  && files.every(isValidRelativeTestPath);
const isValidTestCommand = cmd => typeof cmd === 'string' && COMMAND_RE.test(cmd) && cmd.trim() !== '';

export function isValidObservationVerdictExits(verdict, failBeforeExit, passAfterExit) {
  if (!OBSERVATION_VERDICTS.includes(verdict)) return false;
  if (!safeInt(failBeforeExit, 0, 255) || !safeInt(passAfterExit, 0, 255)) return false;
  if (verdict === 'proven') return failBeforeExit >= 1 && passAfterExit === 0;
  if (verdict === 'tautological_test') return failBeforeExit === 0 && passAfterExit === 0;
  return passAfterExit >= 1;
}

function clampExitCode(code) {
  if (!Number.isInteger(code)) fail('invalid_field', 'stage exit_code must be an integer');
  return code === 0 ? 0 : Math.min(255, Math.max(1, Math.abs(code)));
}

function resolveIdentityAndKey(identity, fields = {}, opts = {}) {
  const rawObj = isObj(identity) ? identity : (isObj(fields.identity) ? fields.identity : null);
  const rec = isObj(rawObj) && isObj(rawObj.record) ? rawObj.record : rawObj;
  const sk = typeof identity === 'string' || identity instanceof Uint8Array
    ? identity
    : (rec?.secret_key ?? rec?.secretKey ?? opts.secret_key ?? opts.secretKey ?? fields.secret_key ?? fields.secretKey);
  return {rec, sk};
}

export function observationStatement(obs) {
  if (!isObj(obs)) fail('invalid_field', 'invalid observation');
  if (typeof obs.network !== 'string' || !NET_RE.test(obs.network)) fail('invalid_field', 'invalid network');
  if (typeof obs.observation_id !== 'string' || !OBSERVATION_ID_RE.test(obs.observation_id)) {
    fail('invalid_field', 'invalid observation_id');
  }
  if (typeof obs.observer_handle !== 'string' || !HANDLE_RE.test(obs.observer_handle)) {
    fail('invalid_field', 'invalid observer_handle');
  }
  if (typeof obs.observer_pubkey !== 'string' || !PUBKEY_RE.test(obs.observer_pubkey)) {
    fail('invalid_field', 'invalid observer_pubkey');
  }
  if (obs.repo !== null && !isValidBillRepo(obs.repo)) fail('invalid_repo', 'invalid repo');
  if (!safeInt(obs.pr_number, 0, MAX_PR_NUMBER)) fail('invalid_field', 'invalid pr_number');
  if (typeof obs.base_sha !== 'string' || !SHA40_LOWER_RE.test(obs.base_sha)) fail('invalid_sha', 'invalid base_sha');
  if (typeof obs.head_sha !== 'string' || !SHA40_LOWER_RE.test(obs.head_sha)) fail('invalid_sha', 'invalid head_sha');
  if (typeof obs.diff_sha256 !== 'string' || !HEX64_RE.test(obs.diff_sha256)) fail('invalid_field', 'invalid diff_sha256');
  if (typeof obs.test_files_sha256 !== 'string' || !HEX64_RE.test(obs.test_files_sha256)) {
    fail('invalid_field', 'invalid test_files_sha256');
  }
  if (typeof obs.command_sha256 !== 'string' || !HEX64_RE.test(obs.command_sha256)) {
    fail('invalid_field', 'invalid command_sha256');
  }
  if (!OBSERVATION_SANDBOX_MODES.includes(obs.sandbox_mode)) fail('invalid_field', 'invalid sandbox_mode');
  if (!OBSERVATION_VERDICTS.includes(obs.verdict)) fail('invalid_field', 'invalid verdict');
  if (!safeInt(obs.fail_before_exit, 0, 255)) fail('invalid_field', 'invalid fail_before_exit');
  if (!safeInt(obs.pass_after_exit, 0, 255)) fail('invalid_field', 'invalid pass_after_exit');
  if (!isValidObservationVerdictExits(obs.verdict, obs.fail_before_exit, obs.pass_after_exit)) {
    fail('invalid_field', 'verdict does not match fail_before_exit and pass_after_exit invariants');
  }
  if (!ATTESTATION_RISK_GRADES.includes(obs.risk_grade)) fail('invalid_field', 'invalid risk_grade');
  if (!isValidIsoUtc(obs.created_at)) fail('invalid_field', 'invalid created_at');
  return [
    OBSERVATION_PROTOCOL,
    obs.network,
    obs.observation_id,
    obs.observer_handle,
    obs.observer_pubkey.toLowerCase(),
    obs.repo ? obs.repo.toLowerCase() : '-',
    String(obs.pr_number),
    obs.base_sha.toLowerCase(),
    obs.head_sha.toLowerCase(),
    obs.diff_sha256.toLowerCase(),
    obs.test_files_sha256.toLowerCase(),
    obs.command_sha256.toLowerCase(),
    obs.sandbox_mode,
    obs.verdict,
    String(obs.fail_before_exit),
    String(obs.pass_after_exit),
    obs.risk_grade,
    obs.created_at,
  ].join('\n');
}

export function signObservation(fields, secretKey = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signObservation requires a fields object');
  const {rec, sk} = resolveIdentityAndKey(secretKey, fields, signOptions);
  const observerPubkey = derivePublicKey(sk);
  if (fields.observer_pubkey !== undefined && fields.observer_pubkey !== null && fields.observer_pubkey !== observerPubkey) {
    fail('invalid_field', 'observer_pubkey does not match secret_key');
  }
  const network = fields.network ?? rec?.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const observationId = fields.observation_id ?? fields.observationId ?? createObservationId();
  if (typeof observationId !== 'string' || !OBSERVATION_ID_RE.test(observationId)) {
    fail('invalid_field', 'observation_id must match gbo_<16 lowercase hex>');
  }
  const observerHandle = fields.observer_handle ?? fields.observerHandle ?? rec?.handle ?? fields.handle;
  if (typeof observerHandle !== 'string' || !HANDLE_RE.test(observerHandle)) {
    fail('invalid_field', 'observer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const rawRepo = fields.repo !== undefined ? fields.repo : null;
  const repo = rawRepo === null || rawRepo === undefined ? null : cleanBillRepo(rawRepo);
  const rawPr = fields.pr_number ?? fields.prNumber ?? 0;
  if (!safeInt(rawPr, 0, MAX_PR_NUMBER)) {
    fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000');
  }
  const baseSha = cleanSha(fields.base_sha ?? fields.baseSha);
  const headSha = cleanSha(fields.head_sha ?? fields.headSha);
  const rawDiff = typeof (fields.diff_sha256 ?? fields.diffSha256) === 'string'
    ? (fields.diff_sha256 ?? fields.diffSha256).trim() : '';
  if (!HEX64_ANY_RE.test(rawDiff)) fail('invalid_field', 'diff_sha256 must be 64 hex characters');
  const diffSha256 = rawDiff.toLowerCase();

  const rawFiles = fields.test_files ?? fields.testFiles;
  if (!Array.isArray(rawFiles) || rawFiles.length < 1 || rawFiles.length > MAX_TEST_FILES) {
    fail('invalid_field', 'test_files must be 1 to 64 relative paths');
  }
  const testFiles = rawFiles.map(p => (typeof p === 'string' ? p.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '') : p));
  const testFilesSha256 = computeTestFilesSha256(testFiles);
  if (fields.test_files_sha256 !== undefined && fields.test_files_sha256 !== null
    && String(fields.test_files_sha256).toLowerCase() !== testFilesSha256) {
    fail('invalid_field', 'test_files_sha256 does not match test_files');
  }
  const testCommand = fields.test_command ?? fields.testCommand;
  const commandSha256 = computeCommandSha256(testCommand);
  if (fields.command_sha256 !== undefined && fields.command_sha256 !== null
    && String(fields.command_sha256).toLowerCase() !== commandSha256) {
    fail('invalid_field', 'command_sha256 does not match test_command');
  }
  const sandboxMode = fields.sandbox_mode ?? fields.sandboxMode ?? 'worktree';
  if (!OBSERVATION_SANDBOX_MODES.includes(sandboxMode)) {
    fail('invalid_field', `sandbox_mode must be one of ${OBSERVATION_SANDBOX_MODES.join(', ')}`);
  }
  const verdict = fields.verdict;
  if (!OBSERVATION_VERDICTS.includes(verdict)) {
    fail('invalid_field', `verdict must be one of ${OBSERVATION_VERDICTS.join(', ')}`);
  }
  const failBeforeExit = fields.fail_before_exit ?? fields.failBeforeExit;
  const passAfterExit = fields.pass_after_exit ?? fields.passAfterExit;
  if (!safeInt(failBeforeExit, 0, 255) || !safeInt(passAfterExit, 0, 255)) {
    fail('invalid_field', 'fail_before_exit and pass_after_exit must be whole numbers from 0 to 255');
  }
  if (!isValidObservationVerdictExits(verdict, failBeforeExit, passAfterExit)) {
    fail('invalid_field', `verdict ${verdict} is incompatible with exits ${failBeforeExit} -> ${passAfterExit}`);
  }
  const riskGrade = fields.risk_grade ?? fields.riskGrade;
  if (!ATTESTATION_RISK_GRADES.includes(riskGrade)) {
    fail('invalid_field', `risk_grade must be one of ${ATTESTATION_RISK_GRADES.join(', ')}`);
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  if (!isValidIsoUtc(createdAt)) fail('invalid_field', 'invalid created_at');

  const draft = {
    protocol: OBSERVATION_PROTOCOL,
    network,
    observation_id: observationId,
    observer_handle: observerHandle,
    observer_pubkey: observerPubkey,
    repo,
    pr_number: rawPr,
    base_sha: baseSha,
    head_sha: headSha,
    diff_sha256: diffSha256,
    test_files: testFiles,
    test_files_sha256: testFilesSha256,
    test_command: testCommand,
    command_sha256: commandSha256,
    sandbox_mode: sandboxMode,
    verdict,
    fail_before_exit: failBeforeExit,
    pass_after_exit: passAfterExit,
    risk_grade: riskGrade,
    created_at: createdAt,
  };
  const stmt = observationStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  const sig = schnorrSign(stmt, sk, {
    deterministic: opts.deterministic === true || fields.deterministic === true,
    ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
  });
  const extras = {};
  if (fields.baseline_exit !== undefined) {
    if (fields.baseline_exit !== null && !safeInt(fields.baseline_exit, 0, 255)) fail('invalid_field', 'invalid baseline_exit');
    extras.baseline_exit = fields.baseline_exit;
  }
  if (fields.tests_collected !== undefined) {
    if (fields.tests_collected !== null && !safeInt(fields.tests_collected, 0, 1_000_000)) {
      fail('invalid_field', 'invalid tests_collected');
    }
    extras.tests_collected = fields.tests_collected;
  }
  if (fields.duration_ms !== undefined && fields.duration_ms !== null) {
    if (!safeInt(fields.duration_ms, 0, 86_400_000)) fail('invalid_field', 'invalid duration_ms');
    extras.duration_ms = fields.duration_ms;
  }
  if (fields.slop_score !== undefined && fields.slop_score !== null) {
    if (!safeInt(fields.slop_score, 0, 100)) fail('invalid_field', 'invalid slop_score');
    extras.slop_score = fields.slop_score;
  }
  if (fields.signal_count !== undefined && fields.signal_count !== null) {
    if (!safeInt(fields.signal_count, 0, 100_000)) fail('invalid_field', 'invalid signal_count');
    extras.signal_count = fields.signal_count;
  }
  const rawAgent = fields.agent_attribution ?? fields.agentAttribution;
  if (rawAgent !== undefined && rawAgent !== null) {
    if (typeof rawAgent !== 'string' || !AGENT_ATTRIBUTIONS.includes(rawAgent)) {
      fail('invalid_field', `agent_attribution must be one of ${AGENT_ATTRIBUTIONS.join(', ')}`);
    }
    extras.agent_attribution = rawAgent;
  }
  if (fields.ecosystem !== undefined && fields.ecosystem !== null) {
    if (typeof fields.ecosystem !== 'string' || !OBSERVATION_ECOSYSTEMS.includes(fields.ecosystem)) {
      fail('invalid_field', `ecosystem must be one of ${OBSERVATION_ECOSYSTEMS.join(', ')}`);
    }
    extras.ecosystem = fields.ecosystem;
  }
  const rawHouse = fields.house_handle ?? fields.houseHandle;
  if (rawHouse !== undefined && rawHouse !== null) {
    if (typeof rawHouse !== 'string' || !HANDLE_RE.test(rawHouse)) {
      fail('invalid_field', 'house_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
    }
    extras.house_handle = rawHouse;
  }
  return {...draft, ...extras, signature: sig};
}

export function createObservationFromProof(proofResult, identity, opts = {}) {
  const proof = isObj(proofResult) && isObj(proofResult.proof) ? proofResult.proof : proofResult;
  if (!isObj(proof) || proof.protocol !== PROOF_PROTOCOL || !OBSERVATION_VERDICTS.includes(proof.verdict)) {
    fail('invalid_field', 'proofResult must be a gitbills-proof/1 result with verdict proven, tautological_test or fix_failed');
  }
  const fb = proof.fail_before;
  if (!isObj(fb) || fb.timed_out || !Number.isInteger(fb.exit_code)) {
    fail('invalid_field', 'proof fail_before stage must have an integer exit_code without timeout');
  }
  const fbExit = clampExitCode(fb.exit_code);
  const pa = proof.pass_after;
  let paExit;
  if (pa === null || pa === undefined) {
    if (proof.verdict !== 'tautological_test' || fbExit !== 0) {
      fail('invalid_field', 'proof pass_after stage is missing');
    }
    paExit = 0;
  } else {
    if (!isObj(pa) || pa.timed_out || !Number.isInteger(pa.exit_code)) {
      fail('invalid_field', 'proof pass_after stage must have an integer exit_code without timeout');
    }
    paExit = clampExitCode(pa.exit_code);
  }
  const verdict = paExit >= 1 ? 'fix_failed' : fbExit === 0 ? 'tautological_test' : 'proven';
  const {rec, sk} = resolveIdentityAndKey(identity, {}, opts);
  const handle = opts.observer_handle ?? opts.observerHandle ?? opts.handle ?? rec?.handle ?? null;
  const network = opts.network ?? rec?.network ?? 'valun-testnet-1';
  const repo = opts.repo !== undefined ? opts.repo : proof.repo;
  const prNumber = opts.pr_number ?? opts.prNumber ?? 0;
  const sandboxMode = opts.sandbox_mode ?? opts.sandboxMode ?? proof.sandbox_mode ?? 'worktree';
  let rawCmd = proof.test_command;
  if (typeof rawCmd === 'string' && rawCmd.length > 500) rawCmd = rawCmd.slice(0, 500);
  return signObservation({
    network,
    observation_id: opts.observation_id ?? opts.observationId,
    observer_handle: handle,
    repo,
    pr_number: prNumber,
    base_sha: proof.base_sha,
    head_sha: proof.head_sha,
    diff_sha256: proof.diff_sha256,
    test_files: proof.test_files,
    test_command: rawCmd,
    sandbox_mode: sandboxMode,
    verdict,
    fail_before_exit: fbExit,
    pass_after_exit: paExit,
    risk_grade: proof.preflight?.risk_grade,
    created_at: opts.created_at ?? opts.createdAt,
    ...(opts.agent_attribution !== undefined || opts.agentAttribution !== undefined
      ? {agent_attribution: opts.agent_attribution ?? opts.agentAttribution} : {}),
    ...(opts.ecosystem !== undefined ? {ecosystem: opts.ecosystem} : {}),
    ...(opts.house_handle !== undefined || opts.houseHandle !== undefined
      ? {house_handle: opts.house_handle ?? opts.houseHandle} : {}),
  }, sk, {
    deterministic: opts.deterministic === true,
    ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
  });
}

export const signProofObservation = createObservationFromProof;

export function verifyObservation(input) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_observation'}; }
  }
  const o = isObj(raw) && raw.signature === undefined && isObj(raw.observation) ? raw.observation : raw;
  if (!isObj(o)) return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_observation'};
  if (o.protocol !== OBSERVATION_PROTOCOL) return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof o.network !== 'string' || !NET_RE.test(o.network)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof o.observation_id !== 'string' || !OBSERVATION_ID_RE.test(o.observation_id)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_observation_id'};
  }
  if (typeof o.observer_handle !== 'string' || !HANDLE_RE.test(o.observer_handle)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_observer_handle'};
  }
  if (typeof o.observer_pubkey !== 'string' || !PUBKEY_RE.test(o.observer_pubkey) || !isValidPublicKey(o.observer_pubkey)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_observer_pubkey'};
  }
  if (o.repo !== null && !isValidBillRepo(o.repo)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_repo'};
  }
  if (!safeInt(o.pr_number, 0, MAX_PR_NUMBER)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_pr_number'};
  }
  if (typeof o.base_sha !== 'string' || !SHA40_LOWER_RE.test(o.base_sha)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_base_sha'};
  }
  if (typeof o.head_sha !== 'string' || !SHA40_LOWER_RE.test(o.head_sha)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_head_sha'};
  }
  if (typeof o.diff_sha256 !== 'string' || !HEX64_RE.test(o.diff_sha256)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_diff_sha256'};
  }
  if (!isValidTestFiles(o.test_files)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_test_files'};
  }
  if (typeof o.test_files_sha256 !== 'string' || !HEX64_RE.test(o.test_files_sha256)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_test_files_sha256'};
  }
  if (computeTestFilesSha256(o.test_files) !== o.test_files_sha256) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'test_files_sha256_mismatch'};
  }
  if (!isValidTestCommand(o.test_command)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_test_command'};
  }
  if (typeof o.command_sha256 !== 'string' || !HEX64_RE.test(o.command_sha256)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_command_sha256'};
  }
  if (computeCommandSha256(o.test_command) !== o.command_sha256) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'command_sha256_mismatch'};
  }
  if (!OBSERVATION_SANDBOX_MODES.includes(o.sandbox_mode)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_sandbox_mode'};
  }
  if (!OBSERVATION_VERDICTS.includes(o.verdict)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_verdict'};
  }
  if (!safeInt(o.fail_before_exit, 0, 255)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_fail_before_exit'};
  }
  if (!safeInt(o.pass_after_exit, 0, 255)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_pass_after_exit'};
  }
  if (!isValidObservationVerdictExits(o.verdict, o.fail_before_exit, o.pass_after_exit)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'verdict_exit_mismatch'};
  }
  if (!ATTESTATION_RISK_GRADES.includes(o.risk_grade)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_risk_grade'};
  }
  if (!isValidIsoUtc(o.created_at)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  }
  if (o.baseline_exit !== undefined && o.baseline_exit !== null && !safeInt(o.baseline_exit, 0, 255)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_baseline_exit'};
  }
  if (o.tests_collected !== undefined && o.tests_collected !== null && !safeInt(o.tests_collected, 0, 1_000_000)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_tests_collected'};
  }
  if (o.agent_attribution !== undefined && o.agent_attribution !== null
    && (typeof o.agent_attribution !== 'string' || !AGENT_ATTRIBUTIONS.includes(o.agent_attribution))) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_agent_attribution'};
  }
  if (o.ecosystem !== undefined && o.ecosystem !== null
    && (typeof o.ecosystem !== 'string' || !OBSERVATION_ECOSYSTEMS.includes(o.ecosystem))) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_ecosystem'};
  }
  if (o.house_handle !== undefined && o.house_handle !== null
    && (typeof o.house_handle !== 'string' || !HANDLE_RE.test(o.house_handle))) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_house_handle'};
  }
  if (typeof o.signature !== 'string' || !SIG_RE.test(o.signature)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = observationStatement(o);
  if (!schnorrVerify(o.signature, stmt, o.observer_pubkey)) {
    return {protocol: OBSERVATION_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: OBSERVATION_PROTOCOL,
    ok: true,
    network: o.network,
    observation_id: o.observation_id,
    observer_handle: o.observer_handle,
    observer_pubkey: o.observer_pubkey,
    repo: o.repo ? o.repo.toLowerCase() : null,
    pr_number: o.pr_number,
    base_sha: o.base_sha,
    head_sha: o.head_sha,
    diff_sha256: o.diff_sha256,
    test_files: [...o.test_files],
    test_files_sha256: o.test_files_sha256,
    test_command: o.test_command,
    command_sha256: o.command_sha256,
    sandbox_mode: o.sandbox_mode,
    verdict: o.verdict,
    fail_before_exit: o.fail_before_exit,
    pass_after_exit: o.pass_after_exit,
    risk_grade: o.risk_grade,
    created_at: o.created_at,
    ...(o.agent_attribution !== undefined && o.agent_attribution !== null ? {agent_attribution: o.agent_attribution} : {}),
    ...(o.ecosystem !== undefined && o.ecosystem !== null ? {ecosystem: o.ecosystem} : {}),
    ...(o.house_handle !== undefined && o.house_handle !== null ? {house_handle: o.house_handle} : {}),
  };
}

function resolveRemoteCallOpts(optsOrOrigin) {
  if (typeof optsOrOrigin === 'string') return {origin: optsOrOrigin, fetchImpl: globalThis.fetch};
  const o = isObj(optsOrOrigin) ? optsOrOrigin : {};
  return {origin: o.origin ?? DEFAULT_ORIGIN, fetchImpl: o.fetchImpl ?? globalThis.fetch};
}

export async function postObservation(obs, optsOrOrigin = {}) {
  const payload = isObj(obs) && obs.signature === undefined && isObj(obs.observation) ? obs.observation : obs;
  const vRes = verifyObservation(payload);
  if (!vRes.ok) fail('invalid_field', `invalid observation (${vRes.reason})`);
  if (payload.repo === null || !safeInt(payload.pr_number, 1, MAX_PR_NUMBER)) {
    fail('invalid_field', 'posted observations require repo (OWNER/REPO) and pr_number (1..10000000)');
  }
  const {origin, fetchImpl} = resolveRemoteCallOpts(optsOrOrigin);
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/observations`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/observations failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

function httpFail(status, host, what) {
  if (status === 404) fail('not_found', `${what} was not found on ${host}.`);
  if (status === 403 || status === 429) {
    fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  }
  fail('http_error', `${host} answered HTTP ${status} for ${what}.`);
}

function cleanHandleFilter(raw, label) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(s)) {
    fail('invalid_field', `${label} must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter`);
  }
  return s;
}

function cleanPrFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const n = typeof raw === 'string' && /^[1-9][0-9]{0,7}$/.test(raw.trim()) ? Number(raw.trim()) : raw;
  if (!safeInt(n, 1, MAX_PR_NUMBER)) fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.');
  return n;
}

function cleanVerdictFilter(raw) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== 'string' || !OBSERVATION_VERDICTS.includes(raw)) {
    fail('invalid_field', `verdict must be one of ${OBSERVATION_VERDICTS.join(', ')}`);
  }
  return raw;
}

function cleanAgentFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (!AGENT_ATTRIBUTIONS.includes(s)) {
    fail('invalid_field', `agent must be one of ${AGENT_ATTRIBUTIONS.join(', ')}`);
  }
  return s;
}

function cleanEcosystemFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (!OBSERVATION_ECOSYSTEMS.includes(s)) {
    fail('invalid_field', `ecosystem must be one of ${OBSERVATION_ECOSYSTEMS.join(', ')}`);
  }
  return s;
}

function pctNum(v, fallback = 0) {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 100) return fallback;
  return Math.round(v * 100) / 100;
}

function ratioPct(part, total) {
  if (!total) return 0;
  return Math.round((part / total) * 10000) / 100;
}

function cleanLimit(raw) {
  if (raw === null || raw === undefined) return 20;
  if (!safeInt(raw, 1, 100)) fail('invalid_field', 'limit must be a whole number from 1 to 100');
  return raw;
}

function normalizeObservationRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const o = isObj(item.observation) ? item.observation : item;
  const observationId = typeof o.observation_id === 'string' && OBSERVATION_ID_RE.test(o.observation_id) ? o.observation_id : null;
  if (!observationId) return null;
  const network = typeof o.network === 'string' && NET_RE.test(o.network) ? o.network : 'valun-testnet-1';
  const observerHandle = typeof o.observer_handle === 'string' && HANDLE_RE.test(o.observer_handle) ? o.observer_handle : null;
  const observerPubkey = typeof o.observer_pubkey === 'string' && PUBKEY_RE.test(o.observer_pubkey) ? o.observer_pubkey : null;
  const repo = typeof o.repo === 'string' && isValidBillRepo(o.repo.trim()) ? o.repo.trim() : null;
  const prNumber = boundedInt(o.pr_number, 0, MAX_PR_NUMBER) ?? 0;
  const baseSha = typeof o.base_sha === 'string' && SHA40_LOWER_RE.test(o.base_sha.toLowerCase()) ? o.base_sha.toLowerCase() : null;
  const headSha = typeof o.head_sha === 'string' && SHA40_LOWER_RE.test(o.head_sha.toLowerCase()) ? o.head_sha.toLowerCase() : null;
  const diffSha256 = typeof o.diff_sha256 === 'string' && HEX64_RE.test(o.diff_sha256.toLowerCase()) ? o.diff_sha256.toLowerCase() : null;
  const testFiles = isValidTestFiles(o.test_files) ? [...o.test_files] : [];
  const testFilesSha256 = typeof o.test_files_sha256 === 'string' && HEX64_RE.test(o.test_files_sha256.toLowerCase())
    ? o.test_files_sha256.toLowerCase() : null;
  const testCommand = isValidTestCommand(o.test_command) ? o.test_command : null;
  const commandSha256 = typeof o.command_sha256 === 'string' && HEX64_RE.test(o.command_sha256.toLowerCase())
    ? o.command_sha256.toLowerCase() : null;
  const sandboxMode = OBSERVATION_SANDBOX_MODES.includes(o.sandbox_mode) ? o.sandbox_mode : 'worktree';
  const verdict = OBSERVATION_VERDICTS.includes(o.verdict) ? o.verdict : null;
  const failBeforeExit = boundedInt(o.fail_before_exit, 0, 255);
  const passAfterExit = boundedInt(o.pass_after_exit, 0, 255);
  const riskGrade = ATTESTATION_RISK_GRADES.includes(o.risk_grade) ? o.risk_grade : null;
  const createdAt = typeof o.created_at === 'string' && isValidIsoUtc(o.created_at) ? o.created_at : null;
  const signature = typeof o.signature === 'string' && SIG_RE.test(o.signature) ? o.signature : null;
  const candidate = {
    protocol: OBSERVATION_PROTOCOL,
    network,
    observation_id: observationId,
    observer_handle: observerHandle,
    observer_pubkey: observerPubkey,
    repo,
    pr_number: prNumber,
    base_sha: baseSha,
    head_sha: headSha,
    diff_sha256: diffSha256,
    test_files: testFiles,
    test_files_sha256: testFilesSha256,
    test_command: testCommand,
    command_sha256: commandSha256,
    sandbox_mode: sandboxMode,
    verdict,
    fail_before_exit: failBeforeExit,
    pass_after_exit: passAfterExit,
    risk_grade: riskGrade,
    created_at: createdAt,
    signature,
  };
  const agentAttribution = typeof o.agent_attribution === 'string' && AGENT_ATTRIBUTIONS.includes(o.agent_attribution)
    ? o.agent_attribution : null;
  const ecosystem = typeof o.ecosystem === 'string' && OBSERVATION_ECOSYSTEMS.includes(o.ecosystem) ? o.ecosystem : null;
  const houseHandle = typeof o.house_handle === 'string' && HANDLE_RE.test(o.house_handle) ? o.house_handle : null;
  return {
    ...candidate,
    ...(agentAttribution ? {agent_attribution: agentAttribution} : {}),
    ...(ecosystem ? {ecosystem} : {}),
    ...(houseHandle ? {house_handle: houseHandle} : {}),
    tx_url: `${cleanOrig}/tx/${observationId}`,
    badge_url: `${cleanOrig}/badge/tx/${observationId}.svg`,
    signature_valid: verifyObservation(candidate).ok,
  };
}

export function normalizeObservations(root, {origin = DEFAULT_ORIGIN, repo = null, pr = null, verdict = null,
  observer = null, agent = null, ecosystem = null, house = null, limit = 20} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const prFilter = cleanPrFilter(pr);
  const verdictFilter = cleanVerdictFilter(verdict);
  const observerFilter = cleanHandleFilter(observer, 'observer');
  const agentFilter = cleanAgentFilter(agent);
  const ecoFilter = cleanEcosystemFilter(ecosystem);
  const houseFilter = cleanHandleFilter(house, 'house');
  const maxRows = cleanLimit(limit);
  const rawList = Array.isArray(j.observations) ? j.observations
    : Array.isArray(j.items) ? j.items
    : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(x => normalizeObservationRow(x, cleanOrig)).filter(Boolean);
  if (repoFilter) rows = rows.filter(r => r.repo !== null && r.repo.toLowerCase() === repoFilter);
  if (prFilter !== null) rows = rows.filter(r => r.pr_number === prFilter);
  if (verdictFilter) rows = rows.filter(r => r.verdict === verdictFilter);
  if (observerFilter) rows = rows.filter(r => r.observer_handle === observerFilter);
  if (agentFilter) rows = rows.filter(r => r.agent_attribution === agentFilter);
  if (ecoFilter) rows = rows.filter(r => r.ecosystem === ecoFilter);
  if (houseFilter) rows = rows.filter(r => r.house_handle === houseFilter);
  rows = rows.slice(0, maxRows);
  return {
    protocol: OBSERVATION_PROTOCOL,
    origin: cleanOrig,
    repo: repoFilter,
    pr_number: prFilter,
    verdict: verdictFilter,
    observer: observerFilter,
    agent: agentFilter,
    ecosystem: ecoFilter,
    house: houseFilter,
    limit: maxRows,
    summary: {
      total_count: rows.length,
      valid_count: rows.filter(r => r.signature_valid).length,
      proven_count: rows.filter(r => r.verdict === 'proven').length,
      tautological_test_count: rows.filter(r => r.verdict === 'tautological_test').length,
      fix_failed_count: rows.filter(r => r.verdict === 'fix_failed').length,
    },
    observations: rows,
  };
}

export async function fetchObservations({repo = null, pr = null, verdict = null, observer = null, agent = null,
  ecosystem = null, house = null, limit = 20, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const prFilter = cleanPrFilter(pr);
  const verdictFilter = cleanVerdictFilter(verdict);
  const observerFilter = cleanHandleFilter(observer, 'observer');
  const agentFilter = cleanAgentFilter(agent);
  const ecoFilter = cleanEcosystemFilter(ecosystem);
  const houseFilter = cleanHandleFilter(house, 'house');
  const maxRows = cleanLimit(limit);
  const qs = [];
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (prFilter !== null) qs.push(`pr=${encodeURIComponent(String(prFilter))}`);
  if (verdictFilter) qs.push(`verdict=${encodeURIComponent(verdictFilter)}`);
  if (observerFilter) qs.push(`observer=${encodeURIComponent(observerFilter)}`);
  if (agentFilter) qs.push(`agent=${encodeURIComponent(agentFilter)}`);
  if (ecoFilter) qs.push(`ecosystem=${encodeURIComponent(ecoFilter)}`);
  if (houseFilter) qs.push(`house=${encodeURIComponent(houseFilter)}`);
  qs.push(`limit=${maxRows}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/observations?${qs.join('&')}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills observations list');
  }
  const j = res.json;
  if ((typeof j.protocol === 'string' && !OBS_PROTO_RE.test(j.protocol))
    || (!Array.isArray(j.observations) && !Array.isArray(j.items) && !Array.isArray(j.rows))) {
    fail('not_available', 'gitbills.com has no GitBills observations list yet.');
  }
  return normalizeObservations(j, {origin: cleanOrig, repo: repoFilter, pr: prFilter, verdict: verdictFilter,
    observer: observerFilter, agent: agentFilter, ecosystem: ecoFilter, house: houseFilter, limit: maxRows});
}

export function verifyRequestStatement(req) {
  if (!isObj(req)) fail('invalid_field', 'invalid verify request');
  if (typeof req.network !== 'string' || !NET_RE.test(req.network)) fail('invalid_field', 'invalid network');
  if (typeof req.request_id !== 'string' || !VERIFY_REQUEST_ID_RE.test(req.request_id)) {
    fail('invalid_field', 'invalid request_id');
  }
  if (typeof req.requester_handle !== 'string' || !HANDLE_RE.test(req.requester_handle)) {
    fail('invalid_field', 'invalid requester_handle');
  }
  if (typeof req.requester_pubkey !== 'string' || !PUBKEY_RE.test(req.requester_pubkey)) {
    fail('invalid_field', 'invalid requester_pubkey');
  }
  if (!isValidBillRepo(req.repo)) fail('invalid_repo', 'invalid repo');
  if (!safeInt(req.pr_number, 1, MAX_PR_NUMBER)) fail('invalid_field', 'invalid pr_number');
  if (typeof req.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(req.target_head_sha)) {
    fail('invalid_sha', 'invalid target_head_sha');
  }
  if (typeof req.target_diff_sha256 !== 'string' || !HEX64_RE.test(req.target_diff_sha256)) {
    fail('invalid_field', 'invalid target_diff_sha256');
  }
  if (!safeInt(req.reward_units, 1, MAX_REWARD_UNITS)) fail('invalid_field', 'invalid reward_units');
  const createdMs = parseIsoMs(req.created_at);
  const expiresMs = parseIsoMs(req.expires_at);
  if (createdMs === null) fail('invalid_field', 'invalid created_at');
  if (expiresMs === null) fail('invalid_field', 'invalid expires_at');
  if (expiresMs <= createdMs || expiresMs - createdMs > MAX_EXPIRES_MS) {
    fail('invalid_field', 'expires_at must be after created_at and within 90 days');
  }
  return [
    VERIFY_REQUEST_PROTOCOL,
    req.network,
    req.request_id,
    req.requester_handle,
    req.requester_pubkey.toLowerCase(),
    req.repo.toLowerCase(),
    String(req.pr_number),
    req.target_head_sha.toLowerCase(),
    req.target_diff_sha256.toLowerCase(),
    String(req.reward_units),
    req.created_at,
    req.expires_at,
  ].join('\n');
}

export function createVerifyRequest(fields, identity = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'createVerifyRequest requires a fields object');
  const {rec, sk} = resolveIdentityAndKey(identity, fields, signOptions);
  const requesterPubkey = derivePublicKey(sk);
  if (fields.requester_pubkey !== undefined && fields.requester_pubkey !== null && fields.requester_pubkey !== requesterPubkey) {
    fail('invalid_field', 'requester_pubkey does not match secret_key');
  }
  const network = fields.network ?? rec?.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const requestId = fields.request_id ?? fields.requestId ?? createVerifyRequestId();
  if (typeof requestId !== 'string' || !VERIFY_REQUEST_ID_RE.test(requestId)) {
    fail('invalid_field', 'request_id must match gbrq_<16 lowercase hex>');
  }
  const requesterHandle = fields.requester_handle ?? fields.requesterHandle ?? rec?.handle ?? fields.handle;
  if (typeof requesterHandle !== 'string' || !HANDLE_RE.test(requesterHandle)) {
    fail('invalid_field', 'requester_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const repo = cleanBillRepo(fields.repo);
  const prNumber = fields.pr_number ?? fields.prNumber;
  if (!safeInt(prNumber, 1, MAX_PR_NUMBER)) {
    fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000');
  }
  const targetHeadSha = cleanSha(fields.target_head_sha ?? fields.targetHeadSha ?? fields.head_sha ?? fields.headSha);
  const rawDiff = fields.target_diff_sha256 ?? fields.targetDiffSha256 ?? fields.diff_sha256 ?? fields.diffSha256;
  let targetDiffSha256 = ZERO_HASH;
  if (rawDiff !== undefined && rawDiff !== null) {
    const trimmed = typeof rawDiff === 'string' ? rawDiff.trim() : '';
    if (!HEX64_ANY_RE.test(trimmed)) fail('invalid_field', 'target_diff_sha256 must be 64 hex characters');
    targetDiffSha256 = trimmed.toLowerCase();
  }
  const rewardUnits = fields.reward_units ?? fields.rewardUnits ?? fields.amount_units ?? fields.amountUnits ?? DEFAULT_VERIFY_REWARD_UNITS;
  if (!safeInt(rewardUnits, 1, MAX_REWARD_UNITS)) {
    fail('invalid_field', 'reward_units must be a whole number from 1 to 1000000000000');
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  const createdMs = parseIsoMs(createdAt);
  if (createdMs === null) fail('invalid_field', 'invalid created_at');
  let expiresAt = fields.expires_at ?? fields.expiresAt ?? null;
  if (expiresAt === null) {
    const days = fields.expires_days ?? fields.expiresDays ?? 30;
    if (!safeInt(days, 1, 90)) fail('invalid_field', 'expires_days must be a whole number from 1 to 90');
    expiresAt = new Date(createdMs + days * 86_400_000).toISOString();
  }
  const expiresMs = parseIsoMs(expiresAt);
  if (expiresMs === null || expiresMs <= createdMs || expiresMs - createdMs > MAX_EXPIRES_MS) {
    fail('invalid_field', 'expires_at must be after created_at and within 90 days');
  }
  const draft = {
    protocol: VERIFY_REQUEST_PROTOCOL,
    network,
    request_id: requestId,
    requester_handle: requesterHandle,
    requester_pubkey: requesterPubkey,
    repo,
    pr_number: prNumber,
    target_head_sha: targetHeadSha,
    target_diff_sha256: targetDiffSha256,
    reward_units: rewardUnits,
    created_at: createdAt,
    expires_at: expiresAt,
  };
  const stmt = verifyRequestStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, {
      deterministic: opts.deterministic === true || fields.deterministic === true,
      ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
    }),
  };
}

export const signVerifyRequest = createVerifyRequest;

export function verifyVerifyRequest(input, options = {}) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_verify_request'}; }
  }
  const r = isObj(raw) && raw.signature === undefined && isObj(raw.verify_request) ? raw.verify_request
    : isObj(raw) && raw.signature === undefined && isObj(raw.request) ? raw.request : raw;
  if (!isObj(r)) return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_verify_request'};
  if (r.protocol !== VERIFY_REQUEST_PROTOCOL) return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof r.network !== 'string' || !NET_RE.test(r.network)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof r.request_id !== 'string' || !VERIFY_REQUEST_ID_RE.test(r.request_id)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_request_id'};
  }
  if (typeof r.requester_handle !== 'string' || !HANDLE_RE.test(r.requester_handle)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_requester_handle'};
  }
  if (typeof r.requester_pubkey !== 'string' || !PUBKEY_RE.test(r.requester_pubkey) || !isValidPublicKey(r.requester_pubkey)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_requester_pubkey'};
  }
  if (!isValidBillRepo(r.repo)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_repo'};
  }
  if (!safeInt(r.pr_number, 1, MAX_PR_NUMBER)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_pr_number'};
  }
  if (typeof r.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(r.target_head_sha)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_target_head_sha'};
  }
  if (typeof r.target_diff_sha256 !== 'string' || !HEX64_RE.test(r.target_diff_sha256)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_target_diff_sha256'};
  }
  if (!safeInt(r.reward_units, 1, MAX_REWARD_UNITS)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_reward_units'};
  }
  const createdMs = parseIsoMs(r.created_at);
  if (createdMs === null) return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  const expiresMs = parseIsoMs(r.expires_at);
  if (expiresMs === null) return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_expires_at'};
  if (expiresMs <= createdMs || expiresMs - createdMs > MAX_EXPIRES_MS) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_expiry_window'};
  }
  const nowMs = isObj(options) && options.nowMs !== undefined ? options.nowMs : null;
  if (nowMs !== null) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) fail('invalid_field', 'nowMs must be a non-negative integer');
    if (nowMs >= expiresMs) return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'expired'};
  }
  if (r.status !== undefined && r.status !== null && !VERIFY_REQUEST_STATUSES.includes(r.status)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_status'};
  }
  if (r.fulfilled_by_handle !== undefined && r.fulfilled_by_handle !== null) {
    if (typeof r.fulfilled_by_handle !== 'string' || !HANDLE_RE.test(r.fulfilled_by_handle)) {
      return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_fulfilled_by_handle'};
    }
    if (r.fulfilled_by_handle === r.requester_handle) {
      return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'self_fulfillment'};
    }
  }
  if (typeof r.signature !== 'string' || !SIG_RE.test(r.signature)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = verifyRequestStatement(r);
  if (!schnorrVerify(r.signature, stmt, r.requester_pubkey)) {
    return {protocol: VERIFY_REQUEST_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: VERIFY_REQUEST_PROTOCOL,
    ok: true,
    network: r.network,
    request_id: r.request_id,
    requester_handle: r.requester_handle,
    requester_pubkey: r.requester_pubkey,
    repo: r.repo.toLowerCase(),
    pr_number: r.pr_number,
    target_head_sha: r.target_head_sha,
    target_diff_sha256: r.target_diff_sha256,
    reward_units: r.reward_units,
    created_at: r.created_at,
    expires_at: r.expires_at,
  };
}

export function verifyRequestToObligation(req) {
  if (!isObj(req) || req.status !== 'fulfilled') return null;
  if (typeof req.request_id !== 'string' || !VERIFY_REQUEST_ID_RE.test(req.request_id)) return null;
  if (typeof req.requester_handle !== 'string' || !HANDLE_RE.test(req.requester_handle)) return null;
  if (typeof req.fulfilled_by_handle !== 'string' || !HANDLE_RE.test(req.fulfilled_by_handle)) return null;
  if (req.fulfilled_by_handle === req.requester_handle) return null;
  if (!isValidBillRepo(req.repo) || !safeInt(req.pr_number, 1, MAX_PR_NUMBER)) return null;
  if (!safeInt(req.reward_units, 1, MAX_REWARD_UNITS)) return null;
  if (req.signature !== undefined && req.signature !== null && !verifyVerifyRequest(req).ok) return null;
  return {
    obligation_id: req.request_id,
    kind: 'verify_request',
    debtor_handle: req.requester_handle,
    creditor_handle: req.fulfilled_by_handle,
    amount_units: req.reward_units,
    ref: `${req.repo.toLowerCase()}#${req.pr_number}`,
  };
}

export function collectVerifyRequestObligations(requests) {
  if (!Array.isArray(requests)) return [];
  return requests.map(verifyRequestToObligation).filter(Boolean);
}

export function compareVerifyRequests(a, b) {
  const aRecip = a.reciprocity_tier === 'reciprocal_peer' ? 1 : 0;
  const bRecip = b.reciprocity_tier === 'reciprocal_peer' ? 1 : 0;
  if (bRecip !== aRecip) return bRecip - aRecip;
  if (b.reward_units !== a.reward_units) return b.reward_units - a.reward_units;
  const aMs = parseIsoMs(a.created_at) ?? 0;
  const bMs = parseIsoMs(b.created_at) ?? 0;
  if (bMs !== aMs) return bMs > aMs ? 1 : -1;
  return a.request_id < b.request_id ? -1 : a.request_id > b.request_id ? 1 : 0;
}

export async function postVerifyRequest(req, optsOrOrigin = {}) {
  const payload = isObj(req) && req.signature === undefined && isObj(req.verify_request) ? req.verify_request : req;
  const vRes = verifyVerifyRequest(payload);
  if (!vRes.ok) fail('invalid_field', `invalid verify request (${vRes.reason})`);
  const {origin, fetchImpl} = resolveRemoteCallOpts(optsOrOrigin);
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/verify-requests`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/verify-requests failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

function normalizeVerifyRequestRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const r = isObj(item.verify_request) ? item.verify_request : isObj(item.request) ? item.request : item;
  const requestId = typeof r.request_id === 'string' && VERIFY_REQUEST_ID_RE.test(r.request_id) ? r.request_id : null;
  if (!requestId) return null;
  const network = typeof r.network === 'string' && NET_RE.test(r.network) ? r.network : 'valun-testnet-1';
  const requesterHandle = typeof r.requester_handle === 'string' && HANDLE_RE.test(r.requester_handle) ? r.requester_handle : null;
  const requesterPubkey = typeof r.requester_pubkey === 'string' && PUBKEY_RE.test(r.requester_pubkey) ? r.requester_pubkey : null;
  const repo = typeof r.repo === 'string' && isValidBillRepo(r.repo.trim()) ? r.repo.trim().toLowerCase() : null;
  const prNumber = boundedInt(r.pr_number, 1, MAX_PR_NUMBER);
  if (!repo || prNumber === null) return null;
  const targetHeadSha = typeof r.target_head_sha === 'string' && SHA40_LOWER_RE.test(r.target_head_sha.toLowerCase())
    ? r.target_head_sha.toLowerCase() : null;
  const targetDiffSha256 = typeof r.target_diff_sha256 === 'string' && HEX64_RE.test(r.target_diff_sha256.toLowerCase())
    ? r.target_diff_sha256.toLowerCase() : ZERO_HASH;
  const rewardUnits = boundedInt(r.reward_units, 1, MAX_REWARD_UNITS) ?? DEFAULT_VERIFY_REWARD_UNITS;
  const createdAt = typeof r.created_at === 'string' && isValidIsoUtc(r.created_at) ? r.created_at : null;
  const expiresAt = typeof r.expires_at === 'string' && isValidIsoUtc(r.expires_at) ? r.expires_at : null;
  const signature = typeof r.signature === 'string' && SIG_RE.test(r.signature) ? r.signature : null;
  const status = VERIFY_REQUEST_STATUSES.includes(r.status) ? r.status : 'open';
  const reciprocityTier = RECIPROCITY_TIERS.includes(r.reciprocity_tier) ? r.reciprocity_tier : 'cold_start';
  const requesterContributionsCount = boundedInt(r.requester_contributions_count, 0, 1_000_000) ?? 0;
  const fulfilledByHandle = typeof r.fulfilled_by_handle === 'string' && HANDLE_RE.test(r.fulfilled_by_handle)
    ? r.fulfilled_by_handle : null;
  const fulfillmentReceiptId = typeof r.fulfillment_receipt_id === 'string' && RECEIPT_ID_RE.test(r.fulfillment_receipt_id)
    ? r.fulfillment_receipt_id : null;
  const fulfillmentVerdict = OBSERVATION_VERDICTS.includes(r.fulfillment_verdict) ? r.fulfillment_verdict : null;
  const fulfilledAt = typeof r.fulfilled_at === 'string' && isValidIsoUtc(r.fulfilled_at) ? r.fulfilled_at : null;
  const candidate = {
    protocol: VERIFY_REQUEST_PROTOCOL,
    network,
    request_id: requestId,
    requester_handle: requesterHandle,
    requester_pubkey: requesterPubkey,
    repo,
    pr_number: prNumber,
    target_head_sha: targetHeadSha,
    target_diff_sha256: targetDiffSha256,
    reward_units: rewardUnits,
    created_at: createdAt,
    expires_at: expiresAt,
    signature,
  };
  return {
    ...candidate,
    status,
    reciprocity_tier: reciprocityTier,
    requester_contributions_count: requesterContributionsCount,
    fulfilled_by_handle: fulfilledByHandle,
    fulfillment_receipt_id: fulfillmentReceiptId,
    fulfillment_verdict: fulfillmentVerdict,
    fulfilled_at: fulfilledAt,
    tx_url: `${cleanOrig}/tx/${requestId}`,
    badge_url: `${cleanOrig}/badge/tx/${requestId}.svg`,
    signature_valid: signature === null ? false : verifyVerifyRequest(candidate).ok,
  };
}

export function normalizeVerifyRequests(root, {origin = DEFAULT_ORIGIN, status = null, repo = null, requester = null,
  limit = 20} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const statusFilter = status === null || status === undefined ? null
    : (VERIFY_REQUEST_STATUSES.includes(status) ? status : fail('invalid_field', 'status must be open or fulfilled'));
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const requesterFilter = cleanHandleFilter(requester, 'requester');
  const maxRows = cleanLimit(limit);
  const rawList = Array.isArray(j.verify_requests) ? j.verify_requests
    : Array.isArray(j.verification_requests) ? j.verification_requests
    : Array.isArray(j.requests) ? j.requests
    : Array.isArray(j.items) ? j.items : [];
  let rows = rawList.map(x => normalizeVerifyRequestRow(x, cleanOrig)).filter(Boolean);
  if (statusFilter) rows = rows.filter(r => r.status === statusFilter);
  if (repoFilter) rows = rows.filter(r => r.repo === repoFilter);
  if (requesterFilter) rows = rows.filter(r => r.requester_handle === requesterFilter);
  rows = rows.slice(0, maxRows);
  return {
    protocol: VERIFY_REQUEST_PROTOCOL,
    origin: cleanOrig,
    status: statusFilter,
    repo: repoFilter,
    requester: requesterFilter,
    limit: maxRows,
    summary: {
      total_count: rows.length,
      open_count: rows.filter(r => r.status === 'open').length,
      fulfilled_count: rows.filter(r => r.status === 'fulfilled').length,
      reciprocal_peer_count: rows.filter(r => r.reciprocity_tier === 'reciprocal_peer').length,
      total_reward_units: rows.reduce((acc, r) => acc + r.reward_units, 0),
    },
    verify_requests: rows,
  };
}

export async function fetchVerifyRequests({status = null, repo = null, requester = null, limit = 20,
  origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const statusFilter = status === null || status === undefined ? null
    : (VERIFY_REQUEST_STATUSES.includes(status) ? status : fail('invalid_field', 'status must be open or fulfilled'));
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const requesterFilter = cleanHandleFilter(requester, 'requester');
  const maxRows = cleanLimit(limit);
  const qs = [];
  if (statusFilter) qs.push(`status=${encodeURIComponent(statusFilter)}`);
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (requesterFilter) qs.push(`requester=${encodeURIComponent(requesterFilter)}`);
  qs.push(`limit=${maxRows}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/verify-requests?${qs.join('&')}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills verification requests');
  }
  const j = res.json;
  if ((typeof j.protocol === 'string' && !OBS_PROTO_RE.test(j.protocol))
    || (!Array.isArray(j.verify_requests) && !Array.isArray(j.verification_requests)
      && !Array.isArray(j.requests) && !Array.isArray(j.items))) {
    fail('not_available', 'gitbills.com has no verification requests endpoint yet.');
  }
  return normalizeVerifyRequests(j, {origin: cleanOrig, status: statusFilter, repo: repoFilter,
    requester: requesterFilter, limit: maxRows});
}

function normalizeAgentLeaderboard(rawList, rows, cleanOrig, agentFilter) {
  if (Array.isArray(rawList)) {
    const out = [];
    for (const item of rawList) {
      if (!isObj(item) || typeof item.agent !== 'string' || !AGENT_ATTRIBUTIONS.includes(item.agent)) continue;
      if (agentFilter && item.agent !== agentFilter) continue;
      const distinctPrs = boundedInt(item.distinct_prs, 0, 10_000_000) ?? 0;
      const provenPrs = boundedInt(item.proven_prs, 0, 10_000_000) ?? 0;
      const tautPrs = boundedInt(item.tautological_prs, 0, 10_000_000) ?? 0;
      const failPrs = boundedInt(item.fix_failed_prs, 0, 10_000_000) ?? 0;
      const gradeAPrs = boundedInt(item.grade_a_prs, 0, 10_000_000) ?? 0;
      const corrPrs = boundedInt(item.corroborated_2of2_prs, 0, 10_000_000) ?? 0;
      const label = typeof item.label === 'string' && item.label.trim() ? displayText(item.label.trim(), 48) : AGENT_LABELS[item.agent];
      const expectedBadge = `${cleanOrig}/badge/agent/${item.agent}.svg`;
      const badgeUrl = typeof item.badge_url === 'string' && item.badge_url.startsWith(`${cleanOrig}/badge/agent/`)
        ? item.badge_url : expectedBadge;
      out.push({
        agent: item.agent,
        label,
        distinct_prs: distinctPrs,
        proven_prs: provenPrs,
        proven_pct: pctNum(item.proven_pct, ratioPct(provenPrs, distinctPrs)),
        tautological_prs: tautPrs,
        tautological_pct: pctNum(item.tautological_pct, ratioPct(tautPrs, distinctPrs)),
        fix_failed_prs: failPrs,
        fix_failed_pct: pctNum(item.fix_failed_pct, ratioPct(failPrs, distinctPrs)),
        grade_a_prs: gradeAPrs,
        grade_a_pct: pctNum(item.grade_a_pct, ratioPct(gradeAPrs, distinctPrs)),
        corroborated_2of2_prs: corrPrs,
        badge_url: badgeUrl,
      });
    }
    return out.sort((a, b) => (b.distinct_prs - a.distinct_prs) || (a.agent < b.agent ? -1 : a.agent > b.agent ? 1 : 0));
  }
  const byAgent = new Map();
  for (const r of rows) {
    if (!r.agent_attribution) continue;
    const key = `${r.repo ?? 'local'}#${r.pr_number}`;
    if (!byAgent.has(r.agent_attribution)) byAgent.set(r.agent_attribution, new Map());
    const prs = byAgent.get(r.agent_attribution);
    if (!prs.has(key)) prs.set(key, {verdicts: new Set(), observers: new Set(), gradeA: false});
    const entry = prs.get(key);
    if (r.verdict) entry.verdicts.add(r.verdict);
    if (r.observer_handle) entry.observers.add(r.observer_handle);
    if (r.risk_grade === 'A') entry.gradeA = true;
  }
  const out = [];
  for (const [agent, prs] of byAgent.entries()) {
    const distinctPrs = prs.size;
    let provenPrs = 0, tautPrs = 0, failPrs = 0, gradeAPrs = 0, corrPrs = 0;
    for (const p of prs.values()) {
      if (p.verdicts.has('proven')) provenPrs++;
      else if (p.verdicts.has('tautological_test')) tautPrs++;
      else if (p.verdicts.has('fix_failed')) failPrs++;
      if (p.gradeA) gradeAPrs++;
      if (p.observers.size >= 2) corrPrs++;
    }
    out.push({
      agent,
      label: AGENT_LABELS[agent],
      distinct_prs: distinctPrs,
      proven_prs: provenPrs,
      proven_pct: ratioPct(provenPrs, distinctPrs),
      tautological_prs: tautPrs,
      tautological_pct: ratioPct(tautPrs, distinctPrs),
      fix_failed_prs: failPrs,
      fix_failed_pct: ratioPct(failPrs, distinctPrs),
      grade_a_prs: gradeAPrs,
      grade_a_pct: ratioPct(gradeAPrs, distinctPrs),
      corroborated_2of2_prs: corrPrs,
      badge_url: `${cleanOrig}/badge/agent/${agent}.svg`,
    });
  }
  return out.sort((a, b) => (b.distinct_prs - a.distinct_prs) || (a.agent < b.agent ? -1 : a.agent > b.agent ? 1 : 0));
}

function normalizeEcosystemBreakdown(rawList, rows, ecoFilter) {
  if (Array.isArray(rawList)) {
    const out = [];
    for (const item of rawList) {
      if (!isObj(item) || typeof item.ecosystem !== 'string' || !OBSERVATION_ECOSYSTEMS.includes(item.ecosystem)) continue;
      if (ecoFilter && item.ecosystem !== ecoFilter) continue;
      const distinctPrs = boundedInt(item.distinct_prs, 0, 10_000_000) ?? 0;
      const distinctRepos = boundedInt(item.distinct_repos, 0, 10_000_000) ?? 0;
      const provenPrs = boundedInt(item.proven_prs, 0, 10_000_000) ?? 0;
      const tautPrs = boundedInt(item.tautological_prs, 0, 10_000_000) ?? 0;
      const failPrs = boundedInt(item.fix_failed_prs, 0, 10_000_000) ?? 0;
      out.push({
        ecosystem: item.ecosystem,
        distinct_prs: distinctPrs,
        distinct_repos: distinctRepos,
        proven_prs: provenPrs,
        proven_pct: pctNum(item.proven_pct, ratioPct(provenPrs, distinctPrs)),
        tautological_prs: tautPrs,
        tautological_pct: pctNum(item.tautological_pct, ratioPct(tautPrs, distinctPrs)),
        fix_failed_prs: failPrs,
        fix_failed_pct: pctNum(item.fix_failed_pct, ratioPct(failPrs, distinctPrs)),
      });
    }
    return out.sort((a, b) => (b.distinct_prs - a.distinct_prs) || (a.ecosystem < b.ecosystem ? -1 : a.ecosystem > b.ecosystem ? 1 : 0));
  }
  const byEco = new Map();
  for (const r of rows) {
    if (!r.ecosystem) continue;
    if (!byEco.has(r.ecosystem)) byEco.set(r.ecosystem, {prs: new Map(), repos: new Set()});
    const bucket = byEco.get(r.ecosystem);
    if (r.repo) bucket.repos.add(r.repo.toLowerCase());
    const key = `${r.repo ?? 'local'}#${r.pr_number}`;
    if (!bucket.prs.has(key)) bucket.prs.set(key, new Set());
    if (r.verdict) bucket.prs.get(key).add(r.verdict);
  }
  const out = [];
  for (const [ecosystem, bucket] of byEco.entries()) {
    const distinctPrs = bucket.prs.size;
    let provenPrs = 0, tautPrs = 0, failPrs = 0;
    for (const verdicts of bucket.prs.values()) {
      if (verdicts.has('proven')) provenPrs++;
      else if (verdicts.has('tautological_test')) tautPrs++;
      else if (verdicts.has('fix_failed')) failPrs++;
    }
    out.push({
      ecosystem,
      distinct_prs: distinctPrs,
      distinct_repos: bucket.repos.size,
      proven_prs: provenPrs,
      proven_pct: ratioPct(provenPrs, distinctPrs),
      tautological_prs: tautPrs,
      tautological_pct: ratioPct(tautPrs, distinctPrs),
      fix_failed_prs: failPrs,
      fix_failed_pct: ratioPct(failPrs, distinctPrs),
    });
  }
  return out.sort((a, b) => (b.distinct_prs - a.distinct_prs) || (a.ecosystem < b.ecosystem ? -1 : a.ecosystem > b.ecosystem ? 1 : 0));
}

export function normalizeObservatory(root, {origin = DEFAULT_ORIGIN, verdict = null, repo = null, agent = null,
  ecosystem = null, house = null, limit = 20} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const verdictFilter = cleanVerdictFilter(verdict);
  const agentFilter = cleanAgentFilter(agent);
  const ecoFilter = cleanEcosystemFilter(ecosystem);
  const houseFilter = cleanHandleFilter(house, 'house');
  const maxRows = cleanLimit(limit);
  const obsView = normalizeObservations(j, {origin: cleanOrig, repo: repoFilter, verdict: verdictFilter,
    agent: agentFilter, ecosystem: ecoFilter, house: houseFilter, limit: maxRows});
  const rows = obsView.observations;
  const rawReqs = Array.isArray(j.open_verify_requests) ? j.open_verify_requests
    : Array.isArray(j.verify_requests) ? j.verify_requests
    : Array.isArray(j.verification_requests) ? j.verification_requests : [];
  const reqView = normalizeVerifyRequests({verify_requests: rawReqs}, {origin: cleanOrig, repo: repoFilter, limit: maxRows});
  const srv = isObj(j.summary) ? j.summary : isObj(j.stats) ? j.stats : {};
  const distinctRepos = new Set(rows.map(r => r.repo).filter(Boolean)).size;
  const distinctObservers = new Set(rows.map(r => r.observer_handle).filter(Boolean)).size;
  const agentLeaderboard = normalizeAgentLeaderboard(j.agent_leaderboard, rows, cleanOrig, agentFilter);
  const ecosystemBreakdown = normalizeEcosystemBreakdown(j.ecosystem_breakdown, rows, ecoFilter);
  return {
    protocol: OBSERVATORY_PROTOCOL,
    origin: cleanOrig,
    repo: repoFilter,
    verdict: verdictFilter,
    agent: agentFilter,
    ecosystem: ecoFilter,
    house: houseFilter,
    limit: maxRows,
    summary: {
      total_observations: boundedInt(srv.total_observations ?? srv.total_count, 0, 10_000_000) ?? rows.length,
      valid_observations: boundedInt(srv.valid_observations ?? srv.valid_count, 0, 10_000_000) ?? obsView.summary.valid_count,
      proven_count: boundedInt(srv.proven_count, 0, 10_000_000) ?? obsView.summary.proven_count,
      tautological_test_count: boundedInt(srv.tautological_test_count, 0, 10_000_000) ?? obsView.summary.tautological_test_count,
      fix_failed_count: boundedInt(srv.fix_failed_count, 0, 10_000_000) ?? obsView.summary.fix_failed_count,
      bwrap_count: boundedInt(srv.bwrap_count, 0, 10_000_000) ?? rows.filter(r => r.sandbox_mode === 'bwrap-no-net').length,
      docker_count: boundedInt(srv.docker_count, 0, 10_000_000) ?? rows.filter(r => r.sandbox_mode === 'docker-no-net').length,
      worktree_count: boundedInt(srv.worktree_count, 0, 10_000_000) ?? rows.filter(r => r.sandbox_mode === 'worktree').length,
      distinct_repos: boundedInt(srv.distinct_repos, 0, 10_000_000) ?? distinctRepos,
      distinct_observers: boundedInt(srv.distinct_observers, 0, 10_000_000) ?? distinctObservers,
      open_verify_requests: boundedInt(srv.open_verify_requests, 0, 10_000_000) ?? reqView.summary.open_count,
    },
    agent_leaderboard: agentLeaderboard,
    ecosystem_breakdown: ecosystemBreakdown,
    observations: rows,
    verify_requests: reqView.verify_requests,
  };
}

export async function fetchObservatory({verdict = null, repo = null, agent = null, ecosystem = null, house = null,
  limit = 20, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const verdictFilter = cleanVerdictFilter(verdict);
  const agentFilter = cleanAgentFilter(agent);
  const ecoFilter = cleanEcosystemFilter(ecosystem);
  const houseFilter = cleanHandleFilter(house, 'house');
  const maxRows = cleanLimit(limit);
  const qs = [];
  if (verdictFilter) qs.push(`verdict=${encodeURIComponent(verdictFilter)}`);
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (agentFilter) qs.push(`agent=${encodeURIComponent(agentFilter)}`);
  if (ecoFilter) qs.push(`ecosystem=${encodeURIComponent(ecoFilter)}`);
  if (houseFilter) qs.push(`house=${encodeURIComponent(houseFilter)}`);
  qs.push(`limit=${maxRows}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/observatory?${qs.join('&')}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status === 200) {
    if (!isObj(res.json)) httpFail(502, host, 'GitBills observatory');
    const j = res.json;
    if ((typeof j.protocol === 'string' && !OBS_PROTO_RE.test(j.protocol))
      || (!Array.isArray(j.observations) && !isObj(j.summary) && !isObj(j.stats))) {
      fail('not_available', 'gitbills.com has no GitBills observatory yet.');
    }
    return normalizeObservatory(j, {origin: cleanOrig, verdict: verdictFilter, repo: repoFilter, agent: agentFilter,
      ecosystem: ecoFilter, house: houseFilter, limit: maxRows});
  }
  if (res.status !== 404) httpFail(res.status, host, 'GitBills observatory');
  try {
    const obsView = await fetchObservations({repo: repoFilter, verdict: verdictFilter, agent: agentFilter,
      ecosystem: ecoFilter, house: houseFilter, limit: maxRows, origin: cleanOrig, fetchImpl});
    return normalizeObservatory({observations: obsView.observations}, {origin: cleanOrig, verdict: verdictFilter,
      repo: repoFilter, agent: agentFilter, ecosystem: ecoFilter, house: houseFilter, limit: maxRows});
  } catch (e) {
    if (e instanceof GitBillsError && e.code === 'not_found') {
      fail('not_found', `GitBills observatory was not found on ${host}.`);
    }
    throw e;
  }
}

export function formatObservatoryTerminal(view) {
  const s = view.summary;
  const filters = [view.repo, view.verdict && `verdict=${view.verdict}`, view.agent && `agent=${view.agent}`,
    view.ecosystem && `ecosystem=${view.ecosystem}`, view.house && `house=@${view.house}`].filter(Boolean);
  const note = filters.length ? ` [${filters.join(', ')}]` : '';
  const lines = [
    `GitBills Execution Observatory (${view.protocol})${note}: ${s.total_observations} observation(s) `
      + `(proven: ${s.proven_count}, tautological: ${s.tautological_test_count}, fix_failed: ${s.fix_failed_count})`,
    `  Sandboxes:  bwrap-no-net=${s.bwrap_count}, docker-no-net=${s.docker_count}, worktree=${s.worktree_count} `
      + `| repos=${s.distinct_repos}, observers=${s.distinct_observers}, open_requests=${s.open_verify_requests}`,
  ];
  if (Array.isArray(view.agent_leaderboard) && view.agent_leaderboard.length) {
    lines.push('  Agent Leaderboard:');
    for (const a of view.agent_leaderboard) {
      lines.push(
        `    ${a.label} (${a.agent}): ${a.distinct_prs} PR(s), ${a.proven_pct}% proven, ${a.tautological_pct}% tautological, ${a.grade_a_pct}% grade A`,
      );
    }
  }
  if (Array.isArray(view.ecosystem_breakdown) && view.ecosystem_breakdown.length) {
    lines.push('  Ecosystem Breakdown:');
    for (const e of view.ecosystem_breakdown) {
      lines.push(
        `    ${e.ecosystem}: ${e.distinct_prs} PR(s) across ${e.distinct_repos} repo(s), ${e.proven_pct}% proven, ${e.tautological_pct}% tautological`,
      );
    }
  }
  if (!view.observations.length) {
    lines.push('  No matching execution observations recorded yet.');
    return lines.join('\n');
  }
  for (const o of view.observations) {
    const tgt = o.repo ? (o.pr_number > 0 ? `${o.repo}#${o.pr_number}` : o.repo) : 'local';
    const head12 = o.head_sha ? o.head_sha.slice(0, 12) : '?';
    lines.push(
      `  [${o.verdict ?? '?'}] ${o.observation_id} ${tgt} @ ${head12} (${o.sandbox_mode}, exit ${o.fail_before_exit ?? '?'}->${o.pass_after_exit ?? '?'}, grade ${o.risk_grade ?? '?'}) by @${o.observer_handle ?? '?'}`,
    );
  }
  return lines.join('\n');
}

export function formatObserveRunTerminal(result) {
  const o = result.observation;
  const tgt = o.repo ? (o.pr_number > 0 ? `${o.repo}#${o.pr_number}` : o.repo) : (o.pr_number > 0 ? `PR #${o.pr_number}` : 'local');
  const lines = [
    `GitBills observation (${result.protocol}): ${o.observation_id} on ${tgt} [${o.verdict}] (${result.posted ? 'posted' : 'offline'}, ${o.sandbox_mode})`,
    `  Observer:   @${o.observer_handle} (${o.observer_pubkey})`,
    `  Commits:    base ${o.base_sha.slice(0, 12)} -> head ${o.head_sha.slice(0, 12)} (diff ${o.diff_sha256.slice(0, 12)}, grade ${o.risk_grade})`,
    `  Execution:  fail-before exit ${o.fail_before_exit} -> pass-after exit ${o.pass_after_exit} (${o.test_files.length} test file(s))`,
    `  Command:    ${displayText(o.test_command, 140)}`,
  ];
  if (result.tx_url) lines.push(`  Receipt:    ${result.tx_url}`);
  return lines.join('\n');
}

export function formatObserveVerifyTerminal(res) {
  if (!res.ok) return `GitBills observation verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  const tgt = res.repo ? (res.pr_number > 0 ? `${res.repo}#${res.pr_number}` : res.repo)
    : (res.pr_number > 0 ? `PR #${res.pr_number}` : 'local');
  return [
    `GitBills observation verification: valid (${res.protocol})`,
    `  Observation: ${res.observation_id} (${tgt}, ${res.verdict}, ${res.sandbox_mode})`,
    `  Observer:    @${res.observer_handle} (${res.observer_pubkey})`,
    `  Commits:     base ${res.base_sha.slice(0, 12)} -> head ${res.head_sha.slice(0, 12)} (diff ${res.diff_sha256.slice(0, 12)}, grade ${res.risk_grade})`,
    `  Execution:   fail-before exit ${res.fail_before_exit} -> pass-after exit ${res.pass_after_exit} (${res.test_files.length} test file(s))`,
  ].join('\n');
}

export function formatObserveListTerminal(view) {
  const s = view.summary;
  const parts = [view.repo, view.pr_number !== null && `pr=${view.pr_number}`, view.verdict && `verdict=${view.verdict}`,
    view.observer && `@${view.observer}`].filter(Boolean);
  const note = parts.length ? ` [${parts.join(', ')}]` : '';
  const lines = [`GitBills observations${note}: ${s.total_count} observation(s) (${s.valid_count} valid)`];
  if (!view.observations.length) {
    lines.push('  No matching execution observations found.');
    return lines.join('\n');
  }
  for (const o of view.observations) {
    const tgt = o.repo ? (o.pr_number > 0 ? `${o.repo}#${o.pr_number}` : o.repo) : 'local';
    const tag = o.signature_valid ? 'valid' : 'invalid';
    lines.push(
      `  [${tag}] ${o.observation_id} ${tgt} [${o.verdict ?? '?'}] (${o.sandbox_mode}) exit ${o.fail_before_exit ?? '?'}->${o.pass_after_exit ?? '?'} by @${o.observer_handle ?? '?'}`,
    );
  }
  return lines.join('\n');
}

export function formatVerifyRequestPostTerminal(result) {
  const r = result.verify_request;
  const lines = [
    `GitBills verify request (${result.protocol}): ${r.request_id} on ${r.repo}#${r.pr_number} (${result.posted ? 'posted' : 'offline'}, ${r.reward_units} units)`,
    `  Requester:  @${r.requester_handle} (${r.requester_pubkey})`,
    `  Target:     head ${r.target_head_sha.slice(0, 12)} (diff ${r.target_diff_sha256.slice(0, 12)})`,
    `  Window:     ${r.created_at} -> ${r.expires_at}`,
  ];
  if (result.tx_url) lines.push(`  Receipt:    ${result.tx_url}`);
  return lines.join('\n');
}

export function formatVerifyRequestVerifyTerminal(res) {
  if (!res.ok) return `GitBills verify request verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  return [
    `GitBills verify request verification: valid (${res.protocol})`,
    `  Request:    ${res.request_id} (${res.repo}#${res.pr_number}, ${res.reward_units} units)`,
    `  Requester:  @${res.requester_handle} (${res.requester_pubkey})`,
    `  Target:     head ${res.target_head_sha.slice(0, 12)} (diff ${res.target_diff_sha256.slice(0, 12)})`,
  ].join('\n');
}

export function formatVerifyRequestListTerminal(view) {
  const s = view.summary;
  const parts = [view.repo, view.status && `status=${view.status}`, view.requester && `@${view.requester}`].filter(Boolean);
  const note = parts.length ? ` [${parts.join(', ')}]` : '';
  const lines = [
    `GitBills verify requests${note}: ${s.total_count} request(s) (open: ${s.open_count}, fulfilled: ${s.fulfilled_count}, ${s.total_reward_units} units)`,
  ];
  if (!view.verify_requests.length) {
    lines.push('  No matching verification requests found.');
    return lines.join('\n');
  }
  for (const r of view.verify_requests) {
    const head12 = r.target_head_sha ? r.target_head_sha.slice(0, 12) : '?';
    const done = r.status === 'fulfilled' && r.fulfilled_by_handle ? ` fulfilled by @${r.fulfilled_by_handle}` : '';
    lines.push(
      `  [${r.status}] ${r.request_id} ${r.repo}#${r.pr_number} @ ${head12}: ${r.reward_units} units (${r.reciprocity_tier}) by @${r.requester_handle ?? '?'}${done}`,
    );
  }
  return lines.join('\n');
}
