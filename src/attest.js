// Cryptographic diff-bound execution attestations (gitbills-attestation/1):
// offline secp256k1 Basis Schnorr signing of proven worktree runs, git trailers, offline verification, and live queries.
// Python twin: python/gitbills/attest.py.
import {randomBytes} from 'node:crypto';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {PROOF_PROTOCOL} from './prove.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {asciiJson, displayText, fail, hasLoneSurrogate, sha256Hex} from './text.js';
import {cleanSha} from './vouch.js';

export const ATTESTATION_PROTOCOL = 'gitbills-attestation/1';
export const ATTESTATION_ID_RE = /^gba_[0-9a-f]{16}$/;
export const ATTESTATION_RISK_GRADES = Object.freeze(['A', 'B', 'C', 'D', 'F']);

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/;
const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const REPO_URL_RE = /^https:\/\/(?:www\.)?(?:github|gitbills)\.com\/([^/?#\x00-\x20\x7f]+)\/([^/?#\x00-\x20\x7f]+?)(?:\.git)?\/?$/i;
const COMMAND_RE = /^[\x20-\x7e]{1,500}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const TRAILER_LINE_RE = /^[ \t]*GitBills-Attestation:[ \t]*([A-Za-z0-9_-]{40,16384})[ \t]*$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const ATTEST_PROTO_RE = /(?:attest|pilot|gitbills)/i;

const MAX_PR_NUMBER = 10_000_000;
const MAX_TEST_FILES = 64;
const MAX_TEST_PATH_LEN = 1024;
const UTF8_FATAL = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeBoundedInt = (v, min, max) => (Number.isSafeInteger(v) && v >= min && v <= max ? v : null);

export function createAttestationId() {
  return 'gba_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

function isValidBillRepo(value) {
  if (typeof value !== 'string' || !REPO_RE.test(value)) return false;
  const [owner, name] = value.split('/');
  return owner !== '.' && owner !== '..' && name !== '.' && name !== '..';
}

function cleanBillRepo(value) {
  let s = typeof value === 'string' ? value.trim() : '';
  const url = REPO_URL_RE.exec(s);
  if (url) s = `${url[1]}/${url[2]}`;
  if (!isValidBillRepo(s)) {
    fail('invalid_repo', 'Not a repository: use OWNER/REPO (letters, digits, ., _ and -).');
  }
  return s;
}

function parseIsoUtcMs(value, name = 'timestamp') {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) throw new Error(`invalid ${name}`);
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new Error(`invalid ${name}`);
  const iso = new Date(ms).toISOString();
  if (iso !== value && iso.replace('.000Z', 'Z') !== value) throw new Error(`invalid ${name}`);
  return ms;
}

function isValidIsoUtc(value) {
  try {
    parseIsoUtcMs(value);
    return true;
  } catch {
    return false;
  }
}

function isValidRelativeTestPath(p) {
  if (typeof p !== 'string' || p.length < 1 || p.length > MAX_TEST_PATH_LEN) return false;
  if (p.includes('\0') || p.includes('\r') || p.includes('\n') || p.includes('\\') || hasLoneSurrogate(p)) return false;
  if (/^[A-Za-z]:/.test(p)) return false;
  const segs = p.split('/');
  return segs.length >= 1 && segs.every(s => s !== '' && s !== '.' && s !== '..');
}

function isValidTestFiles(files) {
  return Array.isArray(files) && files.length >= 1 && files.length <= MAX_TEST_FILES
    && files.every(isValidRelativeTestPath);
}

function isValidTestCommand(cmd) {
  return typeof cmd === 'string' && COMMAND_RE.test(cmd) && cmd.trim() !== '';
}

export function computeTestFilesSha256(testFiles) {
  if (!isValidTestFiles(testFiles)) {
    fail('invalid_field', 'test_files must be 1 to 64 clean relative paths');
  }
  return sha256Hex([...testFiles].sort().join('\n'));
}

export function computeCommandSha256(testCommand) {
  if (!isValidTestCommand(testCommand)) {
    fail('invalid_field', 'test_command must be 1 to 500 printable ASCII characters');
  }
  return sha256Hex(testCommand);
}

export function attestationStatement(att) {
  if (!isObj(att)) fail('invalid_field', 'invalid attestation');
  if (typeof att.network !== 'string' || !NET_RE.test(att.network)) fail('invalid_field', 'invalid network');
  if (typeof att.attestation_id !== 'string' || !ATTESTATION_ID_RE.test(att.attestation_id)) {
    fail('invalid_field', 'invalid attestation_id');
  }
  if (typeof att.attester_handle !== 'string' || !HANDLE_RE.test(att.attester_handle)) {
    fail('invalid_field', 'invalid attester_handle');
  }
  if (typeof att.attester_pubkey !== 'string' || !PUBKEY_RE.test(att.attester_pubkey)) {
    fail('invalid_field', 'invalid attester_pubkey');
  }
  if (att.repo !== null && !isValidBillRepo(att.repo)) {
    fail('invalid_repo', 'invalid repo');
  }
  if (!Number.isSafeInteger(att.pr_number) || att.pr_number < 0 || att.pr_number > MAX_PR_NUMBER) {
    fail('invalid_field', 'invalid pr_number');
  }
  if (typeof att.base_sha !== 'string' || !SHA40_LOWER_RE.test(att.base_sha)) {
    fail('invalid_sha', 'invalid base_sha');
  }
  if (typeof att.head_sha !== 'string' || !SHA40_LOWER_RE.test(att.head_sha)) {
    fail('invalid_sha', 'invalid head_sha');
  }
  if (typeof att.diff_sha256 !== 'string' || !HEX64_RE.test(att.diff_sha256)) {
    fail('invalid_field', 'invalid diff_sha256');
  }
  if (typeof att.test_files_sha256 !== 'string' || !HEX64_RE.test(att.test_files_sha256)) {
    fail('invalid_field', 'invalid test_files_sha256');
  }
  if (typeof att.command_sha256 !== 'string' || !HEX64_RE.test(att.command_sha256)) {
    fail('invalid_field', 'invalid command_sha256');
  }
  if (!Number.isSafeInteger(att.fail_before_exit) || att.fail_before_exit < 1 || att.fail_before_exit > 255) {
    fail('invalid_field', 'invalid fail_before_exit');
  }
  if (att.pass_after_exit !== 0) {
    fail('invalid_field', 'invalid pass_after_exit');
  }
  if (!ATTESTATION_RISK_GRADES.includes(att.risk_grade)) {
    fail('invalid_field', 'invalid risk_grade');
  }
  if (!isValidIsoUtc(att.created_at)) {
    fail('invalid_field', 'invalid created_at');
  }
  return [
    ATTESTATION_PROTOCOL,
    att.network,
    att.attestation_id,
    att.attester_handle,
    att.attester_pubkey.toLowerCase(),
    att.repo ? att.repo.toLowerCase() : '-',
    String(att.pr_number),
    att.base_sha.toLowerCase(),
    att.head_sha.toLowerCase(),
    att.diff_sha256.toLowerCase(),
    att.test_files_sha256.toLowerCase(),
    att.command_sha256.toLowerCase(),
    String(att.fail_before_exit),
    String(att.pass_after_exit),
    att.risk_grade,
    att.created_at,
  ].join('\n');
}

function canonicalizeAttestationObject(att) {
  return {
    protocol: ATTESTATION_PROTOCOL,
    network: att.network,
    attestation_id: att.attestation_id,
    attester_handle: att.attester_handle,
    attester_pubkey: att.attester_pubkey.toLowerCase(),
    repo: att.repo === null ? null : att.repo,
    pr_number: att.pr_number,
    base_sha: att.base_sha.toLowerCase(),
    head_sha: att.head_sha.toLowerCase(),
    diff_sha256: att.diff_sha256.toLowerCase(),
    test_files: [...att.test_files],
    test_files_sha256: att.test_files_sha256.toLowerCase(),
    test_command: att.test_command,
    command_sha256: att.command_sha256.toLowerCase(),
    fail_before_exit: att.fail_before_exit,
    pass_after_exit: att.pass_after_exit,
    risk_grade: att.risk_grade,
    created_at: att.created_at,
    signature: att.signature.toLowerCase(),
  };
}

export function signAttestation(fields, secretKey, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signAttestation requires a fields object');
  const proof = isObj(fields.proof) ? fields.proof : null;
  if (proof && proof.verdict !== 'proven') {
    fail('invalid_field', 'proof verdict must be proven to sign an attestation');
  }
  const sk = secretKey ?? fields.secret_key ?? fields.secretKey;
  const attesterPubkey = derivePublicKey(sk);
  if (fields.attester_pubkey !== undefined && fields.attester_pubkey !== null && fields.attester_pubkey !== attesterPubkey) {
    fail('invalid_field', 'attester_pubkey does not match secret_key');
  }
  const network = fields.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const attestationId = fields.attestation_id ?? fields.attestationId ?? createAttestationId();
  if (typeof attestationId !== 'string' || !ATTESTATION_ID_RE.test(attestationId)) {
    fail('invalid_field', 'attestation_id must match gba_<16 lowercase hex>');
  }
  const attesterHandle = fields.attester_handle ?? fields.attesterHandle ?? fields.handle;
  if (typeof attesterHandle !== 'string' || !HANDLE_RE.test(attesterHandle)) {
    fail('invalid_field', 'attester_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const rawRepo = fields.repo !== undefined ? fields.repo : (proof ? proof.repo : null);
  const repo = rawRepo === null || rawRepo === undefined ? null : cleanBillRepo(rawRepo);
  const rawPr = fields.pr_number ?? fields.prNumber ?? 0;
  if (!Number.isSafeInteger(rawPr) || rawPr < 0 || rawPr > MAX_PR_NUMBER) {
    fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000');
  }
  const baseSha = cleanSha(fields.base_sha ?? fields.baseSha ?? proof?.base_sha);
  const headSha = cleanSha(fields.head_sha ?? fields.headSha ?? proof?.head_sha);
  const rawDiffHash = fields.diff_sha256 ?? fields.diffSha256 ?? proof?.diff_sha256;
  const trimmedDiffHash = typeof rawDiffHash === 'string' ? rawDiffHash.trim() : '';
  if (!HEX64_ANY_RE.test(trimmedDiffHash)) {
    fail('invalid_field', 'diff_sha256 must be 64 hex characters');
  }
  const diffSha256 = trimmedDiffHash.toLowerCase();

  const rawFiles = fields.test_files ?? fields.testFiles ?? proof?.test_files;
  if (!Array.isArray(rawFiles) || rawFiles.length < 1 || rawFiles.length > MAX_TEST_FILES) {
    fail('invalid_field', 'test_files must be 1 to 64 relative paths');
  }
  const testFiles = rawFiles.map(p => (typeof p === 'string' ? p.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '') : p));
  const testFilesSha256 = computeTestFilesSha256(testFiles);
  if (fields.test_files_sha256 !== undefined && fields.test_files_sha256 !== null
    && String(fields.test_files_sha256).toLowerCase() !== testFilesSha256) {
    fail('invalid_field', 'test_files_sha256 does not match test_files');
  }

  let rawCommand = fields.test_command ?? fields.testCommand ?? proof?.test_command;
  if (proof && typeof rawCommand === 'string' && rawCommand.length > 500) rawCommand = rawCommand.slice(0, 500);
  const commandSha256 = computeCommandSha256(rawCommand);
  if (fields.command_sha256 !== undefined && fields.command_sha256 !== null
    && String(fields.command_sha256).toLowerCase() !== commandSha256) {
    fail('invalid_field', 'command_sha256 does not match test_command');
  }

  const failBeforeExit = fields.fail_before_exit ?? fields.failBeforeExit ?? proof?.fail_before?.exit_code;
  if (!Number.isSafeInteger(failBeforeExit) || failBeforeExit < 1 || failBeforeExit > 255) {
    fail('invalid_field', 'fail_before_exit must be a whole number from 1 to 255');
  }
  const passAfterExit = fields.pass_after_exit ?? fields.passAfterExit ?? proof?.pass_after?.exit_code;
  if (passAfterExit !== 0) {
    fail('invalid_field', 'pass_after_exit must be 0');
  }
  const riskGrade = fields.risk_grade ?? fields.riskGrade ?? proof?.preflight?.risk_grade;
  if (!ATTESTATION_RISK_GRADES.includes(riskGrade)) {
    fail('invalid_field', `risk_grade must be one of ${ATTESTATION_RISK_GRADES.join(', ')}`);
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  if (!isValidIsoUtc(createdAt)) {
    fail('invalid_field', 'invalid created_at');
  }
  const draft = {
    protocol: ATTESTATION_PROTOCOL,
    network,
    attestation_id: attestationId,
    attester_handle: attesterHandle,
    attester_pubkey: attesterPubkey,
    repo,
    pr_number: rawPr,
    base_sha: baseSha,
    head_sha: headSha,
    diff_sha256: diffSha256,
    test_files: testFiles,
    test_files_sha256: testFilesSha256,
    test_command: rawCommand,
    command_sha256: commandSha256,
    fail_before_exit: failBeforeExit,
    pass_after_exit: passAfterExit,
    risk_grade: riskGrade,
    created_at: createdAt,
  };
  const stmt = attestationStatement(draft);
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, signOptions),
  };
}

export function signProofAttestation(proofResult, identity, opts = {}) {
  const proof = isObj(proofResult) && isObj(proofResult.proof) ? proofResult.proof : proofResult;
  if (!isObj(proof) || proof.protocol !== PROOF_PROTOCOL || proof.verdict !== 'proven') {
    fail('invalid_field', 'proofResult must be a proven gitbills-proof/1 result');
  }
  const idRec = isObj(identity) && isObj(identity.record) ? identity.record : identity;
  const sk = typeof identity === 'string' || identity instanceof Uint8Array
    ? identity
    : isObj(idRec) ? (idRec.secret_key ?? idRec.secretKey ?? opts.secret_key ?? opts.secretKey) : null;
  const handle = opts.attester_handle ?? opts.attesterHandle ?? opts.handle
    ?? (isObj(idRec) ? (idRec.handle ?? idRec.attester_handle) : null);
  const network = opts.network ?? (isObj(idRec) && idRec.network ? idRec.network : 'valun-testnet-1');
  const repo = opts.repo !== undefined ? opts.repo : proof.repo;
  const prNumber = opts.pr_number ?? opts.prNumber ?? 0;
  return signAttestation({
    proof,
    network,
    attestation_id: opts.attestation_id ?? opts.attestationId,
    attester_handle: handle,
    repo,
    pr_number: prNumber,
    created_at: opts.created_at ?? opts.createdAt,
  }, sk, {
    deterministic: opts.deterministic === true,
    ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
  });
}

export const createAttestationFromProof = signProofAttestation;

function decodeBase64UrlJson(b64) {
  if (typeof b64 !== 'string' || !B64URL_RE.test(b64) || b64.length % 4 === 1) return null;
  let bytes;
  try {
    bytes = Buffer.from(b64, 'base64url');
  } catch {
    return null;
  }
  if (bytes.toString('base64url') !== b64) return null;
  let text;
  try {
    text = UTF8_FATAL.decode(bytes);
  } catch {
    return null;
  }
  try {
    const parsed = JSON.parse(text);
    return isObj(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

export function formatAttestationTrailer(att) {
  const v = verifyAttestation(att);
  if (!v.ok) fail('invalid_field', `cannot format invalid attestation (${v.reason})`);
  const raw = isObj(att) && isObj(att.attestation) && att.signature === undefined ? att.attestation : att;
  const canonical = canonicalizeAttestationObject(raw);
  const b64 = Buffer.from(asciiJson(canonical, 0), 'utf8').toString('base64url');
  const head12 = canonical.head_sha.slice(0, 12);
  const diff12 = canonical.diff_sha256.slice(0, 12);
  const pubkey10 = canonical.attester_pubkey.slice(0, 10);
  return [
    `GitBills-Proof: ${ATTESTATION_PROTOCOL} PROVEN head=${head12} diff=${diff12} by=@${canonical.attester_handle} (${pubkey10})`,
    `GitBills-Attestation: ${b64}`,
  ].join('\n');
}

export function parseAttestationTrailer(text) {
  if (typeof text !== 'string' || !text) return null;
  const lines = text.split(/\r?\n/);
  let lastB64 = null;
  for (const line of lines) {
    const m = TRAILER_LINE_RE.exec(line);
    if (m) lastB64 = m[1];
  }
  if (!lastB64) return null;
  return decodeBase64UrlJson(lastB64);
}

export function extractAttestationObject(input) {
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (isObj(parsed)) {
          return isObj(parsed.attestation) && parsed.signature === undefined ? parsed.attestation : parsed;
        }
      } catch {
        // Fall through to commit/PR trailer extraction.
      }
    }
    return parseAttestationTrailer(input);
  }
  if (isObj(input)) {
    return isObj(input.attestation) && input.signature === undefined ? input.attestation : input;
  }
  return null;
}

export function verifyAttestation(input) {
  let a;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (isObj(parsed)) a = isObj(parsed.attestation) && parsed.signature === undefined ? parsed.attestation : parsed;
      } catch {
        a = null;
      }
    }
    if (!a) {
      const hasMarker = /(?:^|\r?\n)[ \t]*GitBills-Attestation:/i.test(input);
      a = parseAttestationTrailer(input);
      if (!a) {
        return {
          protocol: ATTESTATION_PROTOCOL,
          ok: false,
          reason: hasMarker ? 'invalid_attestation_trailer' : 'missing_attestation_trailer',
        };
      }
    }
  } else if (isObj(input)) {
    a = isObj(input.attestation) && input.signature === undefined ? input.attestation : input;
  } else {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_attestation'};
  }

  if (!isObj(a)) return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_attestation'};
  if (a.protocol !== ATTESTATION_PROTOCOL) return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof a.network !== 'string' || !NET_RE.test(a.network)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof a.attestation_id !== 'string' || !ATTESTATION_ID_RE.test(a.attestation_id)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_attestation_id'};
  }
  if (typeof a.attester_handle !== 'string' || !HANDLE_RE.test(a.attester_handle)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_attester_handle'};
  }
  if (typeof a.attester_pubkey !== 'string' || !PUBKEY_RE.test(a.attester_pubkey) || !isValidPublicKey(a.attester_pubkey)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_attester_pubkey'};
  }
  if (a.repo !== null && !isValidBillRepo(a.repo)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_repo'};
  }
  if (!Number.isSafeInteger(a.pr_number) || a.pr_number < 0 || a.pr_number > MAX_PR_NUMBER) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_pr_number'};
  }
  if (typeof a.base_sha !== 'string' || !SHA40_LOWER_RE.test(a.base_sha)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_base_sha'};
  }
  if (typeof a.head_sha !== 'string' || !SHA40_LOWER_RE.test(a.head_sha)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_head_sha'};
  }
  if (typeof a.diff_sha256 !== 'string' || !HEX64_RE.test(a.diff_sha256)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_diff_sha256'};
  }
  if (!isValidTestFiles(a.test_files)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_test_files'};
  }
  if (typeof a.test_files_sha256 !== 'string' || !HEX64_RE.test(a.test_files_sha256)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_test_files_sha256'};
  }
  if (computeTestFilesSha256(a.test_files) !== a.test_files_sha256) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'test_files_sha256_mismatch'};
  }
  if (!isValidTestCommand(a.test_command)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_test_command'};
  }
  if (typeof a.command_sha256 !== 'string' || !HEX64_RE.test(a.command_sha256)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_command_sha256'};
  }
  if (computeCommandSha256(a.test_command) !== a.command_sha256) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'command_sha256_mismatch'};
  }
  if (!Number.isSafeInteger(a.fail_before_exit) || a.fail_before_exit < 1 || a.fail_before_exit > 255) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_fail_before_exit'};
  }
  if (a.pass_after_exit !== 0) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_pass_after_exit'};
  }
  if (!ATTESTATION_RISK_GRADES.includes(a.risk_grade)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_risk_grade'};
  }
  if (!isValidIsoUtc(a.created_at)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  }
  if (typeof a.signature !== 'string' || !SIG_RE.test(a.signature)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = attestationStatement(a);
  if (!schnorrVerify(a.signature, stmt, a.attester_pubkey)) {
    return {protocol: ATTESTATION_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: ATTESTATION_PROTOCOL,
    ok: true,
    network: a.network,
    attestation_id: a.attestation_id,
    attester_handle: a.attester_handle,
    attester_pubkey: a.attester_pubkey,
    repo: a.repo ? a.repo.toLowerCase() : null,
    pr_number: a.pr_number,
    base_sha: a.base_sha,
    head_sha: a.head_sha,
    diff_sha256: a.diff_sha256,
    test_files: [...a.test_files],
    test_files_sha256: a.test_files_sha256,
    test_command: a.test_command,
    command_sha256: a.command_sha256,
    fail_before_exit: a.fail_before_exit,
    pass_after_exit: a.pass_after_exit,
    risk_grade: a.risk_grade,
    created_at: a.created_at,
  };
}

export async function postAttestation(att, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/attestations`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(att),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/attestations failed with HTTP ${res.status}${detail}`);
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

function cleanAttesterFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(s)) {
    fail('invalid_field', 'attester must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  return s;
}

function cleanPrFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const n = typeof raw === 'string' && /^[1-9][0-9]{0,7}$/.test(raw.trim()) ? Number(raw.trim()) : raw;
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_PR_NUMBER) {
    fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.');
  }
  return n;
}

function normalizeAttestationRow(item) {
  if (!isObj(item)) return null;
  const a = isObj(item.attestation) ? item.attestation : item;
  const attestationId = typeof a.attestation_id === 'string' && ATTESTATION_ID_RE.test(a.attestation_id)
    ? a.attestation_id : null;
  if (!attestationId) return null;
  const network = typeof a.network === 'string' && NET_RE.test(a.network) ? a.network : 'valun-testnet-1';
  const attesterHandle = typeof a.attester_handle === 'string' && HANDLE_RE.test(a.attester_handle) ? a.attester_handle : null;
  const attesterPubkey = typeof a.attester_pubkey === 'string' && PUBKEY_RE.test(a.attester_pubkey) ? a.attester_pubkey : null;
  const repo = typeof a.repo === 'string' && isValidBillRepo(a.repo.trim()) ? a.repo.trim() : null;
  const prNumber = safeBoundedInt(a.pr_number, 0, MAX_PR_NUMBER) ?? 0;
  const baseSha = typeof a.base_sha === 'string' && SHA40_LOWER_RE.test(a.base_sha.toLowerCase()) ? a.base_sha.toLowerCase() : null;
  const headSha = typeof a.head_sha === 'string' && SHA40_LOWER_RE.test(a.head_sha.toLowerCase()) ? a.head_sha.toLowerCase() : null;
  const diffSha256 = typeof a.diff_sha256 === 'string' && HEX64_RE.test(a.diff_sha256.toLowerCase())
    ? a.diff_sha256.toLowerCase() : null;
  const testFiles = isValidTestFiles(a.test_files) ? [...a.test_files] : [];
  const testFilesSha256 = typeof a.test_files_sha256 === 'string' && HEX64_RE.test(a.test_files_sha256.toLowerCase())
    ? a.test_files_sha256.toLowerCase() : null;
  const testCommand = isValidTestCommand(a.test_command) ? a.test_command : null;
  const commandSha256 = typeof a.command_sha256 === 'string' && HEX64_RE.test(a.command_sha256.toLowerCase())
    ? a.command_sha256.toLowerCase() : null;
  const failBeforeExit = safeBoundedInt(a.fail_before_exit, 1, 255);
  const passAfterExit = a.pass_after_exit === 0 ? 0 : null;
  const riskGrade = ATTESTATION_RISK_GRADES.includes(a.risk_grade) ? a.risk_grade : null;
  const createdAt = typeof a.created_at === 'string' && isValidIsoUtc(a.created_at) ? a.created_at : null;
  const signature = typeof a.signature === 'string' && SIG_RE.test(a.signature) ? a.signature : null;
  const candidate = {
    protocol: ATTESTATION_PROTOCOL,
    network,
    attestation_id: attestationId,
    attester_handle: attesterHandle,
    attester_pubkey: attesterPubkey,
    repo,
    pr_number: prNumber,
    base_sha: baseSha,
    head_sha: headSha,
    diff_sha256: diffSha256,
    test_files: testFiles,
    test_files_sha256: testFilesSha256,
    test_command: testCommand,
    command_sha256: commandSha256,
    fail_before_exit: failBeforeExit,
    pass_after_exit: passAfterExit,
    risk_grade: riskGrade,
    created_at: createdAt,
    signature,
  };
  return {
    ...candidate,
    signature_valid: verifyAttestation(candidate).ok,
  };
}

export function normalizeAttestations(root, {origin = DEFAULT_ORIGIN, repo = null, pr = null, attester = null} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const prFilter = cleanPrFilter(pr);
  const attesterFilter = cleanAttesterFilter(attester);
  const rawList = Array.isArray(j.attestations) ? j.attestations
    : Array.isArray(j.items) ? j.items
    : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(normalizeAttestationRow).filter(Boolean);
  if (repoFilter) rows = rows.filter(r => r.repo !== null && r.repo.toLowerCase() === repoFilter);
  if (prFilter !== null) rows = rows.filter(r => r.pr_number === prFilter);
  if (attesterFilter) rows = rows.filter(r => r.attester_handle === attesterFilter);
  rows = rows.slice(0, 100);
  const validCount = rows.filter(r => r.signature_valid).length;
  return {
    protocol: ATTESTATION_PROTOCOL,
    origin: cleanOrig,
    repo: repoFilter,
    pr_number: prFilter,
    attester: attesterFilter,
    summary: {
      total_count: rows.length,
      valid_count: validCount,
    },
    attestations: rows,
  };
}

function checkAttestationsShape(j) {
  if (!isObj(j)) fail('not_available', 'gitbills.com has no GitBills attestations list yet.');
  if (typeof j.protocol === 'string' && !ATTEST_PROTO_RE.test(j.protocol)) {
    fail('not_available', 'gitbills.com has no GitBills attestations list yet.');
  }
  if (!Array.isArray(j.attestations) && !Array.isArray(j.items) && !Array.isArray(j.rows)) {
    fail('not_available', 'gitbills.com has no GitBills attestations list yet.');
  }
}

export async function fetchAttestations({repo = null, pr = null, attester = null, origin = DEFAULT_ORIGIN,
  fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const prFilter = cleanPrFilter(pr);
  const attesterFilter = cleanAttesterFilter(attester);
  const qs = [];
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (prFilter !== null) qs.push(`pr=${encodeURIComponent(String(prFilter))}`);
  if (attesterFilter) qs.push(`attester=${encodeURIComponent(attesterFilter)}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/attestations${qs.length ? `?${qs.join('&')}` : ''}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills attestations list');
  }
  checkAttestationsShape(res.json);
  return normalizeAttestations(res.json, {origin: cleanOrig, repo: repoFilter, pr: prFilter, attester: attesterFilter});
}

export function formatAttestRunTerminal(result) {
  const a = result.attestation;
  const target = a.repo ? (a.pr_number > 0 ? `${a.repo}#${a.pr_number}` : a.repo) : (a.pr_number > 0 ? `PR #${a.pr_number}` : 'local');
  const statusParts = [result.posted ? 'posted' : 'offline'];
  if (result.claimed_scout_bill_id) statusParts.push(`claimed ${result.claimed_scout_bill_id}`);
  const lines = [
    `GitBills attestation (${result.protocol}): ${a.attestation_id} on ${target} (${statusParts.join(', ')})`,
    `  Attester:   @${a.attester_handle} (${a.attester_pubkey})`,
    `  Commits:    base ${a.base_sha.slice(0, 12)} -> head ${a.head_sha.slice(0, 12)} (diff ${a.diff_sha256.slice(0, 12)}, grade ${a.risk_grade})`,
    `  Execution:  fail-before exit ${a.fail_before_exit} -> pass-after exit ${a.pass_after_exit} (${a.test_files.length} test file(s))`,
    `  Command:    ${displayText(a.test_command, 140)}`,
    result.trailer,
  ];
  return lines.join('\n');
}

export function formatAttestVerifyTerminal(res) {
  if (!res.ok) {
    return `GitBills attestation verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  }
  const target = res.repo ? (res.pr_number > 0 ? `${res.repo}#${res.pr_number}` : res.repo)
    : (res.pr_number > 0 ? `PR #${res.pr_number}` : 'local');
  return [
    `GitBills attestation verification: valid (${res.protocol})`,
    `  Attestation: ${res.attestation_id} (${target})`,
    `  Attester:    @${res.attester_handle} (${res.attester_pubkey})`,
    `  Commits:     base ${res.base_sha.slice(0, 12)} -> head ${res.head_sha.slice(0, 12)} (diff ${res.diff_sha256.slice(0, 12)}, grade ${res.risk_grade})`,
    `  Execution:   fail-before exit ${res.fail_before_exit} -> pass-after exit ${res.pass_after_exit} (${res.test_files.length} test file(s))`,
  ].join('\n');
}

export function formatAttestListTerminal(view) {
  const s = view.summary;
  const filterParts = [];
  if (view.repo) filterParts.push(view.repo);
  if (view.pr_number !== null) filterParts.push(`pr=${view.pr_number}`);
  if (view.attester) filterParts.push(`@${view.attester}`);
  const filterNote = filterParts.length ? ` [${filterParts.join(', ')}]` : '';
  const lines = [
    `GitBills attestations${filterNote}: ${s.total_count} attestation(s) (${s.valid_count} valid)`,
  ];
  if (!view.attestations.length) {
    lines.push('  No matching execution attestations found.');
    return lines.join('\n');
  }
  for (const a of view.attestations) {
    const target = a.repo ? (a.pr_number > 0 ? `${a.repo}#${a.pr_number}` : a.repo)
      : (a.pr_number > 0 ? `PR #${a.pr_number}` : 'local');
    const head12 = a.head_sha ? a.head_sha.slice(0, 12) : '?';
    const who = a.attester_handle ? `@${a.attester_handle}` : '?';
    const tag = a.signature_valid ? 'valid' : 'invalid';
    lines.push(
      `  [${tag}] ${a.attestation_id} ${target} head=${head12} grade=${a.risk_grade ?? '?'} by ${who}`,
    );
  }
  return lines.join('\n');
}
