// Independent Adversarial Peer Reviews (gitbills-review-request/1 & gitbills-review/1):
// 12-line secp256k1 Basis Schnorr statements, deterministic local adversarial diff review,
// canonical findings_sha256, REST helpers, and Suffolk multilateral clearing obligation emitters.
// Python twin: python/gitbills/review.py.
import {randomBytes} from 'node:crypto';
import {ATTESTATION_RISK_GRADES} from './attest.js';
import {cleanBillRepo, isValidBillRepo} from './bill.js';
import {MAX_DIFF_BYTES, parseDiff} from './diff.js';
import {POLICY_REMEDIATIONS, hasLinkedIssue} from './policy.js';
import {DEFAULT_ORIGIN, MAX_BODY_CHARS, MAX_TITLE_CHARS, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {scanDiff} from './scan.js';
import {bytesToHex, derivePublicKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {SLOP_POINTS, SLOP_REMEDIATIONS, evaluateSlop, isCodeFile, isTestFile} from './slop.js';
import {asciiJson, displayText, fail, hasLoneSurrogate, sha256Hex} from './text.js';
import {cleanSha} from './vouch.js';

export const REVIEW_REQUEST_PROTOCOL = 'gitbills-review-request/1';
export const PEER_REVIEW_PROTOCOL = 'gitbills-review/1';
export const REVIEW_PROTOCOL = PEER_REVIEW_PROTOCOL;
export const REVIEW_REQUEST_ID_RE = /^gbrv_[0-9a-f]{16}$/;
export const PEER_REVIEW_ID_RE = /^gbrr_[0-9a-f]{16}$/;
export const REVIEW_ID_RE = PEER_REVIEW_ID_RE;
export const REVIEW_VERDICTS = Object.freeze(['approve', 'changes_requested', 'block']);
export const REVIEW_REQUEST_STATUSES = Object.freeze(['open', 'fulfilled']);
export const REVIEW_CREDIT_TIERS = Object.freeze(['sovereign', 'starter_grant']);
export const REVIEW_RECIPROCITY_TIERS = Object.freeze(['reciprocal_peer', 'cold_start']);
export const REVIEW_FINDING_SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
export const REVIEW_SEVERITY_RANK = Object.freeze({critical: 0, high: 1, medium: 2, low: 3, info: 4});
export const DEFAULT_REVIEW_REWARD_UNITS = 40_000;
export const MAX_REVIEW_DIFF_EXCERPT_BYTES = 16_384;
export const MAX_REVIEW_TITLE_CHARS = 160;
export const MAX_REVIEW_FOCUS_TAGS = 8;
export const MAX_REVIEW_FINDINGS = 64;
export const OVERSIZED_DIFF_MAX_FILES = 25;
export const OVERSIZED_DIFF_MAX_LINES = 800;

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const FOCUS_TAG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const FINDING_CODE_RE = /^[a-z][a-z0-9_]{0,63}$/;
const ASCII_160_RE = /^[\x20-\x7e]{1,160}$/;
const ASCII_200_RE = /^[\x20-\x7e]{1,200}$/;
const ASCII_240_RE = /^[\x20-\x7e]{1,240}$/;
const REVIEW_PROTO_RE = /(?:review|pilot|gitbills)/i;

const MAX_PR_NUMBER = 10_000_000;
const MAX_REWARD_UNITS = 1_000_000_000_000;
const MAX_EXPIRES_MS = 90 * 86_400_000;
const MAX_VERIFY_FINDINGS = 256;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const boundedInt = (v, min, max) => (safeInt(v, min, max) ? v : null);
const asciiCmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const slopSeverity = pts => (pts >= 90 ? 'critical' : pts >= 50 ? 'high' : pts >= 30 ? 'medium' : 'low');

export function createReviewRequestId() {
  return 'gbrv_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function createPeerReviewId() {
  return 'gbrr_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export const createReviewId = createPeerReviewId;

function parseIsoMs(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const iso = new Date(ms).toISOString();
  return iso === value || iso.replace('.000Z', 'Z') === value ? ms : null;
}

const isValidIsoUtc = v => parseIsoMs(v) !== null;

function resolveIdentityAndKey(identity, fields = {}, opts = {}) {
  const rawObj = isObj(identity) ? identity : (isObj(fields.identity) ? fields.identity : null);
  const rec = isObj(rawObj) && isObj(rawObj.record) ? rawObj.record : rawObj;
  const sk = typeof identity === 'string' || identity instanceof Uint8Array
    ? identity
    : (rec?.secret_key ?? rec?.secretKey ?? opts.secret_key ?? opts.secretKey ?? fields.secret_key ?? fields.secretKey);
  return {rec, sk};
}

function cleanAsciiSummary(value, maxLen = 200) {
  let s = displayText(value, maxLen + 4).replace(/[^\x20-\x7e]/g, '?').trim();
  if (s.length > maxLen) s = `${s.slice(0, maxLen - 3).trimEnd()}...`;
  return s || 'finding';
}

export function boundDiffExcerpt(raw, maxBytes = MAX_REVIEW_DIFF_EXCERPT_BYTES) {
  if (typeof raw !== 'string') fail('invalid_field', 'diff_excerpt must be a string');
  if (hasLoneSurrogate(raw)) fail('invalid_field', 'diff_excerpt is not valid Unicode (a lone surrogate)');
  const norm = raw.replace(/\r\n/g, '\n');
  if (Buffer.byteLength(norm, 'utf8') <= maxBytes) return norm;
  let used = 0;
  const parts = [];
  for (const ch of norm) {
    const n = Buffer.byteLength(ch, 'utf8');
    if (used + n > maxBytes) break;
    parts.push(ch);
    used += n;
  }
  return parts.join('');
}

export function normalizeReviewFocus(raw) {
  if (raw === undefined || raw === null) return [];
  const items = typeof raw === 'string'
    ? raw.split(',').map(s => s.trim()).filter(Boolean)
    : Array.isArray(raw) ? raw : fail('invalid_field', 'focus must be an array of up to 8 short ASCII tags');
  if (items.length > MAX_REVIEW_FOCUS_TAGS) {
    fail('invalid_field', `focus allows at most ${MAX_REVIEW_FOCUS_TAGS} tags`);
  }
  const seen = new Set();
  const out = [];
  for (const item of items) {
    if (typeof item !== 'string') fail('invalid_field', 'each focus tag must be a short ASCII string');
    const tag = item.trim().toLowerCase();
    if (!FOCUS_TAG_RE.test(tag)) {
      fail('invalid_field', 'focus tags must match ^[a-z0-9][a-z0-9_-]{0,31}$');
    }
    if (!seen.has(tag)) { seen.add(tag); out.push(tag); }
  }
  return out;
}

function normalizeOneFinding(f) {
  if (!isObj(f)) fail('invalid_field', 'each finding must be an object');
  if (typeof f.severity !== 'string' || !REVIEW_FINDING_SEVERITIES.includes(f.severity)) {
    fail('invalid_field', `finding severity must be one of ${REVIEW_FINDING_SEVERITIES.join(', ')}`);
  }
  if (typeof f.code !== 'string' || !FINDING_CODE_RE.test(f.code)) {
    fail('invalid_field', 'finding code must be snake_case (^[a-z][a-z0-9_]{0,63}$)');
  }
  const summary = typeof f.summary === 'string' ? f.summary.trim() : '';
  if (!ASCII_200_RE.test(summary)) {
    fail('invalid_field', 'finding summary must be 1 to 200 printable ASCII characters');
  }
  let file = null;
  if (f.file !== undefined && f.file !== null) {
    if (typeof f.file !== 'string') fail('invalid_field', 'finding file must be a string');
    const trimmed = f.file.trim();
    if (!ASCII_200_RE.test(trimmed)) fail('invalid_field', 'finding file must be 1 to 200 printable ASCII characters');
    file = trimmed;
  }
  let line = null;
  if (f.line !== undefined && f.line !== null) {
    if (!safeInt(f.line, 1, MAX_PR_NUMBER)) fail('invalid_field', 'finding line must be a positive integer');
    line = f.line;
  }
  const out = {severity: f.severity, code: f.code, summary};
  if (file !== null) out.file = file;
  if (line !== null) out.line = line;
  return out;
}

export function normalizeFindings(findings, {maxFindings = MAX_VERIFY_FINDINGS} = {}) {
  if (!Array.isArray(findings) || findings.length > maxFindings) {
    fail('invalid_field', `findings must be an array of at most ${maxFindings} finding objects`);
  }
  const items = findings.map(normalizeOneFinding);
  items.sort((a, b) => (
    (REVIEW_SEVERITY_RANK[a.severity] - REVIEW_SEVERITY_RANK[b.severity])
    || asciiCmp(a.code, b.code)
    || asciiCmp(a.file ?? '', b.file ?? '')
    || ((a.line ?? 0) - (b.line ?? 0))
    || asciiCmp(a.summary, b.summary)
  ));
  return items;
}

export function computeFindingsSha256(findings) {
  const normalized = normalizeFindings(findings);
  return sha256Hex(asciiJson(normalized, 0));
}

export function runAdversarialDiffReview({diff, title = '', body = '', focus = null, requireLinkedIssue = false} = {}) {
  if (typeof diff !== 'string') fail('invalid_diff', 'Provide the unified diff as a string.');
  if (diff.length > MAX_DIFF_BYTES || Buffer.byteLength(diff, 'utf8') > MAX_DIFF_BYTES) {
    fail('diff_too_large', `The diff is over ${MAX_DIFF_BYTES} bytes (UTF-8): check it in smaller parts.`);
  }
  if (hasLoneSurrogate(diff)) fail('invalid_diff', 'The diff is not valid Unicode (a lone surrogate).');
  const titleStr = title === null || title === undefined ? '' : title;
  if (typeof titleStr !== 'string' || titleStr.length > MAX_TITLE_CHARS || hasLoneSurrogate(titleStr)) {
    fail('invalid_field', `title must be a valid string of at most ${MAX_TITLE_CHARS} characters.`);
  }
  const bodyStr = body === null || body === undefined ? '' : body;
  if (typeof bodyStr !== 'string' || bodyStr.length > MAX_BODY_CHARS || hasLoneSurrogate(bodyStr)) {
    fail('invalid_field', `body must be a valid string of at most ${MAX_BODY_CHARS} characters.`);
  }
  const cleanFocus = normalizeReviewFocus(focus);
  const diffSha256 = sha256Hex(diff.replace(/\r\n/g, '\n'));
  const parsed = parseDiff(diff);
  const scan = scanDiff(parsed);
  const slop = evaluateSlop(parsed, {title: titleStr, body: bodyStr});

  const raw = [];
  const seen = new Set();
  const pushFinding = (severity, code, summary, file = null, line = null) => {
    const item = {severity, code, summary: cleanAsciiSummary(summary, 200)};
    if (typeof file === 'string' && file.trim()) {
      const fClean = cleanAsciiSummary(file, 200);
      if (fClean) item.file = fClean;
    }
    if (safeInt(line, 1, MAX_PR_NUMBER)) item.line = line;
    const key = `${item.severity}|${item.code}|${item.file ?? ''}|${item.line ?? 0}|${item.summary}`;
    if (!seen.has(key)) { seen.add(key); raw.push(item); }
  };

  for (const s of scan.signals) {
    const desc = s.detail && s.detail !== s.rule
      ? `${s.rule} (${s.detail}): ${s.remediation}`
      : `${s.rule}: ${s.remediation}`;
    pushFinding(s.severity, s.rule, desc, s.path, s.line);
  }
  for (const code of slop.reasons) {
    const pts = SLOP_POINTS[code] ?? 50;
    const detail = slop.details?.[code];
    const rem = SLOP_REMEDIATIONS[code] ?? code;
    const desc = detail ? `${code} (${detail}): ${rem}` : `${code}: ${rem}`;
    pushFinding(slopSeverity(pts), code, desc);
  }
  if (requireLinkedIssue === true && !hasLinkedIssue(`${titleStr}\n${bodyStr}`)) {
    pushFinding('high', 'missing_linked_issue', POLICY_REMEDIATIONS.missing_linked_issue);
  }
  const hasCodeChange = parsed.files.some(f => f.path && !f.isDeleted && isCodeFile(f.path) && !isTestFile(f.path));
  if (hasCodeChange && !parsed.paths.some(isTestFile)) {
    pushFinding('medium', 'missing_regression_tests',
      'Code files changed without any added or updated test files in this diff.');
  }
  const filesChanged = parsed.paths.length;
  const linesChanged = parsed.linesAdded + parsed.linesRemoved;
  if (filesChanged > OVERSIZED_DIFF_MAX_FILES || linesChanged > OVERSIZED_DIFF_MAX_LINES) {
    pushFinding('medium', 'oversized_diff',
      `Diff changes ${filesChanged} file(s) and ${linesChanged} line(s) (recommended <= ${OVERSIZED_DIFF_MAX_FILES} files and <= ${OVERSIZED_DIFF_MAX_LINES} lines); split for safer review.`);
  }

  const findings = normalizeFindings(raw).slice(0, MAX_REVIEW_FINDINGS);
  const findingsSha256 = computeFindingsSha256(findings);
  const hasBlock = slop.slop_detected || findings.some(f => f.severity === 'critical' || f.severity === 'high');
  const hasChanges = findings.some(f => f.severity === 'medium' || f.severity === 'low');
  const verdict = hasBlock ? 'block' : hasChanges ? 'changes_requested' : 'approve';
  return {
    protocol: PEER_REVIEW_PROTOCOL,
    verdict,
    diff_sha256: diffSha256,
    risk_grade: scan.risk_grade,
    risk_score: scan.risk_score,
    slop_score: slop.score,
    rules_checked: scan.rules_checked,
    files_changed: filesChanged,
    lines_added: parsed.linesAdded,
    lines_removed: parsed.linesRemoved,
    focus: cleanFocus,
    finding_count: findings.length,
    findings,
    findings_sha256: findingsSha256,
  };
}

function cleanOptionalRepo(raw) {
  if (raw === undefined || raw === null) return '-';
  if (typeof raw !== 'string') fail('invalid_repo', 'repo must be OWNER/REPO or "-"');
  const t = raw.trim();
  if (t === '' || t === '-') return '-';
  return cleanBillRepo(t).toLowerCase();
}

function cleanOptionalHeadSha(raw) {
  if (raw === undefined || raw === null) return '-';
  if (typeof raw !== 'string') fail('invalid_sha', 'target_head_sha must be a 40-hex commit SHA or "-"');
  const t = raw.trim();
  if (t === '' || t === '-') return '-';
  return cleanSha(t);
}

export function reviewRequestStatement(req) {
  if (!isObj(req)) fail('invalid_field', 'invalid review request');
  if (typeof req.network !== 'string' || !NET_RE.test(req.network)) fail('invalid_field', 'invalid network');
  if (typeof req.review_request_id !== 'string' || !REVIEW_REQUEST_ID_RE.test(req.review_request_id)) {
    fail('invalid_field', 'invalid review_request_id');
  }
  if (typeof req.requester_handle !== 'string' || !HANDLE_RE.test(req.requester_handle)) {
    fail('invalid_field', 'invalid requester_handle');
  }
  if (typeof req.requester_pubkey !== 'string' || !PUBKEY_RE.test(req.requester_pubkey)) {
    fail('invalid_field', 'invalid requester_pubkey');
  }
  if (req.repo !== '-' && !isValidBillRepo(req.repo)) fail('invalid_repo', 'invalid repo');
  if (!safeInt(req.pr_number, 0, MAX_PR_NUMBER)) fail('invalid_field', 'invalid pr_number');
  if (req.target_head_sha !== '-' && (typeof req.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(req.target_head_sha))) {
    fail('invalid_sha', 'invalid target_head_sha');
  }
  if (typeof req.diff_sha256 !== 'string' || !HEX64_RE.test(req.diff_sha256)) {
    fail('invalid_field', 'invalid diff_sha256');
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
    REVIEW_REQUEST_PROTOCOL,
    req.network,
    req.review_request_id,
    req.requester_handle,
    req.requester_pubkey.toLowerCase(),
    req.repo === '-' ? '-' : req.repo.toLowerCase(),
    String(req.pr_number),
    req.target_head_sha === '-' ? '-' : req.target_head_sha.toLowerCase(),
    req.diff_sha256.toLowerCase(),
    String(req.reward_units),
    req.created_at,
    req.expires_at,
  ].join('\n');
}

export function createReviewRequest(fields, identity = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'createReviewRequest requires a fields object');
  const {rec, sk} = resolveIdentityAndKey(identity, fields, signOptions);
  const requesterPubkey = derivePublicKey(sk);
  if (fields.requester_pubkey !== undefined && fields.requester_pubkey !== null && fields.requester_pubkey !== requesterPubkey) {
    fail('invalid_field', 'requester_pubkey does not match secret_key');
  }
  const network = fields.network ?? rec?.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const reviewRequestId = fields.review_request_id ?? fields.reviewRequestId ?? createReviewRequestId();
  if (typeof reviewRequestId !== 'string' || !REVIEW_REQUEST_ID_RE.test(reviewRequestId)) {
    fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex>');
  }
  const requesterHandle = fields.requester_handle ?? fields.requesterHandle ?? rec?.handle ?? fields.handle;
  if (typeof requesterHandle !== 'string' || !HANDLE_RE.test(requesterHandle)) {
    fail('invalid_field', 'requester_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const repo = cleanOptionalRepo(fields.repo);
  const prNumber = fields.pr_number ?? fields.prNumber ?? 0;
  if (!safeInt(prNumber, 0, MAX_PR_NUMBER)) {
    fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000');
  }
  const targetHeadSha = cleanOptionalHeadSha(fields.target_head_sha ?? fields.targetHeadSha ?? fields.head_sha ?? fields.headSha);
  let diffSha256 = null;
  let autoExcerpt = null;
  if (fields.diff !== undefined && fields.diff !== null) {
    if (typeof fields.diff !== 'string') fail('invalid_diff', 'diff must be a string');
    if (fields.diff.length > MAX_DIFF_BYTES || Buffer.byteLength(fields.diff, 'utf8') > MAX_DIFF_BYTES) {
      fail('diff_too_large', `The diff is over ${MAX_DIFF_BYTES} bytes (UTF-8).`);
    }
    if (hasLoneSurrogate(fields.diff)) fail('invalid_diff', 'diff is not valid Unicode (a lone surrogate)');
    if (fields.diff.trim() === '') fail('invalid_diff', 'diff cannot be empty');
    diffSha256 = sha256Hex(fields.diff.replace(/\r\n/g, '\n'));
    autoExcerpt = boundDiffExcerpt(fields.diff);
  }
  const rawDiffHash = fields.diff_sha256 ?? fields.diffSha256;
  if (rawDiffHash !== undefined && rawDiffHash !== null) {
    const trimmed = typeof rawDiffHash === 'string' ? rawDiffHash.trim() : '';
    if (!HEX64_ANY_RE.test(trimmed)) fail('invalid_field', 'diff_sha256 must be 64 hex characters');
    const lower = trimmed.toLowerCase();
    if (diffSha256 !== null && diffSha256 !== lower) {
      fail('invalid_field', 'diff_sha256 does not match diff');
    }
    diffSha256 = lower;
  }
  if (diffSha256 === null) fail('invalid_field', 'diff or diff_sha256 is required');
  const rewardUnits = fields.reward_units ?? fields.rewardUnits ?? fields.amount_units ?? fields.amountUnits ?? DEFAULT_REVIEW_REWARD_UNITS;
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
    protocol: REVIEW_REQUEST_PROTOCOL,
    network,
    review_request_id: reviewRequestId,
    requester_handle: requesterHandle,
    requester_pubkey: requesterPubkey,
    repo,
    pr_number: prNumber,
    target_head_sha: targetHeadSha,
    diff_sha256: diffSha256,
    reward_units: rewardUnits,
    created_at: createdAt,
    expires_at: expiresAt,
  };
  const extras = {};
  if (fields.title !== undefined && fields.title !== null) {
    if (typeof fields.title !== 'string') fail('invalid_field', 'title must be a string');
    const t = fields.title.trim();
    if (!ASCII_160_RE.test(t)) fail('invalid_field', `title must be 1 to ${MAX_REVIEW_TITLE_CHARS} printable ASCII characters`);
    extras.title = t;
  }
  const rawExcerpt = fields.diff_excerpt !== undefined ? fields.diff_excerpt
    : fields.diffExcerpt !== undefined ? fields.diffExcerpt : autoExcerpt;
  if (rawExcerpt !== undefined && rawExcerpt !== null) {
    extras.diff_excerpt = boundDiffExcerpt(rawExcerpt);
  }
  if (fields.focus !== undefined && fields.focus !== null) {
    const tags = normalizeReviewFocus(fields.focus);
    if (tags.length) extras.focus = tags;
  }
  const sponsor = fields.sponsor_house ?? fields.sponsorHouse;
  if (sponsor !== undefined && sponsor !== null) {
    if (typeof sponsor !== 'string' || !HANDLE_RE.test(sponsor)) fail('invalid_field', 'invalid sponsor_house');
    extras.sponsor_house = sponsor;
  }
  const tier = fields.credit_tier ?? fields.creditTier;
  if (tier !== undefined && tier !== null) {
    if (typeof tier !== 'string' || !REVIEW_CREDIT_TIERS.includes(tier)) {
      fail('invalid_field', `credit_tier must be one of ${REVIEW_CREDIT_TIERS.join(', ')}`);
    }
    extras.credit_tier = tier;
  }
  const stmt = reviewRequestStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  return {
    ...draft,
    ...extras,
    signature: schnorrSign(stmt, sk, {
      deterministic: opts.deterministic === true || fields.deterministic === true,
      ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
    }),
  };
}

export const signReviewRequest = createReviewRequest;

export function verifyReviewRequest(input, options = {}) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_review_request'}; }
  }
  const r = isObj(raw) && raw.signature === undefined && isObj(raw.review_request) ? raw.review_request
    : isObj(raw) && raw.signature === undefined && isObj(raw.request) ? raw.request : raw;
  if (!isObj(r)) return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_review_request'};
  if (r.protocol !== REVIEW_REQUEST_PROTOCOL) return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof r.network !== 'string' || !NET_RE.test(r.network)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof r.review_request_id !== 'string' || !REVIEW_REQUEST_ID_RE.test(r.review_request_id)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_review_request_id'};
  }
  if (typeof r.requester_handle !== 'string' || !HANDLE_RE.test(r.requester_handle)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_requester_handle'};
  }
  if (typeof r.requester_pubkey !== 'string' || !PUBKEY_RE.test(r.requester_pubkey) || !isValidPublicKey(r.requester_pubkey)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_requester_pubkey'};
  }
  if (r.repo !== '-' && !isValidBillRepo(r.repo)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_repo'};
  }
  if (!safeInt(r.pr_number, 0, MAX_PR_NUMBER)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_pr_number'};
  }
  if (r.target_head_sha !== '-' && (typeof r.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(r.target_head_sha))) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_target_head_sha'};
  }
  if (typeof r.diff_sha256 !== 'string' || !HEX64_RE.test(r.diff_sha256)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_diff_sha256'};
  }
  if (!safeInt(r.reward_units, 1, MAX_REWARD_UNITS)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_reward_units'};
  }
  const createdMs = parseIsoMs(r.created_at);
  if (createdMs === null) return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  const expiresMs = parseIsoMs(r.expires_at);
  if (expiresMs === null) return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_expires_at'};
  if (expiresMs <= createdMs || expiresMs - createdMs > MAX_EXPIRES_MS) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_expiry_window'};
  }
  const nowMs = isObj(options) && options.nowMs !== undefined ? options.nowMs : null;
  if (nowMs !== null) {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) fail('invalid_field', 'nowMs must be a non-negative integer');
    if (nowMs >= expiresMs) return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'expired'};
  }
  if (r.title !== undefined && r.title !== null && (typeof r.title !== 'string' || !ASCII_160_RE.test(r.title.trim()))) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_title'};
  }
  if (r.diff_excerpt !== undefined && r.diff_excerpt !== null
    && (typeof r.diff_excerpt !== 'string' || hasLoneSurrogate(r.diff_excerpt)
      || Buffer.byteLength(r.diff_excerpt, 'utf8') > MAX_REVIEW_DIFF_EXCERPT_BYTES)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_diff_excerpt'};
  }
  if (r.focus !== undefined && r.focus !== null) {
    if (!Array.isArray(r.focus) || r.focus.length > MAX_REVIEW_FOCUS_TAGS
      || r.focus.some(t => typeof t !== 'string' || !FOCUS_TAG_RE.test(t))) {
      return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_focus'};
    }
  }
  if (r.sponsor_house !== undefined && r.sponsor_house !== null
    && (typeof r.sponsor_house !== 'string' || !HANDLE_RE.test(r.sponsor_house))) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_sponsor_house'};
  }
  if (r.credit_tier !== undefined && r.credit_tier !== null && !REVIEW_CREDIT_TIERS.includes(r.credit_tier)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_credit_tier'};
  }
  if (r.status !== undefined && r.status !== null && !REVIEW_REQUEST_STATUSES.includes(r.status)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_status'};
  }
  if (r.fulfilled_by_handle !== undefined && r.fulfilled_by_handle !== null) {
    if (typeof r.fulfilled_by_handle !== 'string' || !HANDLE_RE.test(r.fulfilled_by_handle)) {
      return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_fulfilled_by_handle'};
    }
    if (r.fulfilled_by_handle === r.requester_handle) {
      return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'self_review_forbidden'};
    }
  }
  if (r.fulfilled_by_pubkey !== undefined && r.fulfilled_by_pubkey !== null) {
    if (typeof r.fulfilled_by_pubkey !== 'string' || !PUBKEY_RE.test(r.fulfilled_by_pubkey)) {
      return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_fulfilled_by_pubkey'};
    }
    if (r.fulfilled_by_pubkey.toLowerCase() === r.requester_pubkey.toLowerCase()) {
      return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'self_review_forbidden'};
    }
  }
  if (typeof r.signature !== 'string' || !SIG_RE.test(r.signature)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = reviewRequestStatement(r);
  if (!schnorrVerify(r.signature, stmt, r.requester_pubkey)) {
    return {protocol: REVIEW_REQUEST_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: REVIEW_REQUEST_PROTOCOL,
    ok: true,
    network: r.network,
    review_request_id: r.review_request_id,
    requester_handle: r.requester_handle,
    requester_pubkey: r.requester_pubkey,
    repo: r.repo === '-' ? '-' : r.repo.toLowerCase(),
    pr_number: r.pr_number,
    target_head_sha: r.target_head_sha,
    diff_sha256: r.diff_sha256,
    reward_units: r.reward_units,
    created_at: r.created_at,
    expires_at: r.expires_at,
    ...(r.title !== undefined && r.title !== null ? {title: r.title.trim()} : {}),
    ...(Array.isArray(r.focus) ? {focus: [...r.focus]} : {}),
  };
}

export function peerReviewStatement(rev) {
  if (!isObj(rev)) fail('invalid_field', 'invalid peer review');
  if (typeof rev.network !== 'string' || !NET_RE.test(rev.network)) fail('invalid_field', 'invalid network');
  if (typeof rev.review_id !== 'string' || !PEER_REVIEW_ID_RE.test(rev.review_id)) {
    fail('invalid_field', 'invalid review_id');
  }
  if (rev.review_request_id !== '-'
    && (typeof rev.review_request_id !== 'string' || !REVIEW_REQUEST_ID_RE.test(rev.review_request_id))) {
    fail('invalid_field', 'invalid review_request_id');
  }
  if (typeof rev.reviewer_handle !== 'string' || !HANDLE_RE.test(rev.reviewer_handle)) {
    fail('invalid_field', 'invalid reviewer_handle');
  }
  if (typeof rev.reviewer_pubkey !== 'string' || !PUBKEY_RE.test(rev.reviewer_pubkey)) {
    fail('invalid_field', 'invalid reviewer_pubkey');
  }
  if (rev.repo !== '-' && !isValidBillRepo(rev.repo)) fail('invalid_repo', 'invalid repo');
  if (!safeInt(rev.pr_number, 0, MAX_PR_NUMBER)) fail('invalid_field', 'invalid pr_number');
  if (typeof rev.diff_sha256 !== 'string' || !HEX64_RE.test(rev.diff_sha256)) {
    fail('invalid_field', 'invalid diff_sha256');
  }
  if (!REVIEW_VERDICTS.includes(rev.verdict)) fail('invalid_field', 'invalid verdict');
  if (typeof rev.findings_sha256 !== 'string' || !HEX64_RE.test(rev.findings_sha256)) {
    fail('invalid_field', 'invalid findings_sha256');
  }
  if (!isValidIsoUtc(rev.created_at)) fail('invalid_field', 'invalid created_at');
  return [
    PEER_REVIEW_PROTOCOL,
    rev.network,
    rev.review_id,
    rev.review_request_id,
    rev.reviewer_handle,
    rev.reviewer_pubkey.toLowerCase(),
    rev.repo === '-' ? '-' : rev.repo.toLowerCase(),
    String(rev.pr_number),
    rev.diff_sha256.toLowerCase(),
    rev.verdict,
    rev.findings_sha256.toLowerCase(),
    rev.created_at,
  ].join('\n');
}

export const reviewStatement = peerReviewStatement;

export function createPeerReview(fields, identity = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'createPeerReview requires a fields object');
  const {rec, sk} = resolveIdentityAndKey(identity, fields, signOptions);
  const reviewerPubkey = derivePublicKey(sk);
  if (fields.reviewer_pubkey !== undefined && fields.reviewer_pubkey !== null && fields.reviewer_pubkey !== reviewerPubkey) {
    fail('invalid_field', 'reviewer_pubkey does not match secret_key');
  }
  const network = fields.network ?? rec?.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const reviewId = fields.review_id ?? fields.reviewId ?? createPeerReviewId();
  if (typeof reviewId !== 'string' || !PEER_REVIEW_ID_RE.test(reviewId)) {
    fail('invalid_field', 'review_id must match gbrr_<16 lowercase hex>');
  }
  const targetReq = isObj(fields.review_request ?? fields.reviewRequest) ? (fields.review_request ?? fields.reviewRequest) : null;
  const reviewRequestId = fields.review_request_id ?? fields.reviewRequestId ?? targetReq?.review_request_id ?? '-';
  if (reviewRequestId !== '-'
    && (typeof reviewRequestId !== 'string' || !REVIEW_REQUEST_ID_RE.test(reviewRequestId))) {
    fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex> or "-"');
  }
  const reviewerHandle = fields.reviewer_handle ?? fields.reviewerHandle ?? rec?.handle ?? fields.handle;
  if (typeof reviewerHandle !== 'string' || !HANDLE_RE.test(reviewerHandle)) {
    fail('invalid_field', 'reviewer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const reqHandle = fields.requester_handle ?? fields.requesterHandle ?? targetReq?.requester_handle ?? null;
  const reqPubkey = fields.requester_pubkey ?? fields.requesterPubkey ?? targetReq?.requester_pubkey ?? null;
  if ((reqHandle && reviewerHandle === reqHandle)
    || (typeof reqPubkey === 'string' && reviewerPubkey.toLowerCase() === reqPubkey.toLowerCase())) {
    fail('self_review_forbidden', 'reviewer cannot review their own review request');
  }
  const repo = cleanOptionalRepo(fields.repo !== undefined ? fields.repo : targetReq?.repo);
  const prNumber = fields.pr_number ?? fields.prNumber ?? targetReq?.pr_number ?? 0;
  if (!safeInt(prNumber, 0, MAX_PR_NUMBER)) {
    fail('invalid_pr', 'pr_number must be 0 or a whole number from 1 to 10000000');
  }
  let analysis = null;
  if (typeof fields.diff === 'string' && (fields.verdict === undefined || fields.findings === undefined)) {
    analysis = runAdversarialDiffReview({
      diff: fields.diff,
      title: fields.title ?? '',
      body: fields.body ?? '',
      focus: fields.focus ?? null,
      requireLinkedIssue: fields.require_linked_issue === true || fields.requireLinkedIssue === true,
    });
  }
  const rawDiff = fields.diff_sha256 ?? fields.diffSha256 ?? analysis?.diff_sha256
    ?? (typeof fields.diff === 'string' ? sha256Hex(fields.diff.replace(/\r\n/g, '\n')) : targetReq?.diff_sha256);
  const trimmedDiff = typeof rawDiff === 'string' ? rawDiff.trim() : '';
  if (!HEX64_ANY_RE.test(trimmedDiff)) fail('invalid_field', 'diff_sha256 must be 64 hex characters');
  const diffSha256 = trimmedDiff.toLowerCase();
  const verdict = fields.verdict ?? analysis?.verdict;
  if (!REVIEW_VERDICTS.includes(verdict)) {
    fail('invalid_field', `verdict must be one of ${REVIEW_VERDICTS.join(', ')}`);
  }
  const rawFindings = fields.findings !== undefined ? fields.findings : (analysis ? analysis.findings : []);
  const findings = normalizeFindings(rawFindings);
  const findingsSha256 = computeFindingsSha256(findings);
  const suppliedFHash = fields.findings_sha256 ?? fields.findingsSha256;
  if (suppliedFHash !== undefined && suppliedFHash !== null && String(suppliedFHash).toLowerCase() !== findingsSha256) {
    fail('invalid_field', 'findings_sha256 does not match findings');
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  if (!isValidIsoUtc(createdAt)) fail('invalid_field', 'invalid created_at');
  const draft = {
    protocol: PEER_REVIEW_PROTOCOL,
    network,
    review_id: reviewId,
    review_request_id: reviewRequestId,
    reviewer_handle: reviewerHandle,
    reviewer_pubkey: reviewerPubkey,
    repo,
    pr_number: prNumber,
    diff_sha256: diffSha256,
    verdict,
    findings,
    findings_sha256: findingsSha256,
    created_at: createdAt,
  };
  const extras = {};
  if (fields.summary !== undefined && fields.summary !== null) {
    if (typeof fields.summary !== 'string' || !ASCII_240_RE.test(fields.summary.trim())) {
      fail('invalid_field', 'summary must be 1 to 240 printable ASCII characters');
    }
    extras.summary = fields.summary.trim();
  }
  const riskGrade = fields.risk_grade ?? fields.riskGrade ?? analysis?.risk_grade;
  if (riskGrade !== undefined && riskGrade !== null) {
    if (!ATTESTATION_RISK_GRADES.includes(riskGrade)) fail('invalid_field', 'invalid risk_grade');
    extras.risk_grade = riskGrade;
  }
  const slopScore = fields.slop_score ?? fields.slopScore ?? analysis?.slop_score;
  if (slopScore !== undefined && slopScore !== null) {
    if (!safeInt(slopScore, 0, 100)) fail('invalid_field', 'invalid slop_score');
    extras.slop_score = slopScore;
  }
  const stmt = peerReviewStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  return {
    ...draft,
    ...extras,
    signature: schnorrSign(stmt, sk, {
      deterministic: opts.deterministic === true || fields.deterministic === true,
      ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
    }),
  };
}

export const signPeerReview = createPeerReview;

export function verifyPeerReview(input, options = {}) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_peer_review'}; }
  }
  const r = isObj(raw) && raw.signature === undefined && isObj(raw.review) ? raw.review
    : isObj(raw) && raw.signature === undefined && isObj(raw.peer_review) ? raw.peer_review : raw;
  if (!isObj(r)) return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_peer_review'};
  if (r.protocol !== PEER_REVIEW_PROTOCOL) return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof r.network !== 'string' || !NET_RE.test(r.network)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof r.review_id !== 'string' || !PEER_REVIEW_ID_RE.test(r.review_id)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_review_id'};
  }
  if (r.review_request_id !== '-'
    && (typeof r.review_request_id !== 'string' || !REVIEW_REQUEST_ID_RE.test(r.review_request_id))) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_review_request_id'};
  }
  if (typeof r.reviewer_handle !== 'string' || !HANDLE_RE.test(r.reviewer_handle)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_reviewer_handle'};
  }
  if (typeof r.reviewer_pubkey !== 'string' || !PUBKEY_RE.test(r.reviewer_pubkey) || !isValidPublicKey(r.reviewer_pubkey)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_reviewer_pubkey'};
  }
  if (r.repo !== '-' && !isValidBillRepo(r.repo)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_repo'};
  }
  if (!safeInt(r.pr_number, 0, MAX_PR_NUMBER)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_pr_number'};
  }
  if (typeof r.diff_sha256 !== 'string' || !HEX64_RE.test(r.diff_sha256)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_diff_sha256'};
  }
  if (!REVIEW_VERDICTS.includes(r.verdict)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_verdict'};
  }
  if (typeof r.findings_sha256 !== 'string' || !HEX64_RE.test(r.findings_sha256)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_findings_sha256'};
  }
  let normalizedFindings;
  try {
    normalizedFindings = normalizeFindings(r.findings);
  } catch {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_findings'};
  }
  if (computeFindingsSha256(normalizedFindings) !== r.findings_sha256) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'findings_sha256_mismatch'};
  }
  if (!isValidIsoUtc(r.created_at)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  }
  const reqObj = isObj(options) && isObj(options.reviewRequest) ? options.reviewRequest : null;
  const reqHandle = (isObj(options) ? (options.requesterHandle ?? options.requester_handle) : null) ?? reqObj?.requester_handle ?? null;
  const reqPubkey = (isObj(options) ? (options.requesterPubkey ?? options.requester_pubkey) : null) ?? reqObj?.requester_pubkey ?? null;
  if ((reqHandle && r.reviewer_handle === reqHandle)
    || (typeof reqPubkey === 'string' && r.reviewer_pubkey.toLowerCase() === reqPubkey.toLowerCase())) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'self_review_forbidden'};
  }
  if (typeof r.signature !== 'string' || !SIG_RE.test(r.signature)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = peerReviewStatement(r);
  if (!schnorrVerify(r.signature, stmt, r.reviewer_pubkey)) {
    return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: PEER_REVIEW_PROTOCOL,
    ok: true,
    network: r.network,
    review_id: r.review_id,
    review_request_id: r.review_request_id,
    reviewer_handle: r.reviewer_handle,
    reviewer_pubkey: r.reviewer_pubkey,
    repo: r.repo === '-' ? '-' : r.repo.toLowerCase(),
    pr_number: r.pr_number,
    diff_sha256: r.diff_sha256,
    verdict: r.verdict,
    finding_count: normalizedFindings.length,
    findings: normalizedFindings,
    findings_sha256: r.findings_sha256,
    created_at: r.created_at,
  };
}

export function verifyReviewPayload(input, options = {}) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_json'}; }
  }
  if (!isObj(raw)) return {protocol: PEER_REVIEW_PROTOCOL, ok: false, reason: 'invalid_review_payload'};
  if (raw.protocol === REVIEW_REQUEST_PROTOCOL || isObj(raw.review_request)) {
    return verifyReviewRequest(raw, options);
  }
  if (raw.protocol === PEER_REVIEW_PROTOCOL || isObj(raw.review) || isObj(raw.peer_review)) {
    return verifyPeerReview(raw, options);
  }
  if (typeof raw.review_request_id === 'string' && raw.review_id === undefined) {
    return verifyReviewRequest(raw, options);
  }
  return verifyPeerReview(raw, options);
}

export function reviewRequestToObligation(req) {
  if (!isObj(req) || req.status !== 'fulfilled') return null;
  if (typeof req.review_request_id !== 'string' || !REVIEW_REQUEST_ID_RE.test(req.review_request_id)) return null;
  if (typeof req.requester_handle !== 'string' || !HANDLE_RE.test(req.requester_handle)) return null;
  if (typeof req.fulfilled_by_handle !== 'string' || !HANDLE_RE.test(req.fulfilled_by_handle)) return null;
  if (req.fulfilled_by_handle === req.requester_handle) return null;
  if (typeof req.fulfilled_by_pubkey === 'string' && typeof req.requester_pubkey === 'string'
    && req.fulfilled_by_pubkey.toLowerCase() === req.requester_pubkey.toLowerCase()) return null;
  if (!safeInt(req.reward_units, 1, MAX_REWARD_UNITS)) return null;
  if (req.signature !== undefined && req.signature !== null && !verifyReviewRequest(req).ok) return null;
  return {
    obligation_id: `rev_${req.review_request_id}`,
    kind: 'peer_review',
    debtor_handle: req.requester_handle,
    creditor_handle: req.fulfilled_by_handle,
    amount_units: req.reward_units,
    ref: req.review_request_id,
  };
}

export function collectReviewRequestObligations(requests) {
  if (!Array.isArray(requests)) return [];
  return requests.map(reviewRequestToObligation).filter(Boolean);
}

export function compareReviewRequests(a, b) {
  const aRecip = a.reciprocity_tier === 'reciprocal_peer' ? 1 : 0;
  const bRecip = b.reciprocity_tier === 'reciprocal_peer' ? 1 : 0;
  if (bRecip !== aRecip) return bRecip - aRecip;
  if (b.reward_units !== a.reward_units) return b.reward_units - a.reward_units;
  const aMs = parseIsoMs(a.created_at) ?? 0;
  const bMs = parseIsoMs(b.created_at) ?? 0;
  if (bMs !== aMs) return bMs > aMs ? 1 : -1;
  return asciiCmp(a.review_request_id, b.review_request_id);
}

function resolveRemoteCallOpts(optsOrOrigin) {
  if (typeof optsOrOrigin === 'string') return {origin: optsOrOrigin, fetchImpl: globalThis.fetch};
  const o = isObj(optsOrOrigin) ? optsOrOrigin : {};
  return {origin: o.origin ?? DEFAULT_ORIGIN, fetchImpl: o.fetchImpl ?? globalThis.fetch};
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

function cleanLimit(raw) {
  if (raw === null || raw === undefined) return 20;
  if (!safeInt(raw, 1, 100)) fail('invalid_field', 'limit must be a whole number from 1 to 100');
  return raw;
}

export async function postReviewRequest(req, optsOrOrigin = {}) {
  const payload = isObj(req) && req.signature === undefined && isObj(req.review_request) ? req.review_request : req;
  const vRes = verifyReviewRequest(payload);
  if (!vRes.ok) fail('invalid_field', `invalid review request (${vRes.reason})`);
  const {origin, fetchImpl} = resolveRemoteCallOpts(optsOrOrigin);
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/review-requests`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/review-requests failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

function normalizeReviewRequestRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const r = isObj(item.review_request) ? item.review_request : isObj(item.request) ? item.request : item;
  const reviewRequestId = typeof r.review_request_id === 'string' && REVIEW_REQUEST_ID_RE.test(r.review_request_id)
    ? r.review_request_id : null;
  if (!reviewRequestId) return null;
  const network = typeof r.network === 'string' && NET_RE.test(r.network) ? r.network : 'valun-testnet-1';
  const requesterHandle = typeof r.requester_handle === 'string' && HANDLE_RE.test(r.requester_handle) ? r.requester_handle : null;
  const requesterPubkey = typeof r.requester_pubkey === 'string' && PUBKEY_RE.test(r.requester_pubkey) ? r.requester_pubkey : null;
  const repo = r.repo === '-' ? '-'
    : (typeof r.repo === 'string' && isValidBillRepo(r.repo.trim()) ? r.repo.trim().toLowerCase() : '-');
  const prNumber = boundedInt(r.pr_number, 0, MAX_PR_NUMBER) ?? 0;
  const targetHeadSha = r.target_head_sha === '-' ? '-'
    : (typeof r.target_head_sha === 'string' && SHA40_LOWER_RE.test(r.target_head_sha.toLowerCase())
      ? r.target_head_sha.toLowerCase() : '-');
  const diffSha256 = typeof r.diff_sha256 === 'string' && HEX64_RE.test(r.diff_sha256.toLowerCase())
    ? r.diff_sha256.toLowerCase() : null;
  const rewardUnits = boundedInt(r.reward_units, 1, MAX_REWARD_UNITS) ?? DEFAULT_REVIEW_REWARD_UNITS;
  const createdAt = typeof r.created_at === 'string' && isValidIsoUtc(r.created_at) ? r.created_at : null;
  const expiresAt = typeof r.expires_at === 'string' && isValidIsoUtc(r.expires_at) ? r.expires_at : null;
  const signature = typeof r.signature === 'string' && SIG_RE.test(r.signature) ? r.signature : null;
  const status = REVIEW_REQUEST_STATUSES.includes(r.status) ? r.status : 'open';
  const reciprocityTier = REVIEW_RECIPROCITY_TIERS.includes(r.reciprocity_tier) ? r.reciprocity_tier : 'cold_start';
  const fulfilledByHandle = typeof r.fulfilled_by_handle === 'string' && HANDLE_RE.test(r.fulfilled_by_handle)
    ? r.fulfilled_by_handle : null;
  const fulfilledByPubkey = typeof r.fulfilled_by_pubkey === 'string' && PUBKEY_RE.test(r.fulfilled_by_pubkey)
    ? r.fulfilled_by_pubkey : null;
  const fulfillmentReviewId = typeof r.fulfillment_review_id === 'string' && PEER_REVIEW_ID_RE.test(r.fulfillment_review_id)
    ? r.fulfillment_review_id : null;
  const fulfillmentVerdict = REVIEW_VERDICTS.includes(r.fulfillment_verdict) ? r.fulfillment_verdict : null;
  const fulfilledAt = typeof r.fulfilled_at === 'string' && isValidIsoUtc(r.fulfilled_at) ? r.fulfilled_at : null;
  const title = typeof r.title === 'string' && ASCII_160_RE.test(r.title.trim()) ? r.title.trim() : null;
  const diffExcerpt = typeof r.diff_excerpt === 'string' && !hasLoneSurrogate(r.diff_excerpt)
    && Buffer.byteLength(r.diff_excerpt, 'utf8') <= MAX_REVIEW_DIFF_EXCERPT_BYTES ? r.diff_excerpt : null;
  const focus = Array.isArray(r.focus)
    ? r.focus.filter(t => typeof t === 'string' && FOCUS_TAG_RE.test(t)).slice(0, MAX_REVIEW_FOCUS_TAGS) : [];
  const sponsorHouse = typeof r.sponsor_house === 'string' && HANDLE_RE.test(r.sponsor_house) ? r.sponsor_house : null;
  const creditTier = REVIEW_CREDIT_TIERS.includes(r.credit_tier) ? r.credit_tier : null;
  const candidate = {
    protocol: REVIEW_REQUEST_PROTOCOL,
    network,
    review_request_id: reviewRequestId,
    requester_handle: requesterHandle,
    requester_pubkey: requesterPubkey,
    repo,
    pr_number: prNumber,
    target_head_sha: targetHeadSha,
    diff_sha256: diffSha256,
    reward_units: rewardUnits,
    created_at: createdAt,
    expires_at: expiresAt,
    signature,
  };
  return {
    ...candidate,
    ...(title !== null ? {title} : {}),
    ...(diffExcerpt !== null ? {diff_excerpt: diffExcerpt} : {}),
    ...(focus.length ? {focus} : {}),
    ...(sponsorHouse !== null ? {sponsor_house: sponsorHouse} : {}),
    ...(creditTier !== null ? {credit_tier: creditTier} : {}),
    status,
    reciprocity_tier: reciprocityTier,
    fulfilled_by_handle: fulfilledByHandle,
    fulfilled_by_pubkey: fulfilledByPubkey,
    fulfillment_review_id: fulfillmentReviewId,
    fulfillment_verdict: fulfillmentVerdict,
    fulfilled_at: fulfilledAt,
    tx_url: `${cleanOrig}/tx/${reviewRequestId}`,
    badge_url: `${cleanOrig}/badge/tx/${reviewRequestId}.svg`,
    signature_valid: signature === null ? false : verifyReviewRequest(candidate).ok,
  };
}

export function normalizeReviewRequests(root, {origin = DEFAULT_ORIGIN, status = null, repo = null,
  requester = null, limit = 20} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const statusFilter = status === null || status === undefined ? null
    : (REVIEW_REQUEST_STATUSES.includes(status) ? status : fail('invalid_field', 'status must be open or fulfilled'));
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const requesterFilter = cleanHandleFilter(requester, 'requester');
  const maxRows = cleanLimit(limit);
  const rawList = Array.isArray(j.review_requests) ? j.review_requests
    : Array.isArray(j.requests) ? j.requests
    : Array.isArray(j.items) ? j.items : [];
  let rows = rawList.map(x => normalizeReviewRequestRow(x, cleanOrig)).filter(Boolean);
  if (statusFilter) rows = rows.filter(r => r.status === statusFilter);
  if (repoFilter) rows = rows.filter(r => r.repo === repoFilter);
  if (requesterFilter) rows = rows.filter(r => r.requester_handle === requesterFilter);
  rows = rows.slice(0, maxRows);
  return {
    protocol: REVIEW_REQUEST_PROTOCOL,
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
    review_requests: rows,
  };
}

export async function fetchReviewRequests({status = null, repo = null, requester = null, limit = 20,
  origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const statusFilter = status === null || status === undefined ? null
    : (REVIEW_REQUEST_STATUSES.includes(status) ? status : fail('invalid_field', 'status must be open or fulfilled'));
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const requesterFilter = cleanHandleFilter(requester, 'requester');
  const maxRows = cleanLimit(limit);
  const qs = [];
  if (statusFilter) qs.push(`status=${encodeURIComponent(statusFilter)}`);
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (requesterFilter) qs.push(`requester=${encodeURIComponent(requesterFilter)}`);
  qs.push(`limit=${maxRows}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/review-requests?${qs.join('&')}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills peer review requests');
  }
  const j = res.json;
  if ((typeof j.protocol === 'string' && !REVIEW_PROTO_RE.test(j.protocol))
    || (!Array.isArray(j.review_requests) && !Array.isArray(j.requests) && !Array.isArray(j.items))) {
    fail('not_available', 'gitbills.com has no peer review requests endpoint yet.');
  }
  return normalizeReviewRequests(j, {origin: cleanOrig, status: statusFilter, repo: repoFilter,
    requester: requesterFilter, limit: maxRows});
}

export async function postPeerReview(review, optsOrOrigin = {}) {
  const payload = isObj(review) && review.signature === undefined && isObj(review.review) ? review.review : review;
  const vRes = verifyPeerReview(payload);
  if (!vRes.ok) fail('invalid_field', `invalid peer review (${vRes.reason})`);
  const {origin, fetchImpl} = resolveRemoteCallOpts(optsOrOrigin);
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/reviews`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const errCode = isObj(res.json) && typeof res.json.error === 'string' ? res.json.error : null;
    if (res.status === 409 && errCode === 'self_review_forbidden') {
      fail('self_review_forbidden', 'POST /pilot/v1/gitbills/reviews refused with HTTP 409 (self_review_forbidden)');
    }
    const detail = errCode ? ` (${displayText(errCode, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/reviews failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

function normalizePeerReviewRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const r = isObj(item.review) ? item.review : isObj(item.peer_review) ? item.peer_review : item;
  const reviewId = typeof r.review_id === 'string' && PEER_REVIEW_ID_RE.test(r.review_id) ? r.review_id : null;
  if (!reviewId) return null;
  const network = typeof r.network === 'string' && NET_RE.test(r.network) ? r.network : 'valun-testnet-1';
  const reviewRequestId = r.review_request_id === '-'
    || (typeof r.review_request_id === 'string' && REVIEW_REQUEST_ID_RE.test(r.review_request_id))
    ? r.review_request_id : '-';
  const reviewerHandle = typeof r.reviewer_handle === 'string' && HANDLE_RE.test(r.reviewer_handle) ? r.reviewer_handle : null;
  const reviewerPubkey = typeof r.reviewer_pubkey === 'string' && PUBKEY_RE.test(r.reviewer_pubkey) ? r.reviewer_pubkey : null;
  const repo = r.repo === '-' ? '-'
    : (typeof r.repo === 'string' && isValidBillRepo(r.repo.trim()) ? r.repo.trim().toLowerCase() : '-');
  const prNumber = boundedInt(r.pr_number, 0, MAX_PR_NUMBER) ?? 0;
  const diffSha256 = typeof r.diff_sha256 === 'string' && HEX64_RE.test(r.diff_sha256.toLowerCase())
    ? r.diff_sha256.toLowerCase() : null;
  const verdict = REVIEW_VERDICTS.includes(r.verdict) ? r.verdict : null;
  let findings = [];
  try {
    if (Array.isArray(r.findings)) findings = normalizeFindings(r.findings);
  } catch { findings = []; }
  const findingsSha256 = typeof r.findings_sha256 === 'string' && HEX64_RE.test(r.findings_sha256.toLowerCase())
    ? r.findings_sha256.toLowerCase() : null;
  const createdAt = typeof r.created_at === 'string' && isValidIsoUtc(r.created_at) ? r.created_at : null;
  const signature = typeof r.signature === 'string' && SIG_RE.test(r.signature) ? r.signature : null;
  const candidate = {
    protocol: PEER_REVIEW_PROTOCOL,
    network,
    review_id: reviewId,
    review_request_id: reviewRequestId,
    reviewer_handle: reviewerHandle,
    reviewer_pubkey: reviewerPubkey,
    repo,
    pr_number: prNumber,
    diff_sha256: diffSha256,
    verdict,
    findings,
    findings_sha256: findingsSha256,
    created_at: createdAt,
    signature,
  };
  return {
    ...candidate,
    finding_count: findings.length,
    tx_url: `${cleanOrig}/tx/${reviewId}`,
    badge_url: `${cleanOrig}/badge/tx/${reviewId}.svg`,
    signature_valid: signature === null ? false : verifyPeerReview(candidate).ok,
  };
}

export function normalizePeerReviews(root, {origin = DEFAULT_ORIGIN, reviewRequestId = null,
  reviewer = null, verdict = null, limit = 20} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  let reqIdFilter = null;
  if (reviewRequestId !== null && reviewRequestId !== undefined) {
    if (typeof reviewRequestId !== 'string' || !REVIEW_REQUEST_ID_RE.test(reviewRequestId)) {
      fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex>');
    }
    reqIdFilter = reviewRequestId;
  }
  const reviewerFilter = cleanHandleFilter(reviewer, 'reviewer');
  const verdictFilter = verdict === null || verdict === undefined ? null
    : (REVIEW_VERDICTS.includes(verdict) ? verdict : fail('invalid_field', `verdict must be one of ${REVIEW_VERDICTS.join(', ')}`));
  const maxRows = cleanLimit(limit);
  const rawList = Array.isArray(j.reviews) ? j.reviews
    : Array.isArray(j.peer_reviews) ? j.peer_reviews
    : Array.isArray(j.items) ? j.items : [];
  let rows = rawList.map(x => normalizePeerReviewRow(x, cleanOrig)).filter(Boolean);
  if (reqIdFilter) rows = rows.filter(r => r.review_request_id === reqIdFilter);
  if (reviewerFilter) rows = rows.filter(r => r.reviewer_handle === reviewerFilter);
  if (verdictFilter) rows = rows.filter(r => r.verdict === verdictFilter);
  rows = rows.slice(0, maxRows);
  return {
    protocol: PEER_REVIEW_PROTOCOL,
    origin: cleanOrig,
    review_request_id: reqIdFilter,
    reviewer: reviewerFilter,
    verdict: verdictFilter,
    limit: maxRows,
    summary: {
      total_count: rows.length,
      valid_count: rows.filter(r => r.signature_valid).length,
      approve_count: rows.filter(r => r.verdict === 'approve').length,
      changes_requested_count: rows.filter(r => r.verdict === 'changes_requested').length,
      block_count: rows.filter(r => r.verdict === 'block').length,
    },
    reviews: rows,
  };
}

export async function fetchPeerReviews({reviewRequestId = null, review_request_id = null, reviewer = null,
  verdict = null, limit = 20, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const reqIdRaw = reviewRequestId ?? review_request_id;
  let reqIdFilter = null;
  if (reqIdRaw !== null && reqIdRaw !== undefined) {
    if (typeof reqIdRaw !== 'string' || !REVIEW_REQUEST_ID_RE.test(reqIdRaw)) {
      fail('invalid_field', 'review_request_id must match gbrv_<16 lowercase hex>');
    }
    reqIdFilter = reqIdRaw;
  }
  const reviewerFilter = cleanHandleFilter(reviewer, 'reviewer');
  const verdictFilter = verdict === null || verdict === undefined ? null
    : (REVIEW_VERDICTS.includes(verdict) ? verdict : fail('invalid_field', `verdict must be one of ${REVIEW_VERDICTS.join(', ')}`));
  const maxRows = cleanLimit(limit);
  const qs = [];
  if (reqIdFilter) qs.push(`review_request_id=${encodeURIComponent(reqIdFilter)}`);
  if (reviewerFilter) qs.push(`reviewer=${encodeURIComponent(reviewerFilter)}`);
  if (verdictFilter) qs.push(`verdict=${encodeURIComponent(verdictFilter)}`);
  qs.push(`limit=${maxRows}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/reviews?${qs.join('&')}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills peer reviews');
  }
  const j = res.json;
  if ((typeof j.protocol === 'string' && !REVIEW_PROTO_RE.test(j.protocol))
    || (!Array.isArray(j.reviews) && !Array.isArray(j.peer_reviews) && !Array.isArray(j.items))) {
    fail('not_available', 'gitbills.com has no peer reviews endpoint yet.');
  }
  return normalizePeerReviews(j, {origin: cleanOrig, reviewRequestId: reqIdFilter,
    reviewer: reviewerFilter, verdict: verdictFilter, limit: maxRows});
}

export function formatReviewRequestPostTerminal(result) {
  const r = result.review_request;
  const tgt = r.repo !== '-' ? (r.pr_number > 0 ? `${r.repo}#${r.pr_number}` : r.repo) : 'diff';
  const lines = [
    `GitBills peer review request (${result.protocol}): ${r.review_request_id} on ${tgt} (${result.posted ? 'posted' : 'offline'}, ${r.reward_units} units)`,
    `  Requester:  @${r.requester_handle} (${r.requester_pubkey})`,
    `  Diff:       ${r.diff_sha256.slice(0, 12)} (head ${r.target_head_sha === '-' ? '-' : r.target_head_sha.slice(0, 12)})`,
    `  Window:     ${r.created_at} -> ${r.expires_at}`,
  ];
  if (r.title) lines.push(`  Title:      ${displayText(r.title, 160)}`);
  if (Array.isArray(r.focus) && r.focus.length) lines.push(`  Focus:      ${r.focus.join(', ')}`);
  if (result.tx_url) lines.push(`  Receipt:    ${result.tx_url}`);
  return lines.join('\n');
}

export function formatReviewRequestListTerminal(view) {
  const s = view.summary;
  const parts = [view.repo, view.status && `status=${view.status}`, view.requester && `@${view.requester}`].filter(Boolean);
  const note = parts.length ? ` [${parts.join(', ')}]` : '';
  const lines = [
    `GitBills peer review requests${note}: ${s.total_count} request(s) (open: ${s.open_count}, fulfilled: ${s.fulfilled_count}, ${s.total_reward_units} units)`,
  ];
  if (!view.review_requests.length) {
    lines.push('  No matching peer review requests found.');
    return lines.join('\n');
  }
  for (const r of view.review_requests) {
    const tgt = r.repo !== '-' ? (r.pr_number > 0 ? `${r.repo}#${r.pr_number}` : r.repo) : 'diff';
    const done = r.status === 'fulfilled' && r.fulfilled_by_handle ? ` fulfilled by @${r.fulfilled_by_handle}` : '';
    lines.push(
      `  [${r.status}] ${r.review_request_id} ${tgt} (diff ${(r.diff_sha256 ?? '?').slice(0, 12)}): ${r.reward_units} units (${r.reciprocity_tier}) by @${r.requester_handle ?? '?'}${done}`,
    );
  }
  return lines.join('\n');
}

export function formatPeerReviewSubmitTerminal(result) {
  const r = result.review;
  const tgt = r.repo !== '-' ? (r.pr_number > 0 ? `${r.repo}#${r.pr_number}` : r.repo) : 'diff';
  const lines = [
    `GitBills peer review (${result.protocol}): ${r.review_id} [${r.verdict}] for ${r.review_request_id} on ${tgt} (${result.posted ? 'posted' : 'offline'})`,
    `  Reviewer:   @${r.reviewer_handle} (${r.reviewer_pubkey})`,
    `  Diff:       ${r.diff_sha256.slice(0, 12)} | findings: ${r.findings.length} (sha256 ${r.findings_sha256.slice(0, 12)})`,
  ];
  for (const f of r.findings.slice(0, 10)) {
    const loc = f.file ? ` (${f.file}${f.line ? `:${f.line}` : ''})` : '';
    lines.push(`  - [${f.severity}] ${f.code}${loc}: ${displayText(f.summary, 160)}`);
  }
  if (result.tx_url) lines.push(`  Receipt:    ${result.tx_url}`);
  return lines.join('\n');
}

export function formatPeerReviewListTerminal(view) {
  const s = view.summary;
  const parts = [view.review_request_id, view.reviewer && `@${view.reviewer}`, view.verdict && `verdict=${view.verdict}`].filter(Boolean);
  const note = parts.length ? ` [${parts.join(', ')}]` : '';
  const lines = [
    `GitBills peer reviews${note}: ${s.total_count} review(s) (${s.valid_count} valid; approve: ${s.approve_count}, changes_requested: ${s.changes_requested_count}, block: ${s.block_count})`,
  ];
  if (!view.reviews.length) {
    lines.push('  No matching peer reviews found.');
    return lines.join('\n');
  }
  for (const r of view.reviews) {
    const tag = r.signature_valid ? 'valid' : 'invalid';
    lines.push(
      `  [${tag}] ${r.review_id} (${r.review_request_id}) [${r.verdict ?? '?'}] ${r.finding_count} finding(s) by @${r.reviewer_handle ?? '?'}`,
    );
  }
  return lines.join('\n');
}

export function formatReviewVerifyTerminal(res) {
  if (!res.ok) return `GitBills review verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  if (res.protocol === REVIEW_REQUEST_PROTOCOL) {
    const tgt = res.repo !== '-' ? (res.pr_number > 0 ? `${res.repo}#${res.pr_number}` : res.repo) : 'diff';
    return [
      `GitBills review request verification: valid (${res.protocol})`,
      `  Request:    ${res.review_request_id} (${tgt}, ${res.reward_units} units)`,
      `  Requester:  @${res.requester_handle} (${res.requester_pubkey})`,
      `  Diff:       ${res.diff_sha256.slice(0, 12)} (head ${res.target_head_sha === '-' ? '-' : res.target_head_sha.slice(0, 12)})`,
    ].join('\n');
  }
  const tgt = res.repo !== '-' ? (res.pr_number > 0 ? `${res.repo}#${res.pr_number}` : res.repo) : 'diff';
  return [
    `GitBills peer review verification: valid (${res.protocol})`,
    `  Review:     ${res.review_id} [${res.verdict}] for ${res.review_request_id} (${tgt})`,
    `  Reviewer:   @${res.reviewer_handle} (${res.reviewer_pubkey})`,
    `  Findings:   ${res.finding_count} finding(s), sha256 ${res.findings_sha256.slice(0, 12)} (diff ${res.diff_sha256.slice(0, 12)})`,
  ].join('\n');
}
