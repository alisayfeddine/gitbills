// Atomic issue-to-merge signed GitBills (gitbills-bill/1), Scout Verification Bills (gitbills-scout-bill/1),
// and Atomic HTLC Preimage Reveals (gitbills-htlc-reveal/1):
// offline secp256k1 Basis Schnorr signing, claim/attestation bundle verification, and live list queries.
// Python twin: python/gitbills/bill.py.
import {randomBytes} from 'node:crypto';
import {ATTESTATION_PROTOCOL, extractAttestationObject, verifyAttestation} from './attest.js';
import {ZERO_HASH} from './endorse.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, hexToBytes, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {displayText, fail, sha256Hex} from './text.js';
import {cleanSha} from './vouch.js';

export const BILL_PROTOCOL = 'gitbills-bill/1';
export const BILL_POST_STATEMENT_PROTOCOL = 'gitbills-bill-post/1';
export const BILL_CLAIM_PROTOCOL = 'gitbills-bill-claim/1';
export const SCOUT_BILL_PROTOCOL = 'gitbills-scout-bill/1';
export const SCOUT_POST_STATEMENT_PROTOCOL = 'gitbills-scout-post/1';
export const HTLC_REVEAL_PROTOCOL = 'gitbills-htlc-reveal/1';
export const BILL_BACKING_TIERS = Object.freeze(['credit', 'portable_cover', 'pow_htlc']);
export const BILL_STATUSES = Object.freeze(['open', 'claimed_merged']);
export const SCOUT_BILL_STATUSES = Object.freeze(['open', 'claimed_attested', 'claimed']);
export const BILL_ID_RE = /^gbb_[0-9a-f]{16}$/;
export const SCOUT_BILL_ID_RE = /^gbs_[0-9a-f]{16}$/;
export const ANY_BILL_ID_RE = /^gb[bs]_[0-9a-f]{16}$/;

const BILL_NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX64_ANY_RE = /^[0-9a-fA-F]{64}$/;
const SHA40_LOWER_RE = /^[0-9a-f]{40}$/;
const BILL_REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const BILL_TITLE_RE = /^[\x20-\x7e]{1,140}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const REPO_URL_RE = /^https:\/\/(?:www\.)?(?:github|gitbills)\.com\/([^/?#\x00-\x20\x7f]+)\/([^/?#\x00-\x20\x7f]+?)(?:\.git)?\/?$/i;
const PR_URL_RE = /^https:\/\/(?:www\.)?(?:github|gitbills)\.com\/([^/?#\x00-\x20\x7f]+)\/([^/?#\x00-\x20\x7f]+)\/pulls?\/([0-9]{1,9})(?:[/?#][^\x00-\x20\x7f]*)?$/i;
const PR_REF_RE = /^([^#\x00-\x20\x7f]+)#([0-9]{1,9})$/;
const SAFE_STATUS_RE = /^[a-z_]{2,32}$/;
const BILLS_PROTO_RE = /(?:bill|pilot)/i;

const MAX_ISSUE_NUMBER = 10_000_000;
const MAX_AMOUNT_UNITS = 1_000_000_000_000;
const MAX_LIFETIME_MS = 90 * 86_400_000;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeBoundedInt = (v, min, max) => (Number.isSafeInteger(v) && v >= min && v <= max ? v : null);

export function createBillId() {
  return 'gbb_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function createScoutBillId() {
  return 'gbs_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function isValidBillRepo(value) {
  if (typeof value !== 'string' || !BILL_REPO_RE.test(value)) return false;
  const [owner, name] = value.split('/');
  return owner !== '.' && owner !== '..' && name !== '.' && name !== '..';
}

export function cleanBillRepo(value) {
  let s = typeof value === 'string' ? value.trim() : '';
  const url = REPO_URL_RE.exec(s);
  if (url) s = `${url[1]}/${url[2]}`;
  if (!isValidBillRepo(s)) {
    fail('invalid_repo', 'Not a repository: use OWNER/REPO (letters, digits, ., _ and -).');
  }
  return s;
}

export function cleanBillStatus(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!BILL_STATUSES.includes(s)) {
    fail('invalid_field', 'status must be open or claimed_merged.');
  }
  return s;
}

export function cleanScoutBillStatus(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!SCOUT_BILL_STATUSES.includes(s)) {
    fail('invalid_field', 'status must be open, claimed_attested or claimed.');
  }
  return s;
}

function isValidBillTitle(value) {
  return typeof value === 'string' && value === value.trim() && BILL_TITLE_RE.test(value);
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

export function parseBillPrOption(prValue, repoOption = null) {
  const rawPr = typeof prValue === 'string' ? prValue.trim() : '';
  if (!rawPr) {
    fail('invalid_pr', '--pr must be OWNER/REPO#N, https://github.com/OWNER/REPO/pull/N, or N with --repo OWNER/REPO.');
  }
  const explicitRepo = repoOption !== null && repoOption !== undefined ? cleanBillRepo(repoOption) : null;
  if (/^[0-9]{1,9}$/.test(rawPr)) {
    const n = Number(rawPr);
    if (!Number.isSafeInteger(n) || n < 1 || n > MAX_ISSUE_NUMBER) {
      fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.');
    }
    if (!explicitRepo) fail('usage', 'bare --pr <N> requires --repo OWNER/REPO');
    return {repo: explicitRepo, pr_number: n};
  }
  let rawRepo, rawNum;
  const url = PR_URL_RE.exec(rawPr);
  if (url) {
    rawRepo = `${url[1]}/${url[2]}`;
    rawNum = url[3];
  } else {
    const ref = PR_REF_RE.exec(rawPr);
    if (!ref) {
      fail('invalid_pr', '--pr must be OWNER/REPO#N, https://github.com/OWNER/REPO/pull/N, or N with --repo OWNER/REPO.');
    }
    [, rawRepo, rawNum] = ref;
  }
  const prRepo = cleanBillRepo(rawRepo);
  const n = Number(rawNum);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_ISSUE_NUMBER) {
    fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.');
  }
  if (explicitRepo && explicitRepo.toLowerCase() !== prRepo.toLowerCase()) {
    fail('invalid_pr', '--repo does not match --pr repository.');
  }
  return {repo: explicitRepo ?? prRepo, pr_number: n};
}

export function billPostStatement(bill) {
  if (!isObj(bill)) fail('invalid_field', 'invalid bill');
  if (typeof bill.network !== 'string' || !BILL_NET_RE.test(bill.network)) fail('invalid_field', 'invalid network');
  if (typeof bill.bill_id !== 'string' || !BILL_ID_RE.test(bill.bill_id)) fail('invalid_field', 'invalid bill_id');
  if (typeof bill.issuer_handle !== 'string' || !HANDLE_RE.test(bill.issuer_handle)) fail('invalid_field', 'invalid issuer_handle');
  if (typeof bill.issuer_pubkey !== 'string' || !PUBKEY_RE.test(bill.issuer_pubkey)) fail('invalid_field', 'invalid issuer_pubkey');
  if (!isValidBillRepo(bill.repo)) fail('invalid_repo', 'invalid repo');
  if (!Number.isSafeInteger(bill.issue_number) || bill.issue_number < 1 || bill.issue_number > MAX_ISSUE_NUMBER) {
    fail('invalid_field', 'invalid issue_number');
  }
  if (!Number.isSafeInteger(bill.amount_units) || bill.amount_units < 1 || bill.amount_units > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'invalid amount_units');
  }
  if (!BILL_BACKING_TIERS.includes(bill.backing_tier)) fail('invalid_field', 'invalid backing_tier');
  if (typeof bill.payment_hash !== 'string' || !HEX64_RE.test(bill.payment_hash)) fail('invalid_field', 'invalid payment_hash');
  if (bill.backing_tier === 'pow_htlc' && bill.payment_hash === ZERO_HASH) {
    fail('invalid_field', 'pow_htlc requires a non-zero payment_hash');
  }
  if (!isValidBillTitle(bill.title)) fail('invalid_field', 'invalid title');
  let createdMs, expMs;
  try {
    createdMs = parseIsoUtcMs(bill.created_at, 'created_at');
    expMs = parseIsoUtcMs(bill.expires_at, 'expires_at');
  } catch (e) {
    fail('invalid_field', e.message);
  }
  if (expMs <= createdMs || expMs - createdMs > MAX_LIFETIME_MS) {
    fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead');
  }
  return [
    BILL_POST_STATEMENT_PROTOCOL,
    bill.network,
    bill.bill_id,
    bill.issuer_handle,
    bill.issuer_pubkey.toLowerCase(),
    bill.repo.toLowerCase(),
    String(bill.issue_number),
    String(bill.amount_units),
    bill.backing_tier,
    bill.payment_hash.toLowerCase(),
    bill.title,
    bill.created_at,
    bill.expires_at,
  ].join('\n');
}

export function signBillPost(fields, secretKey, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signBillPost requires a fields object');
  const sk = secretKey ?? fields.secret_key ?? fields.secretKey;
  const issuerPubkey = derivePublicKey(sk);
  if (fields.issuer_pubkey !== undefined && fields.issuer_pubkey !== null && fields.issuer_pubkey !== issuerPubkey) {
    fail('invalid_field', 'issuer_pubkey does not match secret_key');
  }
  const billId = fields.bill_id ?? fields.billId ?? createBillId();
  if (typeof billId !== 'string' || !BILL_ID_RE.test(billId)) {
    fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex>');
  }
  const network = fields.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !BILL_NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const issuerHandle = fields.issuer_handle ?? fields.issuerHandle;
  if (typeof issuerHandle !== 'string' || !HANDLE_RE.test(issuerHandle)) {
    fail('invalid_field', 'issuer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const repo = cleanBillRepo(fields.repo);
  const issueNumber = fields.issue_number ?? fields.issueNumber;
  if (!Number.isSafeInteger(issueNumber) || issueNumber < 1 || issueNumber > MAX_ISSUE_NUMBER) {
    fail('invalid_field', 'issue_number must be a whole number from 1 to 10000000');
  }
  const amountUnits = fields.amount_units ?? fields.amountUnits ?? 100_000;
  if (!Number.isSafeInteger(amountUnits) || amountUnits < 1 || amountUnits > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000');
  }
  const backingTier = fields.backing_tier ?? fields.backingTier ?? 'credit';
  if (!BILL_BACKING_TIERS.includes(backingTier)) {
    fail('invalid_field', `backing_tier must be one of ${BILL_BACKING_TIERS.join(', ')}`);
  }
  const rawPayHash = fields.payment_hash ?? fields.paymentHash;
  let paymentHash = ZERO_HASH;
  if (rawPayHash !== undefined && rawPayHash !== null) {
    const trimmed = typeof rawPayHash === 'string' ? rawPayHash.trim() : '';
    if (!HEX64_ANY_RE.test(trimmed)) fail('invalid_field', 'payment_hash must be 64 hex characters');
    paymentHash = trimmed.toLowerCase();
  }
  if (backingTier === 'pow_htlc' && paymentHash === ZERO_HASH) {
    fail('invalid_field', 'pow_htlc backing_tier requires a non-zero 64-hex payment_hash');
  }
  const rawTitle = fields.title === undefined || fields.title === null ? `Fix ${repo}#${issueNumber}` : fields.title;
  const title = typeof rawTitle === 'string' ? rawTitle.trim() : '';
  if (!isValidBillTitle(title)) {
    fail('invalid_field', 'title must be 1 to 140 single-line printable ASCII characters');
  }
  const expiresDays = fields.expires_days ?? fields.expiresDays ?? 30;
  if (!Number.isSafeInteger(expiresDays) || expiresDays < 1 || expiresDays > 90) {
    fail('invalid_field', 'expires_days must be a whole number from 1 to 90');
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  let createdMs;
  try {
    createdMs = parseIsoUtcMs(createdAt, 'created_at');
  } catch {
    fail('invalid_field', 'invalid created_at');
  }
  const expiresAt = fields.expires_at ?? fields.expiresAt ?? new Date(createdMs + expiresDays * 86_400_000).toISOString();
  let expMs;
  try {
    expMs = parseIsoUtcMs(expiresAt, 'expires_at');
  } catch {
    fail('invalid_field', 'invalid expires_at');
  }
  if (expMs <= createdMs || expMs - createdMs > MAX_LIFETIME_MS) {
    fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead');
  }
  const draft = {
    protocol: BILL_PROTOCOL,
    network,
    bill_id: billId,
    issuer_handle: issuerHandle,
    issuer_pubkey: issuerPubkey,
    repo,
    issue_number: issueNumber,
    amount_units: amountUnits,
    backing_tier: backingTier,
    payment_hash: paymentHash,
    title,
    created_at: createdAt,
    expires_at: expiresAt,
  };
  const stmt = billPostStatement(draft);
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, signOptions),
  };
}

export function verifyBillPost(input, {nowMs = null} = {}) {
  const b = isObj(input) && input.protocol !== BILL_PROTOCOL && isObj(input.bill) ? input.bill : input;
  if (!isObj(b)) return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_bill'};
  if (b.protocol !== BILL_PROTOCOL) return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_protocol'};
  if (typeof b.network !== 'string' || !BILL_NET_RE.test(b.network)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_network'};
  }
  if (typeof b.bill_id !== 'string' || !BILL_ID_RE.test(b.bill_id)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_bill_id'};
  }
  if (typeof b.issuer_handle !== 'string' || !HANDLE_RE.test(b.issuer_handle)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_issuer_handle'};
  }
  if (typeof b.issuer_pubkey !== 'string' || !PUBKEY_RE.test(b.issuer_pubkey) || !isValidPublicKey(b.issuer_pubkey)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_issuer_pubkey'};
  }
  if (!isValidBillRepo(b.repo)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_repo'};
  }
  if (!Number.isSafeInteger(b.issue_number) || b.issue_number < 1 || b.issue_number > MAX_ISSUE_NUMBER) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_issue_number'};
  }
  if (!Number.isSafeInteger(b.amount_units) || b.amount_units < 1 || b.amount_units > MAX_AMOUNT_UNITS) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_amount_units'};
  }
  if (!BILL_BACKING_TIERS.includes(b.backing_tier)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_backing_tier'};
  }
  if (typeof b.payment_hash !== 'string' || !HEX64_RE.test(b.payment_hash)
    || (b.backing_tier === 'pow_htlc' && b.payment_hash === ZERO_HASH)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_payment_hash'};
  }
  if (!isValidBillTitle(b.title)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_title'};
  }
  let createdMs, expMs;
  try {
    createdMs = parseIsoUtcMs(b.created_at, 'created_at');
  } catch {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_created_at'};
  }
  try {
    expMs = parseIsoUtcMs(b.expires_at, 'expires_at');
  } catch {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_expires_at'};
  }
  if (expMs <= createdMs || expMs - createdMs > MAX_LIFETIME_MS) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_expires_at'};
  }
  if (nowMs !== null && nowMs !== undefined) {
    if (!Number.isFinite(nowMs) || expMs <= nowMs) {
      return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'bill_expired'};
    }
  }
  if (typeof b.signature !== 'string' || !SIG_RE.test(b.signature)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_signature'};
  }
  const stmt = billPostStatement(b);
  if (!schnorrVerify(b.signature, stmt, b.issuer_pubkey)) {
    return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: BILL_PROTOCOL,
    kind: 'bill',
    ok: true,
    bill_id: b.bill_id,
    network: b.network,
    repo: b.repo.toLowerCase(),
    issue_number: b.issue_number,
    amount_units: b.amount_units,
    backing_tier: b.backing_tier,
    payment_hash: b.payment_hash,
    title: b.title,
    issuer_handle: b.issuer_handle,
    issuer_pubkey: b.issuer_pubkey,
    created_at: b.created_at,
    expires_at: b.expires_at,
  };
}

export function billClaimStatement(claim) {
  if (!isObj(claim)) fail('invalid_field', 'invalid claim');
  if (typeof claim.network !== 'string' || !BILL_NET_RE.test(claim.network)) fail('invalid_field', 'invalid network');
  if (typeof claim.bill_id !== 'string' || !BILL_ID_RE.test(claim.bill_id)) fail('invalid_field', 'invalid bill_id');
  if (typeof claim.claimant_handle !== 'string' || !HANDLE_RE.test(claim.claimant_handle)) {
    fail('invalid_field', 'invalid claimant_handle');
  }
  if (typeof claim.claimant_pubkey !== 'string' || !PUBKEY_RE.test(claim.claimant_pubkey)) {
    fail('invalid_field', 'invalid claimant_pubkey');
  }
  if (!isValidBillRepo(claim.repo)) fail('invalid_repo', 'invalid repo');
  if (!Number.isSafeInteger(claim.pr_number) || claim.pr_number < 1 || claim.pr_number > MAX_ISSUE_NUMBER) {
    fail('invalid_field', 'invalid pr_number');
  }
  if (typeof claim.merge_commit_sha !== 'string' || !SHA40_LOWER_RE.test(claim.merge_commit_sha)) {
    fail('invalid_sha', 'invalid merge_commit_sha');
  }
  try {
    parseIsoUtcMs(claim.claimed_at, 'claimed_at');
  } catch (e) {
    fail('invalid_field', e.message);
  }
  return [
    BILL_CLAIM_PROTOCOL,
    claim.network,
    claim.bill_id,
    claim.claimant_handle,
    claim.claimant_pubkey.toLowerCase(),
    claim.repo.toLowerCase(),
    String(claim.pr_number),
    claim.merge_commit_sha.toLowerCase(),
    claim.claimed_at,
  ].join('\n');
}

export function signBillClaim(fields, secretKey, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signBillClaim requires a fields object');
  const sk = secretKey ?? fields.secret_key ?? fields.secretKey;
  const claimantPubkey = derivePublicKey(sk);
  if (fields.claimant_pubkey !== undefined && fields.claimant_pubkey !== null && fields.claimant_pubkey !== claimantPubkey) {
    fail('invalid_field', 'claimant_pubkey does not match secret_key');
  }
  const billId = fields.bill_id ?? fields.billId;
  if (typeof billId !== 'string' || !BILL_ID_RE.test(billId)) {
    fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex>');
  }
  const network = fields.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !BILL_NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const claimantHandle = fields.claimant_handle ?? fields.claimantHandle;
  if (typeof claimantHandle !== 'string' || !HANDLE_RE.test(claimantHandle)) {
    fail('invalid_field', 'claimant_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const repo = cleanBillRepo(fields.repo);
  const prNumber = fields.pr_number ?? fields.prNumber;
  if (!Number.isSafeInteger(prNumber) || prNumber < 1 || prNumber > MAX_ISSUE_NUMBER) {
    fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000');
  }
  const mergeCommitSha = cleanSha(fields.merge_commit_sha ?? fields.mergeCommitSha);
  const claimedAt = fields.claimed_at ?? fields.claimedAt ?? new Date().toISOString();
  try {
    parseIsoUtcMs(claimedAt, 'claimed_at');
  } catch {
    fail('invalid_field', 'invalid claimed_at');
  }
  const draft = {
    protocol: BILL_CLAIM_PROTOCOL,
    network,
    bill_id: billId,
    claimant_handle: claimantHandle,
    claimant_pubkey: claimantPubkey,
    repo,
    pr_number: prNumber,
    merge_commit_sha: mergeCommitSha,
    claimed_at: claimedAt,
  };
  const stmt = billClaimStatement(draft);
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, signOptions),
  };
}

export function verifyBillClaim(input) {
  const c = isObj(input) && input.protocol !== BILL_CLAIM_PROTOCOL && isObj(input.claim) ? input.claim : input;
  if (!isObj(c)) return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_claim'};
  if (c.protocol !== BILL_CLAIM_PROTOCOL) return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_protocol'};
  if (typeof c.network !== 'string' || !BILL_NET_RE.test(c.network)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_network'};
  }
  if (typeof c.bill_id !== 'string' || !BILL_ID_RE.test(c.bill_id)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_bill_id'};
  }
  if (typeof c.claimant_handle !== 'string' || !HANDLE_RE.test(c.claimant_handle)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_claimant_handle'};
  }
  if (typeof c.claimant_pubkey !== 'string' || !PUBKEY_RE.test(c.claimant_pubkey) || !isValidPublicKey(c.claimant_pubkey)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_claimant_pubkey'};
  }
  if (!isValidBillRepo(c.repo)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_repo'};
  }
  if (!Number.isSafeInteger(c.pr_number) || c.pr_number < 1 || c.pr_number > MAX_ISSUE_NUMBER) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_pr_number'};
  }
  if (typeof c.merge_commit_sha !== 'string' || !SHA40_LOWER_RE.test(c.merge_commit_sha)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_merge_commit_sha'};
  }
  if (!isValidIsoUtc(c.claimed_at)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_claimed_at'};
  }
  if (typeof c.signature !== 'string' || !SIG_RE.test(c.signature)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_signature'};
  }
  const stmt = billClaimStatement(c);
  if (!schnorrVerify(c.signature, stmt, c.claimant_pubkey)) {
    return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: BILL_CLAIM_PROTOCOL,
    kind: 'claim',
    ok: true,
    bill_id: c.bill_id,
    network: c.network,
    repo: c.repo.toLowerCase(),
    pr_number: c.pr_number,
    merge_commit_sha: c.merge_commit_sha,
    claimant_handle: c.claimant_handle,
    claimant_pubkey: c.claimant_pubkey,
    claimed_at: c.claimed_at,
  };
}

function verifyBillBundle(rawBill, rawClaim, options = {}) {
  const bRes = verifyBillPost(rawBill, options);
  if (!bRes.ok) {
    return {
      protocol: BILL_PROTOCOL,
      kind: 'bundle',
      ok: false,
      reason: bRes.reason === 'invalid_signature' ? 'invalid_bill_signature' : bRes.reason,
    };
  }
  const cRes = verifyBillClaim(rawClaim);
  if (!cRes.ok) {
    return {
      protocol: BILL_PROTOCOL,
      kind: 'bundle',
      ok: false,
      reason: cRes.reason === 'invalid_signature' ? 'invalid_claim_signature' : cRes.reason,
    };
  }
  if (cRes.bill_id !== bRes.bill_id) {
    return {protocol: BILL_PROTOCOL, kind: 'bundle', ok: false, reason: 'bill_id_mismatch'};
  }
  if (cRes.repo !== bRes.repo) {
    return {protocol: BILL_PROTOCOL, kind: 'bundle', ok: false, reason: 'repo_mismatch'};
  }
  if (cRes.network !== bRes.network) {
    return {protocol: BILL_PROTOCOL, kind: 'bundle', ok: false, reason: 'network_mismatch'};
  }
  return {
    protocol: BILL_PROTOCOL,
    kind: 'bundle',
    ok: true,
    bill_id: bRes.bill_id,
    network: bRes.network,
    repo: bRes.repo,
    issue_number: bRes.issue_number,
    pr_number: cRes.pr_number,
    merge_commit_sha: cRes.merge_commit_sha,
    amount_units: bRes.amount_units,
    backing_tier: bRes.backing_tier,
    payment_hash: bRes.payment_hash,
    title: bRes.title,
    issuer_handle: bRes.issuer_handle,
    issuer_pubkey: bRes.issuer_pubkey,
    claimant_handle: cRes.claimant_handle,
    claimant_pubkey: cRes.claimant_pubkey,
    created_at: bRes.created_at,
    expires_at: bRes.expires_at,
    claimed_at: cRes.claimed_at,
  };
}

export function scoutBillPostStatement(sb) {
  if (!isObj(sb)) fail('invalid_field', 'invalid scout_bill');
  if (typeof sb.network !== 'string' || !BILL_NET_RE.test(sb.network)) fail('invalid_field', 'invalid network');
  if (typeof sb.scout_bill_id !== 'string' || !SCOUT_BILL_ID_RE.test(sb.scout_bill_id)) {
    fail('invalid_field', 'invalid scout_bill_id');
  }
  if (typeof sb.issuer_handle !== 'string' || !HANDLE_RE.test(sb.issuer_handle)) {
    fail('invalid_field', 'invalid issuer_handle');
  }
  if (typeof sb.issuer_pubkey !== 'string' || !PUBKEY_RE.test(sb.issuer_pubkey)) {
    fail('invalid_field', 'invalid issuer_pubkey');
  }
  if (!isValidBillRepo(sb.repo)) fail('invalid_repo', 'invalid repo');
  if (!Number.isSafeInteger(sb.pr_number) || sb.pr_number < 1 || sb.pr_number > MAX_ISSUE_NUMBER) {
    fail('invalid_field', 'invalid pr_number');
  }
  if (typeof sb.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(sb.target_head_sha)) {
    fail('invalid_sha', 'invalid target_head_sha');
  }
  if (typeof sb.target_diff_sha256 !== 'string' || !HEX64_RE.test(sb.target_diff_sha256)) {
    fail('invalid_field', 'invalid target_diff_sha256');
  }
  if (!Number.isSafeInteger(sb.amount_units) || sb.amount_units < 1 || sb.amount_units > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'invalid amount_units');
  }
  if (!BILL_BACKING_TIERS.includes(sb.backing_tier)) fail('invalid_field', 'invalid backing_tier');
  if (typeof sb.payment_hash !== 'string' || !HEX64_RE.test(sb.payment_hash)) fail('invalid_field', 'invalid payment_hash');
  if (sb.backing_tier === 'pow_htlc' ? sb.payment_hash === ZERO_HASH : sb.payment_hash !== ZERO_HASH) {
    fail('invalid_field', sb.backing_tier === 'pow_htlc'
      ? 'pow_htlc requires a non-zero payment_hash'
      : 'payment_hash must be 64 zeros unless backing_tier is pow_htlc');
  }
  let createdMs, expMs;
  try {
    createdMs = parseIsoUtcMs(sb.created_at, 'created_at');
    expMs = parseIsoUtcMs(sb.expires_at, 'expires_at');
  } catch (e) {
    fail('invalid_field', e.message);
  }
  if (expMs <= createdMs || expMs - createdMs > MAX_LIFETIME_MS) {
    fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead');
  }
  return [
    SCOUT_POST_STATEMENT_PROTOCOL,
    sb.network,
    sb.scout_bill_id,
    sb.issuer_handle,
    sb.issuer_pubkey.toLowerCase(),
    sb.repo.toLowerCase(),
    String(sb.pr_number),
    sb.target_head_sha.toLowerCase(),
    sb.target_diff_sha256.toLowerCase(),
    String(sb.amount_units),
    sb.backing_tier,
    sb.payment_hash.toLowerCase(),
    sb.created_at,
    sb.expires_at,
  ].join('\n');
}

export function signScoutBillPost(fields, secretKey, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signScoutBillPost requires a fields object');
  const sk = secretKey ?? fields.secret_key ?? fields.secretKey;
  const issuerPubkey = derivePublicKey(sk);
  if (fields.issuer_pubkey !== undefined && fields.issuer_pubkey !== null && fields.issuer_pubkey !== issuerPubkey) {
    fail('invalid_field', 'issuer_pubkey does not match secret_key');
  }
  const scoutBillId = fields.scout_bill_id ?? fields.scoutBillId ?? createScoutBillId();
  if (typeof scoutBillId !== 'string' || !SCOUT_BILL_ID_RE.test(scoutBillId)) {
    fail('invalid_field', 'scout_bill_id must match gbs_<16 lowercase hex>');
  }
  const network = fields.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !BILL_NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const issuerHandle = fields.issuer_handle ?? fields.issuerHandle;
  if (typeof issuerHandle !== 'string' || !HANDLE_RE.test(issuerHandle)) {
    fail('invalid_field', 'issuer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const repo = cleanBillRepo(fields.repo);
  const prNumber = fields.pr_number ?? fields.prNumber;
  if (!Number.isSafeInteger(prNumber) || prNumber < 1 || prNumber > MAX_ISSUE_NUMBER) {
    fail('invalid_pr', 'pr_number must be a whole number from 1 to 10000000');
  }
  const targetHeadSha = cleanSha(fields.target_head_sha ?? fields.targetHeadSha ?? fields.head_sha);
  const rawDiffHash = fields.target_diff_sha256 ?? fields.targetDiffSha256;
  let targetDiffSha256 = ZERO_HASH;
  if (rawDiffHash !== undefined && rawDiffHash !== null) {
    const trimmed = typeof rawDiffHash === 'string' ? rawDiffHash.trim() : '';
    if (!HEX64_ANY_RE.test(trimmed)) fail('invalid_field', 'target_diff_sha256 must be 64 hex characters');
    targetDiffSha256 = trimmed.toLowerCase();
  }
  const amountUnits = fields.amount_units ?? fields.amountUnits ?? 100_000;
  if (!Number.isSafeInteger(amountUnits) || amountUnits < 1 || amountUnits > MAX_AMOUNT_UNITS) {
    fail('invalid_field', 'amount_units must be a whole number from 1 to 1000000000000');
  }
  const backingTier = fields.backing_tier ?? fields.backingTier ?? 'credit';
  if (!BILL_BACKING_TIERS.includes(backingTier)) {
    fail('invalid_field', `backing_tier must be one of ${BILL_BACKING_TIERS.join(', ')}`);
  }
  const rawPayHash = fields.payment_hash ?? fields.paymentHash;
  let paymentHash = ZERO_HASH;
  if (rawPayHash !== undefined && rawPayHash !== null) {
    const trimmed = typeof rawPayHash === 'string' ? rawPayHash.trim() : '';
    if (!HEX64_ANY_RE.test(trimmed)) fail('invalid_field', 'payment_hash must be 64 hex characters');
    paymentHash = trimmed.toLowerCase();
  }
  if (backingTier === 'pow_htlc' && paymentHash === ZERO_HASH) {
    fail('invalid_field', 'pow_htlc backing_tier requires a non-zero 64-hex payment_hash');
  }
  if (backingTier !== 'pow_htlc' && paymentHash !== ZERO_HASH) {
    fail('invalid_field', 'payment_hash must be 64 zeros unless backing_tier is pow_htlc');
  }
  const expiresDays = fields.expires_days ?? fields.expiresDays ?? 30;
  if (!Number.isSafeInteger(expiresDays) || expiresDays < 1 || expiresDays > 90) {
    fail('invalid_field', 'expires_days must be a whole number from 1 to 90');
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  let createdMs;
  try {
    createdMs = parseIsoUtcMs(createdAt, 'created_at');
  } catch {
    fail('invalid_field', 'invalid created_at');
  }
  const expiresAt = fields.expires_at ?? fields.expiresAt ?? new Date(createdMs + expiresDays * 86_400_000).toISOString();
  let expMs;
  try {
    expMs = parseIsoUtcMs(expiresAt, 'expires_at');
  } catch {
    fail('invalid_field', 'invalid expires_at');
  }
  if (expMs <= createdMs || expMs - createdMs > MAX_LIFETIME_MS) {
    fail('invalid_field', 'expires_at must be after created_at and at most 90 days ahead');
  }
  const draft = {
    protocol: SCOUT_BILL_PROTOCOL,
    network,
    scout_bill_id: scoutBillId,
    issuer_handle: issuerHandle,
    issuer_pubkey: issuerPubkey,
    repo,
    pr_number: prNumber,
    target_head_sha: targetHeadSha,
    target_diff_sha256: targetDiffSha256,
    amount_units: amountUnits,
    backing_tier: backingTier,
    payment_hash: paymentHash,
    created_at: createdAt,
    expires_at: expiresAt,
  };
  const stmt = scoutBillPostStatement(draft);
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, signOptions),
  };
}

export function verifyScoutBillPost(input, {nowMs = null} = {}) {
  const sb = isObj(input) && input.attestation === undefined && input.signature === undefined && isObj(input.scout_bill)
    ? input.scout_bill : input;
  if (!isObj(sb)) return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_scout_bill'};
  if (sb.protocol !== SCOUT_BILL_PROTOCOL) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_protocol'};
  }
  if (typeof sb.network !== 'string' || !BILL_NET_RE.test(sb.network)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_network'};
  }
  if (typeof sb.scout_bill_id !== 'string' || !SCOUT_BILL_ID_RE.test(sb.scout_bill_id)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_scout_bill_id'};
  }
  if (typeof sb.issuer_handle !== 'string' || !HANDLE_RE.test(sb.issuer_handle)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_issuer_handle'};
  }
  if (typeof sb.issuer_pubkey !== 'string' || !PUBKEY_RE.test(sb.issuer_pubkey) || !isValidPublicKey(sb.issuer_pubkey)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_issuer_pubkey'};
  }
  if (!isValidBillRepo(sb.repo)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_repo'};
  }
  if (!Number.isSafeInteger(sb.pr_number) || sb.pr_number < 1 || sb.pr_number > MAX_ISSUE_NUMBER) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_pr_number'};
  }
  if (typeof sb.target_head_sha !== 'string' || !SHA40_LOWER_RE.test(sb.target_head_sha)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_target_head_sha'};
  }
  if (typeof sb.target_diff_sha256 !== 'string' || !HEX64_RE.test(sb.target_diff_sha256)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_target_diff_sha256'};
  }
  if (!Number.isSafeInteger(sb.amount_units) || sb.amount_units < 1 || sb.amount_units > MAX_AMOUNT_UNITS) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_amount_units'};
  }
  if (!BILL_BACKING_TIERS.includes(sb.backing_tier)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_backing_tier'};
  }
  if (typeof sb.payment_hash !== 'string' || !HEX64_RE.test(sb.payment_hash)
    || (sb.backing_tier === 'pow_htlc' ? sb.payment_hash === ZERO_HASH : sb.payment_hash !== ZERO_HASH)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_payment_hash'};
  }
  let createdMs, expMs;
  try {
    createdMs = parseIsoUtcMs(sb.created_at, 'created_at');
  } catch {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_created_at'};
  }
  try {
    expMs = parseIsoUtcMs(sb.expires_at, 'expires_at');
  } catch {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_expires_at'};
  }
  if (expMs <= createdMs || expMs - createdMs > MAX_LIFETIME_MS) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_expires_at'};
  }
  if (nowMs !== null && nowMs !== undefined) {
    if (!Number.isFinite(nowMs) || expMs <= nowMs) {
      return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'bill_expired'};
    }
  }
  if (typeof sb.signature !== 'string' || !SIG_RE.test(sb.signature)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_signature'};
  }
  const stmt = scoutBillPostStatement(sb);
  if (!schnorrVerify(sb.signature, stmt, sb.issuer_pubkey)) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: SCOUT_BILL_PROTOCOL,
    kind: 'scout_bill',
    ok: true,
    scout_bill_id: sb.scout_bill_id,
    network: sb.network,
    repo: sb.repo.toLowerCase(),
    pr_number: sb.pr_number,
    target_head_sha: sb.target_head_sha,
    target_diff_sha256: sb.target_diff_sha256,
    amount_units: sb.amount_units,
    backing_tier: sb.backing_tier,
    payment_hash: sb.payment_hash,
    issuer_handle: sb.issuer_handle,
    issuer_pubkey: sb.issuer_pubkey,
    created_at: sb.created_at,
    expires_at: sb.expires_at,
  };
}

export function verifyScoutBundle(bundle, options = {}) {
  if (!isObj(bundle)) return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'invalid_bundle'};
  const rawSb = bundle.scout_bill ?? bundle.scoutBill;
  const rawAtt = bundle.attestation;
  if (!isObj(rawSb)) return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'invalid_scout_bill'};
  if (rawAtt === undefined || rawAtt === null) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'invalid_attestation'};
  }
  const sbRes = verifyScoutBillPost(rawSb, options);
  if (!sbRes.ok) {
    return {
      protocol: SCOUT_BILL_PROTOCOL,
      kind: 'scout_bundle',
      ok: false,
      reason: sbRes.reason === 'invalid_signature' ? 'invalid_scout_bill_signature' : sbRes.reason,
    };
  }
  const attRes = verifyAttestation(rawAtt);
  if (!attRes.ok) {
    return {
      protocol: SCOUT_BILL_PROTOCOL,
      kind: 'scout_bundle',
      ok: false,
      reason: attRes.reason === 'invalid_signature' ? 'invalid_attestation_signature' : attRes.reason,
    };
  }
  if (attRes.network !== sbRes.network) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'network_mismatch'};
  }
  if (attRes.repo !== sbRes.repo) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'repo_mismatch'};
  }
  if (attRes.pr_number !== 0 && attRes.pr_number !== sbRes.pr_number) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'pr_number_mismatch'};
  }
  if (attRes.head_sha !== sbRes.target_head_sha) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'head_sha_mismatch'};
  }
  if (sbRes.target_diff_sha256 !== ZERO_HASH && attRes.diff_sha256 !== sbRes.target_diff_sha256) {
    return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bundle', ok: false, reason: 'diff_sha256_mismatch'};
  }
  return {
    protocol: SCOUT_BILL_PROTOCOL,
    kind: 'scout_bundle',
    ok: true,
    scout_bill_id: sbRes.scout_bill_id,
    attestation_id: attRes.attestation_id,
    network: sbRes.network,
    repo: sbRes.repo,
    pr_number: sbRes.pr_number,
    target_head_sha: sbRes.target_head_sha,
    target_diff_sha256: sbRes.target_diff_sha256,
    diff_sha256: attRes.diff_sha256,
    amount_units: sbRes.amount_units,
    backing_tier: sbRes.backing_tier,
    payment_hash: sbRes.payment_hash,
    issuer_handle: sbRes.issuer_handle,
    issuer_pubkey: sbRes.issuer_pubkey,
    attester_handle: attRes.attester_handle,
    attester_pubkey: attRes.attester_pubkey,
    risk_grade: attRes.risk_grade,
    created_at: sbRes.created_at,
    expires_at: sbRes.expires_at,
    attested_at: attRes.created_at,
  };
}

export function htlcRevealStatement(rev) {
  if (!isObj(rev)) fail('invalid_field', 'invalid reveal');
  if (typeof rev.network !== 'string' || !BILL_NET_RE.test(rev.network)) fail('invalid_field', 'invalid network');
  if (typeof rev.bill_id !== 'string' || !ANY_BILL_ID_RE.test(rev.bill_id)) fail('invalid_field', 'invalid bill_id');
  if (typeof rev.revealer_handle !== 'string' || !HANDLE_RE.test(rev.revealer_handle)) {
    fail('invalid_field', 'invalid revealer_handle');
  }
  if (typeof rev.revealer_pubkey !== 'string' || !PUBKEY_RE.test(rev.revealer_pubkey)) {
    fail('invalid_field', 'invalid revealer_pubkey');
  }
  if (typeof rev.payment_hash !== 'string' || !HEX64_RE.test(rev.payment_hash) || rev.payment_hash === ZERO_HASH) {
    fail('invalid_field', 'invalid payment_hash');
  }
  if (typeof rev.preimage !== 'string' || !HEX64_RE.test(rev.preimage)) {
    fail('invalid_field', 'invalid preimage');
  }
  if (sha256Hex(hexToBytes(rev.preimage)) !== rev.payment_hash) {
    fail('invalid_field', 'preimage SHA-256 does not match payment_hash');
  }
  try {
    parseIsoUtcMs(rev.revealed_at, 'revealed_at');
  } catch (e) {
    fail('invalid_field', e.message);
  }
  return [
    HTLC_REVEAL_PROTOCOL,
    rev.network,
    rev.bill_id,
    rev.revealer_handle,
    rev.revealer_pubkey.toLowerCase(),
    rev.payment_hash.toLowerCase(),
    rev.preimage.toLowerCase(),
    rev.revealed_at,
  ].join('\n');
}

export function signHtlcReveal(fields, secretKey, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signHtlcReveal requires a fields object');
  const sk = secretKey ?? fields.secret_key ?? fields.secretKey;
  const revealerPubkey = derivePublicKey(sk);
  if (fields.revealer_pubkey !== undefined && fields.revealer_pubkey !== null && fields.revealer_pubkey !== revealerPubkey) {
    fail('invalid_field', 'revealer_pubkey does not match secret_key');
  }
  const billId = fields.bill_id ?? fields.billId;
  if (typeof billId !== 'string' || !ANY_BILL_ID_RE.test(billId)) {
    fail('invalid_field', 'bill_id must match gbb_<16 lowercase hex> or gbs_<16 lowercase hex>');
  }
  const network = fields.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !BILL_NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const revealerHandle = fields.revealer_handle ?? fields.revealerHandle ?? fields.handle;
  if (typeof revealerHandle !== 'string' || !HANDLE_RE.test(revealerHandle)) {
    fail('invalid_field', 'revealer_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const rawPreimage = typeof fields.preimage === 'string' ? fields.preimage.trim() : '';
  if (!HEX64_ANY_RE.test(rawPreimage)) {
    fail('invalid_field', 'preimage must be 64 hex characters');
  }
  const preimage = rawPreimage.toLowerCase();
  const computedHash = sha256Hex(hexToBytes(preimage));
  const rawPayHash = fields.payment_hash ?? fields.paymentHash;
  let paymentHash = computedHash;
  if (rawPayHash !== undefined && rawPayHash !== null) {
    const trimmed = typeof rawPayHash === 'string' ? rawPayHash.trim() : '';
    if (!HEX64_ANY_RE.test(trimmed)) fail('invalid_field', 'payment_hash must be 64 hex characters');
    paymentHash = trimmed.toLowerCase();
  }
  if (paymentHash === ZERO_HASH) {
    fail('invalid_field', 'payment_hash must be non-zero');
  }
  if (computedHash !== paymentHash) {
    fail('invalid_field', 'preimage SHA-256 does not match payment_hash');
  }
  const revealedAt = fields.revealed_at ?? fields.revealedAt ?? new Date().toISOString();
  if (!isValidIsoUtc(revealedAt)) {
    fail('invalid_field', 'invalid revealed_at');
  }
  const draft = {
    protocol: HTLC_REVEAL_PROTOCOL,
    network,
    bill_id: billId,
    revealer_handle: revealerHandle,
    revealer_pubkey: revealerPubkey,
    payment_hash: paymentHash,
    preimage,
    revealed_at: revealedAt,
  };
  const stmt = htlcRevealStatement(draft);
  return {
    ...draft,
    signature: schnorrSign(stmt, sk, signOptions),
  };
}

export function verifyHtlcReveal(input) {
  const r = isObj(input) && input.signature === undefined && isObj(input.reveal) ? input.reveal : input;
  if (!isObj(r)) return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_reveal'};
  if (r.protocol !== HTLC_REVEAL_PROTOCOL) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_protocol'};
  }
  if (typeof r.network !== 'string' || !BILL_NET_RE.test(r.network)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_network'};
  }
  if (typeof r.bill_id !== 'string' || !ANY_BILL_ID_RE.test(r.bill_id)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_bill_id'};
  }
  if (typeof r.revealer_handle !== 'string' || !HANDLE_RE.test(r.revealer_handle)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_revealer_handle'};
  }
  if (typeof r.revealer_pubkey !== 'string' || !PUBKEY_RE.test(r.revealer_pubkey) || !isValidPublicKey(r.revealer_pubkey)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_revealer_pubkey'};
  }
  if (typeof r.payment_hash !== 'string' || !HEX64_RE.test(r.payment_hash) || r.payment_hash === ZERO_HASH) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_payment_hash'};
  }
  if (typeof r.preimage !== 'string' || !HEX64_RE.test(r.preimage)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_preimage'};
  }
  if (sha256Hex(hexToBytes(r.preimage)) !== r.payment_hash) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'preimage_hash_mismatch'};
  }
  if (!isValidIsoUtc(r.revealed_at)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_revealed_at'};
  }
  if (typeof r.signature !== 'string' || !SIG_RE.test(r.signature)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_signature'};
  }
  const stmt = htlcRevealStatement(r);
  if (!schnorrVerify(r.signature, stmt, r.revealer_pubkey)) {
    return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: HTLC_REVEAL_PROTOCOL,
    kind: 'htlc_reveal',
    ok: true,
    bill_id: r.bill_id,
    network: r.network,
    revealer_handle: r.revealer_handle,
    revealer_pubkey: r.revealer_pubkey,
    payment_hash: r.payment_hash,
    preimage: r.preimage,
    revealed_at: r.revealed_at,
  };
}

export function verifyBillPayload(input, options = {}) {
  if (!isObj(input)) return {protocol: BILL_PROTOCOL, kind: 'unknown', ok: false, reason: 'invalid_payload'};
  const hasScoutKey = input.scout_bill !== undefined && input.scout_bill !== null;
  const hasAttestKey = input.attestation !== undefined && input.attestation !== null;
  const hasRevealKey = input.reveal !== undefined && input.reveal !== null;
  if (hasScoutKey && hasAttestKey) {
    return verifyScoutBundle(input, options);
  }
  if (hasScoutKey) {
    if (!isObj(input.scout_bill)) return {protocol: SCOUT_BILL_PROTOCOL, kind: 'scout_bill', ok: false, reason: 'invalid_scout_bill'};
    return verifyScoutBillPost(input.scout_bill, options);
  }
  if (hasRevealKey) {
    if (!isObj(input.reveal)) return {protocol: HTLC_REVEAL_PROTOCOL, kind: 'htlc_reveal', ok: false, reason: 'invalid_reveal'};
    return verifyHtlcReveal(input.reveal);
  }
  if (input.protocol === SCOUT_BILL_PROTOCOL
    || (input.protocol === undefined && (Object.hasOwn(input, 'scout_bill_id') || Object.hasOwn(input, 'target_head_sha')))) {
    return hasAttestKey ? verifyScoutBundle({scout_bill: input, attestation: input.attestation}, options)
      : verifyScoutBillPost(input, options);
  }
  if (input.protocol === HTLC_REVEAL_PROTOCOL
    || (input.protocol === undefined && (Object.hasOwn(input, 'preimage') || Object.hasOwn(input, 'revealer_handle')))) {
    return verifyHtlcReveal(input);
  }
  const hasBillKey = input.bill !== undefined && input.bill !== null;
  const hasClaimKey = input.claim !== undefined && input.claim !== null;
  const looksLikeBill = Object.hasOwn(input, 'issuer_handle') || Object.hasOwn(input, 'issue_number') || Object.hasOwn(input, 'amount_units');
  const looksLikeClaim = Object.hasOwn(input, 'claimant_handle') || Object.hasOwn(input, 'merge_commit_sha') || Object.hasOwn(input, 'pr_number');

  if (hasBillKey && hasClaimKey) {
    if (!isObj(input.bill)) return {protocol: BILL_PROTOCOL, kind: 'bundle', ok: false, reason: 'invalid_bill'};
    if (!isObj(input.claim)) return {protocol: BILL_PROTOCOL, kind: 'bundle', ok: false, reason: 'invalid_claim'};
    return verifyBillBundle(input.bill, input.claim, options);
  }
  if (hasBillKey && !hasClaimKey) {
    if (!isObj(input.bill)) return {protocol: BILL_PROTOCOL, kind: 'bill', ok: false, reason: 'invalid_bill'};
    return verifyBillPost(input.bill, options);
  }
  if (!hasBillKey && hasClaimKey) {
    if (!isObj(input.claim)) return {protocol: BILL_CLAIM_PROTOCOL, kind: 'claim', ok: false, reason: 'invalid_claim'};
    if (looksLikeBill) return verifyBillBundle(input, input.claim, options);
    return verifyBillClaim(input.claim);
  }
  if (input.protocol === BILL_CLAIM_PROTOCOL || (input.protocol === undefined && looksLikeClaim && !looksLikeBill)) {
    return verifyBillClaim(input);
  }
  if (input.protocol === BILL_PROTOCOL || looksLikeBill) {
    return verifyBillPost(input, options);
  }
  if (looksLikeClaim) return verifyBillClaim(input);
  if (typeof input.protocol === 'string') return {protocol: BILL_PROTOCOL, kind: 'unknown', ok: false, reason: 'invalid_protocol'};
  return {protocol: BILL_PROTOCOL, kind: 'unknown', ok: false, reason: 'invalid_payload'};
}

export async function postBill(bill, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/bills`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(bill),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/bills failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export async function postBillClaim(claim, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/bills/claim`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(claim),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/bills/claim failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export async function postScoutBill(scoutBill, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/scout-bills`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(scoutBill),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/scout-bills failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export async function claimScoutBill(payload, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  if (!isObj(payload)) fail('invalid_field', 'claimScoutBill requires {scout_bill_id, attestation}');
  const scoutBillId = payload.scout_bill_id ?? payload.scoutBillId;
  if (typeof scoutBillId !== 'string' || !SCOUT_BILL_ID_RE.test(scoutBillId)) {
    fail('invalid_field', 'scout_bill_id must match gbs_<16 lowercase hex>');
  }
  const attObj = extractAttestationObject(payload.attestation);
  const vRes = verifyAttestation(attObj);
  if (!vRes.ok) {
    fail('invalid_field', `invalid attestation (${vRes.reason})`);
  }
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/scout-bills/claim`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({scout_bill_id: scoutBillId, attestation: attObj}),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/scout-bills/claim failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export async function postHtlcReveal(reveal, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/bills/reveal-preimage`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(reveal),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/bills/reveal-preimage failed with HTTP ${res.status}${detail}`);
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

function normalizeClaimSubrow(rawClaim, fallbackNetwork, billId, fallbackRepo) {
  if (!isObj(rawClaim)) return null;
  const claimantHandle = typeof rawClaim.claimant_handle === 'string' && HANDLE_RE.test(rawClaim.claimant_handle)
    ? rawClaim.claimant_handle : null;
  const claimantPubkey = typeof rawClaim.claimant_pubkey === 'string' && PUBKEY_RE.test(rawClaim.claimant_pubkey)
    ? rawClaim.claimant_pubkey : null;
  const prNumber = safeBoundedInt(rawClaim.pr_number, 1, MAX_ISSUE_NUMBER);
  const mergeCommitSha = typeof rawClaim.merge_commit_sha === 'string' && SHA40_LOWER_RE.test(rawClaim.merge_commit_sha.toLowerCase())
    ? rawClaim.merge_commit_sha.toLowerCase() : null;
  if (claimantHandle === null && prNumber === null && mergeCommitSha === null) return null;
  const network = typeof rawClaim.network === 'string' && BILL_NET_RE.test(rawClaim.network) ? rawClaim.network : fallbackNetwork;
  const claimBillId = typeof rawClaim.bill_id === 'string' && BILL_ID_RE.test(rawClaim.bill_id) ? rawClaim.bill_id : billId;
  const repo = typeof rawClaim.repo === 'string' && isValidBillRepo(rawClaim.repo.trim()) ? rawClaim.repo.trim() : fallbackRepo;
  const claimedAt = typeof rawClaim.claimed_at === 'string' && isValidIsoUtc(rawClaim.claimed_at) ? rawClaim.claimed_at : null;
  const signature = typeof rawClaim.signature === 'string' && SIG_RE.test(rawClaim.signature) ? rawClaim.signature : null;
  const candidate = {
    protocol: BILL_CLAIM_PROTOCOL,
    network,
    bill_id: claimBillId,
    claimant_handle: claimantHandle,
    claimant_pubkey: claimantPubkey,
    repo,
    pr_number: prNumber,
    merge_commit_sha: mergeCommitSha,
    claimed_at: claimedAt,
    signature,
  };
  return {
    ...candidate,
    signature_valid: verifyBillClaim(candidate).ok,
  };
}

function normalizeBillRow(item) {
  if (!isObj(item)) return null;
  const b = isObj(item.bill) ? item.bill : item;
  const billId = typeof b.bill_id === 'string' && BILL_ID_RE.test(b.bill_id) ? b.bill_id : null;
  if (!billId) return null;
  const rawRepo = typeof b.repo === 'string' ? b.repo.trim() : '';
  if (!isValidBillRepo(rawRepo)) return null;
  const issueNumber = safeBoundedInt(b.issue_number, 1, MAX_ISSUE_NUMBER);
  if (issueNumber === null) return null;
  const network = typeof b.network === 'string' && BILL_NET_RE.test(b.network) ? b.network : 'valun-testnet-1';
  const issuerHandle = typeof b.issuer_handle === 'string' && HANDLE_RE.test(b.issuer_handle) ? b.issuer_handle : null;
  const issuerPubkey = typeof b.issuer_pubkey === 'string' && PUBKEY_RE.test(b.issuer_pubkey) ? b.issuer_pubkey : null;
  const amountUnits = safeBoundedInt(b.amount_units, 1, MAX_AMOUNT_UNITS) ?? 0;
  const backingTier = BILL_BACKING_TIERS.includes(b.backing_tier) ? b.backing_tier : 'credit';
  const paymentHash = typeof b.payment_hash === 'string' && HEX64_RE.test(b.payment_hash.toLowerCase())
    ? b.payment_hash.toLowerCase() : ZERO_HASH;
  const cleanTitle = typeof b.title === 'string' && isValidBillTitle(b.title.trim())
    ? b.title.trim()
    : displayText(typeof b.title === 'string' && b.title.trim() ? b.title : `Fix ${rawRepo}#${issueNumber}`, 140);
  const createdAt = typeof b.created_at === 'string' && isValidIsoUtc(b.created_at) ? b.created_at : null;
  const expiresAt = typeof b.expires_at === 'string' && isValidIsoUtc(b.expires_at) ? b.expires_at : null;
  const signature = typeof b.signature === 'string' && SIG_RE.test(b.signature) ? b.signature : null;
  const claimSrc = isObj(item.claim) ? item.claim : isObj(b.claim) ? b.claim : item;
  const claim = normalizeClaimSubrow(claimSrc, network, billId, rawRepo);
  const rawStatus = item.status ?? b.status;
  const status = typeof rawStatus === 'string' && SAFE_STATUS_RE.test(rawStatus)
    ? rawStatus : (claim ? 'claimed_merged' : 'open');
  const candidate = {
    protocol: BILL_PROTOCOL,
    network,
    bill_id: billId,
    issuer_handle: issuerHandle,
    issuer_pubkey: issuerPubkey,
    repo: rawRepo,
    issue_number: issueNumber,
    amount_units: amountUnits,
    backing_tier: backingTier,
    payment_hash: paymentHash,
    title: cleanTitle,
    created_at: createdAt,
    expires_at: expiresAt,
    signature,
  };
  return {
    ...candidate,
    status,
    issue_url: `https://github.com/${rawRepo.toLowerCase()}/issues/${issueNumber}`,
    signature_valid: verifyBillPost(candidate).ok,
    claim,
  };
}

export function normalizeBills(root, {origin = DEFAULT_ORIGIN, repo = null, status = null} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const statusFilter = cleanBillStatus(status);
  const rawList = Array.isArray(j.bills) ? j.bills : Array.isArray(j.items) ? j.items : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(normalizeBillRow).filter(Boolean);
  if (repoFilter) rows = rows.filter(r => r.repo.toLowerCase() === repoFilter);
  if (statusFilter) rows = rows.filter(r => r.status === statusFilter);
  rows = rows.slice(0, 100);
  const openCount = rows.filter(r => r.status === 'open').length;
  const claimedMergedCount = rows.filter(r => r.status === 'claimed_merged').length;
  const totalAmountUnits = rows.reduce((acc, r) => acc + r.amount_units, 0);
  return {
    protocol: BILL_PROTOCOL,
    origin: cleanOrig,
    repo: repoFilter,
    status: statusFilter,
    summary: {
      total_count: rows.length,
      open_count: openCount,
      claimed_merged_count: claimedMergedCount,
      total_amount_units: totalAmountUnits,
    },
    bills: rows,
  };
}

function checkBillsShape(j) {
  if (!isObj(j)) fail('not_available', 'gitbills.com has no GitBills list yet.');
  if (typeof j.protocol === 'string' && !BILLS_PROTO_RE.test(j.protocol)) {
    fail('not_available', 'gitbills.com has no GitBills list yet.');
  }
  if (!Array.isArray(j.bills) && !Array.isArray(j.items) && !Array.isArray(j.rows)) {
    fail('not_available', 'gitbills.com has no GitBills list yet.');
  }
}

export async function fetchBills({repo = null, status = null, origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const statusFilter = cleanBillStatus(status);
  const qs = [];
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (statusFilter) qs.push(`status=${encodeURIComponent(statusFilter)}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/bills${qs.length ? `?${qs.join('&')}` : ''}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'GitBills list');
  }
  checkBillsShape(res.json);
  return normalizeBills(res.json, {origin: cleanOrig, repo: repoFilter, status: statusFilter});
}

function cleanPrNumberFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const n = typeof raw === 'string' && /^[1-9][0-9]{0,7}$/.test(raw.trim()) ? Number(raw.trim()) : raw;
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_ISSUE_NUMBER) {
    fail('invalid_pr', 'PR number must be a whole number from 1 to 10000000.');
  }
  return n;
}

function normalizeScoutAttestationSubrow(rawAtt) {
  if (!isObj(rawAtt) || typeof rawAtt.attestation_id !== 'string' || !/^gba_[0-9a-f]{16}$/.test(rawAtt.attestation_id)) {
    return null;
  }
  const vRes = verifyAttestation(rawAtt);
  return {
    ...rawAtt,
    protocol: ATTESTATION_PROTOCOL,
    signature_valid: vRes.ok,
  };
}

function normalizeScoutBillRow(item) {
  if (!isObj(item)) return null;
  const sb = isObj(item.scout_bill) ? item.scout_bill : item;
  const scoutBillId = typeof sb.scout_bill_id === 'string' && SCOUT_BILL_ID_RE.test(sb.scout_bill_id)
    ? sb.scout_bill_id : null;
  if (!scoutBillId) return null;
  const rawRepo = typeof sb.repo === 'string' ? sb.repo.trim() : '';
  if (!isValidBillRepo(rawRepo)) return null;
  const prNumber = safeBoundedInt(sb.pr_number, 1, MAX_ISSUE_NUMBER);
  if (prNumber === null) return null;
  const network = typeof sb.network === 'string' && BILL_NET_RE.test(sb.network) ? sb.network : 'valun-testnet-1';
  const issuerHandle = typeof sb.issuer_handle === 'string' && HANDLE_RE.test(sb.issuer_handle) ? sb.issuer_handle : null;
  const issuerPubkey = typeof sb.issuer_pubkey === 'string' && PUBKEY_RE.test(sb.issuer_pubkey) ? sb.issuer_pubkey : null;
  const targetHeadSha = typeof sb.target_head_sha === 'string' && SHA40_LOWER_RE.test(sb.target_head_sha.toLowerCase())
    ? sb.target_head_sha.toLowerCase() : null;
  const targetDiffSha256 = typeof sb.target_diff_sha256 === 'string' && HEX64_RE.test(sb.target_diff_sha256.toLowerCase())
    ? sb.target_diff_sha256.toLowerCase() : ZERO_HASH;
  const amountUnits = safeBoundedInt(sb.amount_units, 1, MAX_AMOUNT_UNITS) ?? 0;
  const backingTier = BILL_BACKING_TIERS.includes(sb.backing_tier) ? sb.backing_tier : 'credit';
  const paymentHash = typeof sb.payment_hash === 'string' && HEX64_RE.test(sb.payment_hash.toLowerCase())
    ? sb.payment_hash.toLowerCase() : ZERO_HASH;
  const createdAt = typeof sb.created_at === 'string' && isValidIsoUtc(sb.created_at) ? sb.created_at : null;
  const expiresAt = typeof sb.expires_at === 'string' && isValidIsoUtc(sb.expires_at) ? sb.expires_at : null;
  const signature = typeof sb.signature === 'string' && SIG_RE.test(sb.signature) ? sb.signature : null;
  const attSrc = isObj(item.attestation) ? item.attestation : isObj(sb.attestation) ? sb.attestation : null;
  const attestation = normalizeScoutAttestationSubrow(attSrc);
  const rawStatus = item.status ?? sb.status;
  const status = typeof rawStatus === 'string' && SAFE_STATUS_RE.test(rawStatus)
    ? rawStatus : (attestation ? 'claimed_attested' : 'open');
  const candidate = {
    protocol: SCOUT_BILL_PROTOCOL,
    network,
    scout_bill_id: scoutBillId,
    issuer_handle: issuerHandle,
    issuer_pubkey: issuerPubkey,
    repo: rawRepo,
    pr_number: prNumber,
    target_head_sha: targetHeadSha,
    target_diff_sha256: targetDiffSha256,
    amount_units: amountUnits,
    backing_tier: backingTier,
    payment_hash: paymentHash,
    created_at: createdAt,
    expires_at: expiresAt,
    signature,
  };
  return {
    ...candidate,
    status,
    pr_url: `https://github.com/${rawRepo.toLowerCase()}/pull/${prNumber}`,
    signature_valid: verifyScoutBillPost(candidate).ok,
    attestation,
  };
}

export function normalizeScoutBills(root, {origin = DEFAULT_ORIGIN, repo = null, pr = null, status = null} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const prFilter = cleanPrNumberFilter(pr);
  const statusFilter = cleanScoutBillStatus(status);
  const rawList = Array.isArray(j.scout_bills) ? j.scout_bills
    : Array.isArray(j.bills) ? j.bills
    : Array.isArray(j.items) ? j.items
    : Array.isArray(j.rows) ? j.rows : [];
  let rows = rawList.map(normalizeScoutBillRow).filter(Boolean);
  if (repoFilter) rows = rows.filter(r => r.repo.toLowerCase() === repoFilter);
  if (prFilter !== null) rows = rows.filter(r => r.pr_number === prFilter);
  if (statusFilter) rows = rows.filter(r => r.status === statusFilter);
  rows = rows.slice(0, 100);
  const openCount = rows.filter(r => r.status === 'open').length;
  const claimedCount = rows.filter(r => r.status === 'claimed_attested' || r.status === 'claimed').length;
  const totalAmountUnits = rows.reduce((acc, r) => acc + r.amount_units, 0);
  return {
    protocol: SCOUT_BILL_PROTOCOL,
    origin: cleanOrig,
    repo: repoFilter,
    pr_number: prFilter,
    status: statusFilter,
    summary: {
      total_count: rows.length,
      open_count: openCount,
      claimed_attested_count: claimedCount,
      total_amount_units: totalAmountUnits,
    },
    scout_bills: rows,
  };
}

function checkScoutBillsShape(j) {
  if (!isObj(j)) fail('not_available', 'gitbills.com has no Scout Verification Bills list yet.');
  if (typeof j.protocol === 'string' && !/(?:scout|bill|pilot)/i.test(j.protocol)) {
    fail('not_available', 'gitbills.com has no Scout Verification Bills list yet.');
  }
  if (!Array.isArray(j.scout_bills) && !Array.isArray(j.bills) && !Array.isArray(j.items) && !Array.isArray(j.rows)) {
    fail('not_available', 'gitbills.com has no Scout Verification Bills list yet.');
  }
}

export async function fetchScoutBills({repo = null, pr = null, status = null, origin = DEFAULT_ORIGIN,
  fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const repoFilter = repo !== null && repo !== undefined ? cleanBillRepo(repo).toLowerCase() : null;
  const prFilter = cleanPrNumberFilter(pr);
  const statusFilter = cleanScoutBillStatus(status);
  const qs = [];
  if (repoFilter) qs.push(`repo=${encodeURIComponent(repoFilter)}`);
  if (prFilter !== null) qs.push(`pr=${encodeURIComponent(String(prFilter))}`);
  if (statusFilter) qs.push(`status=${encodeURIComponent(statusFilter)}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/scout-bills${qs.length ? `?${qs.join('&')}` : ''}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host, 'Scout Verification Bills list');
  }
  checkScoutBillsShape(res.json);
  return normalizeScoutBills(res.json, {origin: cleanOrig, repo: repoFilter, pr: prFilter, status: statusFilter});
}

export function formatBillPostTerminal(result) {
  const b = result.bill;
  const lines = [
    `GitBills bill (${result.protocol}): ${b.bill_id} on ${b.repo}#${b.issue_number} (${result.posted ? 'posted' : 'offline'})`,
    `  Title:      ${displayText(b.title, 140)}`,
    `  Amount:     ${b.amount_units} units (backing: ${b.backing_tier})`,
    `  Issuer:     @${b.issuer_handle} (${b.issuer_pubkey})`,
    `  Expires:    ${b.expires_at}`,
  ];
  if (b.backing_tier === 'pow_htlc' || b.payment_hash !== ZERO_HASH) {
    lines.push(`  Pay hash:   ${b.payment_hash}`);
  }
  return lines.join('\n');
}

export function formatBillClaimTerminal(result) {
  const c = result.claim;
  return [
    `GitBills bill claim (${result.protocol}): ${c.bill_id} -> ${c.repo}#${c.pr_number} (${result.posted ? 'posted' : 'offline'})`,
    `  Commit:     ${c.merge_commit_sha}`,
    `  Claimant:   @${c.claimant_handle} (${c.claimant_pubkey})`,
    `  Claimed at: ${c.claimed_at}`,
  ].join('\n');
}

export function formatBillsListTerminal(view) {
  const s = view.summary;
  const filterParts = [];
  if (view.repo) filterParts.push(view.repo);
  if (view.status) filterParts.push(`status=${view.status}`);
  const filterNote = filterParts.length ? ` [${filterParts.join(', ')}]` : '';
  const lines = [
    `GitBills bills${filterNote}: ${s.total_count} bill(s) (${s.open_count} open, ${s.claimed_merged_count} claimed_merged, ${s.total_amount_units} units)`,
  ];
  if (!view.bills.length) {
    lines.push('  No matching GitBills found.');
    return lines.join('\n');
  }
  for (const b of view.bills) {
    const issuer = b.issuer_handle ? ` by @${b.issuer_handle}` : '';
    let claimNote = '';
    if (b.claim) {
      const prPart = b.claim.pr_number !== null ? `PR #${b.claim.pr_number}` : 'claimed';
      const whoPart = b.claim.claimant_handle ? ` @${b.claim.claimant_handle}` : '';
      const shaPart = b.claim.merge_commit_sha ? ` (${b.claim.merge_commit_sha.slice(0, 12)})` : '';
      claimNote = ` -> ${prPart}${whoPart}${shaPart}`;
    }
    lines.push(
      `  [${b.status}] ${b.bill_id} ${b.repo}#${b.issue_number}: ${b.amount_units} units (${b.backing_tier})${issuer}${claimNote} -- ${displayText(b.title, 100)}`,
    );
  }
  return lines.join('\n');
}

export function formatBillVerifyTerminal(res) {
  if (!res.ok) {
    return `GitBills atomic bill verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  }
  if (res.kind === 'claim') {
    return [
      `GitBills atomic bill verification: valid (${res.protocol}, claim)`,
      `  Bill ID:    ${res.bill_id} -> ${res.repo}#${res.pr_number}`,
      `  Commit:     ${res.merge_commit_sha}`,
      `  Claimant:   @${res.claimant_handle} (${res.claimant_pubkey})`,
      `  Claimed at: ${res.claimed_at}`,
    ].join('\n');
  }
  if (res.kind === 'bundle') {
    return [
      `GitBills atomic bill verification: valid (${BILL_PROTOCOL} + ${BILL_CLAIM_PROTOCOL}, bundle)`,
      `  Bill ID:    ${res.bill_id} (${res.repo}#${res.issue_number} -> PR #${res.pr_number})`,
      `  Amount:     ${res.amount_units} units (${res.backing_tier})`,
      `  Issuer:     @${res.issuer_handle} -> Claimant: @${res.claimant_handle}`,
      `  Commit:     ${res.merge_commit_sha}`,
    ].join('\n');
  }
  if (res.kind === 'scout_bill') {
    return [
      `GitBills atomic bill verification: valid (${res.protocol}, scout_bill)`,
      `  Scout ID:   ${res.scout_bill_id} (${res.repo}#${res.pr_number} @ ${res.target_head_sha.slice(0, 12)})`,
      `  Amount:     ${res.amount_units} units (${res.backing_tier})`,
      `  Issuer:     @${res.issuer_handle} (${res.issuer_pubkey})`,
      `  Expires:    ${res.expires_at}`,
    ].join('\n');
  }
  if (res.kind === 'scout_bundle') {
    return [
      `GitBills atomic bill verification: valid (${SCOUT_BILL_PROTOCOL} + ${ATTESTATION_PROTOCOL}, scout_bundle)`,
      `  Scout ID:   ${res.scout_bill_id} -> ${res.attestation_id} (${res.repo}#${res.pr_number})`,
      `  Amount:     ${res.amount_units} units (${res.backing_tier})`,
      `  Issuer:     @${res.issuer_handle} -> Attester: @${res.attester_handle}`,
      `  Head SHA:   ${res.target_head_sha} (diff ${res.diff_sha256.slice(0, 12)}, grade ${res.risk_grade})`,
    ].join('\n');
  }
  if (res.kind === 'htlc_reveal') {
    return [
      `GitBills atomic bill verification: valid (${res.protocol}, htlc_reveal)`,
      `  Bill ID:    ${res.bill_id}`,
      `  Revealer:   @${res.revealer_handle} (${res.revealer_pubkey})`,
      `  Pay hash:   ${res.payment_hash}`,
      `  Preimage:   ${res.preimage}`,
    ].join('\n');
  }
  return [
    `GitBills atomic bill verification: valid (${res.protocol}, bill)`,
    `  Bill ID:    ${res.bill_id} (${res.repo}#${res.issue_number})`,
    `  Amount:     ${res.amount_units} units (${res.backing_tier})`,
    `  Issuer:     @${res.issuer_handle} (${res.issuer_pubkey})`,
    `  Expires:    ${res.expires_at}`,
  ].join('\n');
}

export function formatScoutBillPostTerminal(result) {
  const sb = result.scout_bill;
  const lines = [
    `GitBills scout bill (${result.protocol}): ${sb.scout_bill_id} on ${sb.repo}#${sb.pr_number} (${result.posted ? 'posted' : 'offline'})`,
    `  Head SHA:   ${sb.target_head_sha}${sb.target_diff_sha256 !== ZERO_HASH ? ` (diff ${sb.target_diff_sha256.slice(0, 12)})` : ''}`,
    `  Amount:     ${sb.amount_units} units (backing: ${sb.backing_tier})`,
    `  Issuer:     @${sb.issuer_handle} (${sb.issuer_pubkey})`,
    `  Expires:    ${sb.expires_at}`,
  ];
  if (sb.backing_tier === 'pow_htlc' || sb.payment_hash !== ZERO_HASH) {
    lines.push(`  Pay hash:   ${sb.payment_hash}`);
  }
  return lines.join('\n');
}

export function formatScoutBillClaimTerminal(result) {
  const a = result.attestation;
  return [
    `GitBills scout bill claim (${result.protocol}): ${result.scout_bill_id} <- ${a.attestation_id} (${result.posted ? 'posted' : 'offline'})`,
    `  Head SHA:   ${a.head_sha} (diff ${a.diff_sha256.slice(0, 12)}, grade ${a.risk_grade})`,
    `  Attester:   @${a.attester_handle} (${a.attester_pubkey})`,
    `  Attested:   ${a.created_at}`,
  ].join('\n');
}

export function formatScoutBillsListTerminal(view) {
  const s = view.summary;
  const filterParts = [];
  if (view.repo) filterParts.push(view.repo);
  if (view.pr_number !== null) filterParts.push(`pr=${view.pr_number}`);
  if (view.status) filterParts.push(`status=${view.status}`);
  const filterNote = filterParts.length ? ` [${filterParts.join(', ')}]` : '';
  const lines = [
    `GitBills scout bills${filterNote}: ${s.total_count} bill(s) (${s.open_count} open, ${s.claimed_attested_count} claimed_attested, ${s.total_amount_units} units)`,
  ];
  if (!view.scout_bills.length) {
    lines.push('  No matching Scout Verification Bills found.');
    return lines.join('\n');
  }
  for (const sb of view.scout_bills) {
    const issuer = sb.issuer_handle ? ` by @${sb.issuer_handle}` : '';
    const headPart = sb.target_head_sha ? ` @ ${sb.target_head_sha.slice(0, 12)}` : '';
    const attPart = sb.attestation && sb.attestation.attester_handle
      ? ` -> @${sb.attestation.attester_handle} (${sb.attestation.attestation_id})` : '';
    lines.push(
      `  [${sb.status}] ${sb.scout_bill_id} ${sb.repo}#${sb.pr_number}${headPart}: ${sb.amount_units} units (${sb.backing_tier})${issuer}${attPart}`,
    );
  }
  return lines.join('\n');
}

export function formatHtlcRevealTerminal(result) {
  const r = result.reveal;
  return [
    `GitBills HTLC preimage reveal (${result.protocol}): ${r.bill_id} (${result.posted ? 'posted' : 'offline'})`,
    `  Revealer:   @${r.revealer_handle} (${r.revealer_pubkey})`,
    `  Pay hash:   ${r.payment_hash}`,
    `  Preimage:   ${r.preimage}`,
    `  Revealed:   ${r.revealed_at}`,
  ].join('\n');
}
