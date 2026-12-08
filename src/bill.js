// Atomic issue-to-merge signed GitBills (gitbills-bill/1, gitbills-bill-post/1, gitbills-bill-claim/1):
// offline secp256k1 Basis Schnorr signing, claim signing, bundle verification, and live list queries.
// Python twin: python/gitbills/bill.py.
import {randomBytes} from 'node:crypto';
import {ZERO_HASH} from './endorse.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {displayText, fail} from './text.js';
import {cleanSha} from './vouch.js';

export const BILL_PROTOCOL = 'gitbills-bill/1';
export const BILL_POST_STATEMENT_PROTOCOL = 'gitbills-bill-post/1';
export const BILL_CLAIM_PROTOCOL = 'gitbills-bill-claim/1';
export const BILL_BACKING_TIERS = Object.freeze(['credit', 'portable_cover', 'pow_htlc']);
export const BILL_STATUSES = Object.freeze(['open', 'claimed_merged']);
export const BILL_ID_RE = /^gbb_[0-9a-f]{16}$/;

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

export function verifyBillPayload(input, options = {}) {
  if (!isObj(input)) return {protocol: BILL_PROTOCOL, kind: 'unknown', ok: false, reason: 'invalid_payload'};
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
  return [
    `GitBills atomic bill verification: valid (${res.protocol}, bill)`,
    `  Bill ID:    ${res.bill_id} (${res.repo}#${res.issue_number})`,
    `  Amount:     ${res.amount_units} units (${res.backing_tier})`,
    `  Issuer:     @${res.issuer_handle} (${res.issuer_pubkey})`,
    `  Expires:    ${res.expires_at}`,
  ].join('\n');
}
