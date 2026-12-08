// Cryptographic Bill-of-Exchange endorsement engine (valun-endorse/1), byte-identical with valun-open and gitbills.com.
// Python twin: python/gitbills/endorse.py.
import {randomBytes} from 'node:crypto';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {displayText, fail, sha256Hex} from './text.js';

export const ENDORSE_PROTOCOL = 'valun-endorse/1';
export const ENDORSE_PURPOSES = Object.freeze(['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute']);
export const ENDORSE_ID_RE = /^vend_[0-9a-f]{16}$/;
export const ZERO_HASH = '0'.repeat(64);

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const REF_RE = /^[A-Za-z0-9_./#:-]{2,120}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const MAX_LIFETIME_MS = 90 * 86_400_000;
const MAX_EPOCH_SECONDS = 8_640_000_000_000;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);

function checkText(value, name = 'field') {
  if (typeof value !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(value)) throw new Error(`invalid ${name}`);
  return value;
}

function checkInt(value, name = 'amount', min = 0) {
  if (!Number.isSafeInteger(value) || value < min) throw new Error(`invalid ${name}`);
  return value;
}

function checkHex(value, bytes = 32) {
  if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) throw new Error('invalid hex');
  return value;
}

export function parseExpiryMs(value) {
  if (typeof value === 'number') {
    const secs = checkInt(value, 'expires_at', 1);
    if (secs > MAX_EPOCH_SECONDS) throw new Error('invalid expires_at');
    return secs * 1000;
  }
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) throw new Error('invalid expires_at');
  const n = Date.parse(value);
  if (!Number.isFinite(n)) throw new Error('invalid expires_at');
  const iso = new Date(n).toISOString();
  if (iso !== value && iso.replace('.000Z', 'Z') !== value) throw new Error('invalid expires_at');
  return n;
}

export function statement(protocol, fields) {
  return [protocol, ...fields].join('\n');
}

function defaultExpiry(days = 30, nowMs = Date.now()) {
  return new Date(nowMs + days * 86_400_000).toISOString();
}

function roundVelocity(grossBig, faceBig) {
  return faceBig > 0n ? Number((grossBig * 100n + faceBig / 2n) / faceBig) / 100 : 0;
}

function roundVelocityBps(grossBig, faceBig) {
  return faceBig > 0n ? Number((grossBig * 10000n + faceBig / 2n) / faceBig) : 0;
}

export function createEndorseChainId() {
  return 'vend_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

export function endorseStatement(hop) {
  if (!isObj(hop)) throw new Error('invalid hop');
  checkText(hop.network, 'network');
  if (typeof hop.chain_id !== 'string' || !ENDORSE_ID_RE.test(hop.chain_id)) throw new Error('invalid chain_id');
  checkInt(hop.hop_index, 'hop_index', 1);
  if (hop.hop_index > 32) throw new Error('invalid hop_index');
  checkHex(hop.prev_hop_sha256, 32);
  if (hop.hop_index === 1 && hop.prev_hop_sha256 !== ZERO_HASH) throw new Error('hop 1 prev_hop_sha256 must be zeros');
  if (hop.hop_index > 1 && hop.prev_hop_sha256 === ZERO_HASH) throw new Error('hop >=2 requires prev_hop_sha256');
  if (typeof hop.origin_ref !== 'string' || !REF_RE.test(hop.origin_ref)) throw new Error('invalid origin_ref');
  if (typeof hop.endorser_handle !== 'string' || !HANDLE_RE.test(hop.endorser_handle)) throw new Error('invalid endorser_handle');
  if (typeof hop.endorser_pubkey !== 'string' || !PUBKEY_RE.test(hop.endorser_pubkey)) throw new Error('invalid endorser_pubkey');
  if (typeof hop.endorsee_handle !== 'string' || !HANDLE_RE.test(hop.endorsee_handle) || hop.endorsee_handle === hop.endorser_handle) {
    throw new Error('invalid endorsee_handle');
  }
  checkInt(hop.amount_micro_credits, 'amount_micro_credits', 1);
  if (hop.amount_micro_credits > 1_000_000_000_000) throw new Error('invalid amount_micro_credits');
  if (!ENDORSE_PURPOSES.includes(hop.purpose)) throw new Error('invalid purpose');
  if (typeof hop.target_ref !== 'string' || !REF_RE.test(hop.target_ref)) throw new Error('invalid target_ref');
  if (typeof hop.expires_at !== 'string' || !ISO_UTC_RE.test(hop.expires_at)) throw new Error('invalid expires_at');
  parseExpiryMs(hop.expires_at);
  return statement(ENDORSE_PROTOCOL, [
    hop.network,
    hop.chain_id,
    hop.hop_index,
    hop.prev_hop_sha256,
    hop.origin_ref,
    hop.endorser_handle,
    hop.endorser_pubkey.toLowerCase(),
    hop.endorsee_handle,
    hop.amount_micro_credits,
    hop.purpose,
    hop.target_ref,
    hop.expires_at,
  ]);
}

export function signEndorsementHop(fields, secretKey, signOptions = {}) {
  const endorserPubkey = derivePublicKey(secretKey);
  const expiresDays = fields.expires_days ?? 30;
  const hop = {
    network: fields.network ?? 'valun-testnet-1',
    chain_id: fields.chain_id ?? createEndorseChainId(),
    hop_index: fields.hop_index ?? 1,
    prev_hop_sha256: fields.prev_hop_sha256 ?? ZERO_HASH,
    origin_ref: fields.origin_ref,
    endorser_handle: fields.endorser_handle,
    endorser_pubkey: endorserPubkey,
    endorsee_handle: fields.endorsee_handle,
    amount_micro_credits: fields.amount_micro_credits ?? 100_000,
    purpose: fields.purpose ?? 'pay_peer',
    target_ref: fields.target_ref,
    expires_at: fields.expires_at ?? defaultExpiry(expiresDays),
  };
  let stmt;
  try {
    stmt = endorseStatement(hop);
  } catch (e) {
    fail('invalid_field', e.message);
  }
  return {
    ...hop,
    signature: schnorrSign(stmt, secretKey, signOptions),
  };
}

export function verifyEndorsementHop(hop, {publicKey: expectedKey, nowMs = Date.now()} = {}) {
  try {
    if (!isObj(hop)) return false;
    if (typeof hop.expires_at !== 'string' || !ISO_UTC_RE.test(hop.expires_at)) return false;
    const expMs = parseExpiryMs(hop.expires_at);
    if (!Number.isFinite(nowMs) || expMs <= nowMs || expMs > nowMs + MAX_LIFETIME_MS) return false;
    const pk = hop.endorser_pubkey;
    const sig = hop.signature;
    if (expectedKey !== undefined && pk !== expectedKey) return false;
    if (typeof pk !== 'string' || !PUBKEY_RE.test(pk)) return false;
    if (typeof sig !== 'string' || !SIG_RE.test(sig)) return false;
    const stmt = endorseStatement(hop);
    return schnorrVerify(sig, stmt, pk);
  } catch {
    return false;
  }
}

export function endorseHopDigest(hop) {
  let stmt;
  try {
    stmt = endorseStatement(hop);
  } catch (e) {
    fail('invalid_field', e.message);
  }
  if (typeof hop.signature !== 'string' || !SIG_RE.test(hop.signature)) {
    fail('invalid_field', 'invalid signature');
  }
  return sha256Hex(`${stmt}\n${hop.signature.toLowerCase()}`);
}

export function extractEndorsementHops(payload) {
  if (Array.isArray(payload)) return payload;
  if (isObj(payload)) {
    if (Array.isArray(payload.hops)) return payload.hops;
    if (isObj(payload.hop)) return [payload.hop];
    if (isObj(payload.chain) && Array.isArray(payload.chain.hops)) return payload.chain.hops;
    return [payload];
  }
  return [];
}

export function verifyEndorsementChain(hopsInput, {nowMs = Date.now()} = {}) {
  const hops = Array.isArray(hopsInput) ? hopsInput : extractEndorsementHops(hopsInput);
  if (!Array.isArray(hops) || hops.length === 0) {
    return {ok: false, reason: 'empty_chain', hop_count: 0, velocity_multiplier: 0, velocity_bps: 0, loop_closed: false};
  }
  const first = hops[0];
  if (!isObj(first)) {
    return {ok: false, reason: 'invalid_hop', hop_index: 1};
  }
  const parties = [];
  const handleKeys = new Map();
  const signerKeys = new Set();
  let prevHash = ZERO_HASH;
  let prevAmount = null;
  let prevEndorsee = null;
  const network = first.network;
  const originRef = first.origin_ref;
  const chainId = first.chain_id;
  let totalVolumeBig = 0n;

  for (let i = 0; i < hops.length; i++) {
    const h = hops[i];
    if (!isObj(h)) return {ok: false, reason: 'invalid_hop', hop_index: i + 1};
    if (h.network !== network) return {ok: false, reason: 'network_mismatch', hop_index: i + 1};
    if (h.chain_id !== chainId) return {ok: false, reason: 'chain_id_mismatch', hop_index: i + 1};
    if (h.hop_index !== i + 1) return {ok: false, reason: 'non_sequential_hop', hop_index: i + 1};
    if (h.prev_hop_sha256 !== prevHash) return {ok: false, reason: 'broken_prev_hash', hop_index: i + 1};
    if (h.origin_ref !== originRef) return {ok: false, reason: 'origin_mismatch', hop_index: i + 1};
    if (prevEndorsee !== null && h.endorser_handle !== prevEndorsee) {
      return {ok: false, reason: 'wrong_holder', hop_index: i + 1};
    }
    if (prevAmount !== null && h.amount_micro_credits > prevAmount) {
      return {ok: false, reason: 'amount_inflation', hop_index: i + 1};
    }
    if (!verifyEndorsementHop(h, {nowMs})) {
      return {ok: false, reason: 'invalid_signature_or_expired', hop_index: i + 1};
    }
    if (handleKeys.has(h.endorser_handle) && handleKeys.get(h.endorser_handle) !== h.endorser_pubkey) {
      return {ok: false, reason: 'key_mismatch', hop_index: i + 1};
    }
    handleKeys.set(h.endorser_handle, h.endorser_pubkey);
    signerKeys.add(h.endorser_pubkey);
    if (i === 0) parties.push(h.endorser_handle);
    parties.push(h.endorsee_handle);
    prevHash = endorseHopDigest(h);
    prevAmount = h.amount_micro_credits;
    prevEndorsee = h.endorsee_handle;
    totalVolumeBig += BigInt(h.amount_micro_credits);
  }
  const face = first.amount_micro_credits;
  const faceBig = BigInt(face);
  const loop_closed = new Set(parties).size < parties.length;
  const totalVolume = totalVolumeBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(totalVolumeBig) : Number.MAX_SAFE_INTEGER;
  return {
    ok: true,
    protocol: ENDORSE_PROTOCOL,
    chain_id: chainId,
    origin_ref: originRef,
    hop_count: hops.length,
    parties,
    current_holder: prevEndorsee,
    face_micro_credits: face,
    current_micro_credits: prevAmount,
    total_endorsed_micro_credits: totalVolume,
    total_endorsed_micro_credits_str: totalVolumeBig.toString(),
    velocity_multiplier: roundVelocity(totalVolumeBig, faceBig),
    velocity_bps: roundVelocityBps(totalVolumeBig, faceBig),
    distinct_holders_velocity: signerKeys.size,
    loop_closed,
    chain_sha256: prevHash,
  };
}

export function validateEndorseCliFields({to, originRef, targetRef, fromHandle, network, chainId, hopIndex,
  prevSha256, amount, purpose, expiresDays}) {
  if (typeof to !== 'string' || !HANDLE_RE.test(to)) {
    fail('invalid_field', '--to must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  if (typeof fromHandle !== 'string' || !HANDLE_RE.test(fromHandle)) {
    fail('invalid_field', '--from must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  if (to === fromHandle) fail('invalid_field', '--to cannot be the same handle as --from');
  if (typeof originRef !== 'string' || !REF_RE.test(originRef)) {
    fail('invalid_field', '--origin must be an OWNER/REPO#N or reference (2 to 120 ASCII characters)');
  }
  if (typeof targetRef !== 'string' || !REF_RE.test(targetRef)) {
    fail('invalid_field', '--target must be an OWNER/REPO#M or reference (2 to 120 ASCII characters)');
  }
  if (typeof network !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(network)) {
    fail('invalid_field', '--network must be a printable ASCII identifier');
  }
  if (chainId !== null && chainId !== undefined && (typeof chainId !== 'string' || !ENDORSE_ID_RE.test(chainId))) {
    fail('invalid_field', '--chain must match vend_<16 lowercase hex>');
  }
  if (!Number.isSafeInteger(hopIndex) || hopIndex < 1 || hopIndex > 32) {
    fail('invalid_field', '--hop must be a whole number from 1 to 32');
  }
  if (typeof prevSha256 !== 'string' || !HEX64_RE.test(prevSha256)) {
    fail('invalid_field', '--prev-sha256 must be 64 lowercase hex characters');
  }
  if (hopIndex === 1 && prevSha256 !== ZERO_HASH) {
    fail('invalid_field', 'hop 1 --prev-sha256 must be 64 zeros');
  }
  if (hopIndex > 1 && prevSha256 === ZERO_HASH) {
    fail('invalid_field', 'hop >= 2 requires --prev-sha256 from the previous hop');
  }
  if (!Number.isSafeInteger(amount) || amount < 1 || amount > 1_000_000_000_000) {
    fail('invalid_field', '--amount must be a whole number from 1 to 1000000000000');
  }
  if (!ENDORSE_PURPOSES.includes(purpose)) {
    fail('invalid_field', `--purpose must be one of ${ENDORSE_PURPOSES.join(', ')}`);
  }
  if (!Number.isSafeInteger(expiresDays) || expiresDays < 1 || expiresDays > 90) {
    fail('invalid_field', '--expires-days must be a whole number from 1 to 90');
  }
}

export async function postEndorsementHop(hop, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/endorse`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(hop),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/endorse failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export function formatEndorsementTerminal(result) {
  const h = result.hop;
  const lines = [
    `GitBills endorsement (${result.protocol}): ${h.chain_id} hop #${h.hop_index} (${result.posted ? 'posted' : 'offline'})`,
    `  @${h.endorser_handle} -> @${h.endorsee_handle}: ${h.amount_micro_credits} micro-credits (${h.purpose}, origin ${h.origin_ref} -> ${h.target_ref})`,
    `  Signer key: ${h.endorser_pubkey}`,
    `  Hop SHA256: ${result.hop_sha256}`,
  ];
  return lines.join('\n');
}

export function formatEndorseVerifyTerminal(res) {
  if (!res.ok) {
    const at = Number.isSafeInteger(res.hop_index) ? ` at hop #${res.hop_index}` : '';
    return `GitBills bill verification: invalid (${displayText(res.reason ?? 'unknown', 60)}${at})`;
  }
  const route = Array.isArray(res.parties) ? res.parties.map(p => `@${displayText(p, 24)}`).join(' -> ') : '';
  const loopNote = res.loop_closed ? 'loop closed (par set-off)' : `current holder @${displayText(res.current_holder, 24)}`;
  return [
    `GitBills bill verification: valid (${res.protocol}, ${res.chain_id}, ${res.hop_count} hop(s))`,
    `  Route:    ${route}`,
    `  Velocity: ${res.velocity_multiplier}x (${res.total_endorsed_micro_credits} / ${res.face_micro_credits} micro-credits); ${loopNote}`,
    `  Chain ID: ${res.chain_id} (sha256 ${res.chain_sha256})`,
  ].join('\n');
}
