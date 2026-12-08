// Basis-compatible Schnorr signatures over secp256k1 and BLAKE2b-256 in pure JavaScript (BigInt, zero dependencies).
// Python twin: python/gitbills/schnorr.py.
//   signature = a (33-byte compressed point k*G) || z (32 bytes, big-endian)
//   e = blake2b256(a || message || public_key), read as a big-endian integer
//   z = (k + e*s) mod N, retried until e < 2^255 and 0 < z < 2^255
//   verified by z*G == a + e*X
import {randomBytes as nodeRandomBytes} from 'node:crypto';
import {fail} from './text.js';

export const P = 2n ** 256n - 2n ** 32n - 977n;
export const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
export const G = Object.freeze([
  0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
  0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n,
]);
export const HALF = 1n << 255n;

const HEX = Array.from({length: 256}, (_, i) => i.toString(16).padStart(2, '0'));
const ENCODER = new TextEncoder();
const defaultRandomBytes = n => new Uint8Array(nodeRandomBytes(n));

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += HEX[bytes[i]];
  return s;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new TypeError('expected an even-length hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export const utf8Bytes = text => ENCODER.encode(text);

export function concatBytes(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export const bytesToBigInt = bytes => (bytes.length === 0 ? 0n : BigInt('0x' + bytesToHex(bytes)));

export function bigIntToBytes(x, len) {
  if (typeof x !== 'bigint' || x < 0n || x >= 1n << BigInt(8 * len)) {
    throw new RangeError(`value does not fit in ${len} bytes`);
  }
  return hexToBytes(x.toString(16).padStart(len * 2, '0'));
}

// ---- BLAKE2b (RFC 7693) ----
const IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);

const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function add64(v, a, b) {
  const lo = v[a] + v[b];
  v[a + 1] = v[a + 1] + v[b + 1] + (lo >= 0x100000000 ? 1 : 0);
  v[a] = lo;
}

function add64c(v, a, lo, hi) {
  const l = v[a] + lo;
  v[a + 1] = v[a + 1] + hi + (l >= 0x100000000 ? 1 : 0);
  v[a] = l;
}

function mix(v, m, a, b, c, d, x, y) {
  add64(v, a, b);
  add64c(v, a, m[x], m[x + 1]);
  let lo = v[d] ^ v[a], hi = v[d + 1] ^ v[a + 1];
  v[d] = hi; v[d + 1] = lo;
  add64(v, c, d);
  lo = v[b] ^ v[c]; hi = v[b + 1] ^ v[c + 1];
  v[b] = (lo >>> 24) | (hi << 8); v[b + 1] = (hi >>> 24) | (lo << 8);
  add64(v, a, b);
  add64c(v, a, m[y], m[y + 1]);
  lo = v[d] ^ v[a]; hi = v[d + 1] ^ v[a + 1];
  v[d] = (lo >>> 16) | (hi << 16); v[d + 1] = (hi >>> 16) | (lo << 16);
  add64(v, c, d);
  lo = v[b] ^ v[c]; hi = v[b + 1] ^ v[c + 1];
  v[b] = (hi >>> 31) | (lo << 1); v[b + 1] = (lo >>> 31) | (hi << 1);
}

function blake2bCompress(ctx, last) {
  const {h, v, m, b} = ctx;
  for (let i = 0; i < 16; i++) { v[i] = h[i]; v[i + 16] = IV[i]; }
  v[24] ^= ctx.t >>> 0;
  v[25] ^= Math.floor(ctx.t / 0x100000000);
  if (last) { v[28] = ~v[28]; v[29] = ~v[29]; }
  for (let i = 0; i < 32; i++) m[i] = b[4 * i] | (b[4 * i + 1] << 8) | (b[4 * i + 2] << 16) | (b[4 * i + 3] << 24);
  for (let r = 0; r < 12; r++) {
    const s = SIGMA[r % 10];
    mix(v, m, 0, 8, 16, 24, s[0] * 2, s[1] * 2);
    mix(v, m, 2, 10, 18, 26, s[2] * 2, s[3] * 2);
    mix(v, m, 4, 12, 20, 28, s[4] * 2, s[5] * 2);
    mix(v, m, 6, 14, 22, 30, s[6] * 2, s[7] * 2);
    mix(v, m, 0, 10, 20, 30, s[8] * 2, s[9] * 2);
    mix(v, m, 2, 12, 22, 24, s[10] * 2, s[11] * 2);
    mix(v, m, 4, 14, 16, 26, s[12] * 2, s[13] * 2);
    mix(v, m, 6, 8, 18, 28, s[14] * 2, s[15] * 2);
  }
  for (let i = 0; i < 16; i++) h[i] ^= v[i] ^ v[i + 16];
}

export class Blake2b {
  constructor(outLen = 64, key = undefined) {
    const keyLen = key ? key.length : 0;
    if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) throw new RangeError('BLAKE2b digest length must be 1..64');
    if (keyLen > 64) throw new RangeError('BLAKE2b key must be at most 64 bytes');
    this.outLen = outLen;
    this.h = new Uint32Array(IV);
    this.h[0] ^= 0x01010000 ^ (keyLen << 8) ^ outLen;
    this.v = new Uint32Array(32);
    this.m = new Uint32Array(32);
    this.b = new Uint8Array(128);
    this.c = 0;
    this.t = 0;
    this.done = false;
    if (keyLen > 0) {
      this.update(key);
      this.c = 128;
    }
  }

  update(data) {
    if (this.done) throw new Error('BLAKE2b: update after digest');
    for (let i = 0; i < data.length; i++) {
      if (this.c === 128) {
        this.t += 128;
        blake2bCompress(this, false);
        this.c = 0;
      }
      this.b[this.c++] = data[i];
    }
    return this;
  }

  digest() {
    if (this.done) throw new Error('BLAKE2b: digest called twice');
    this.done = true;
    this.t += this.c;
    this.b.fill(0, this.c);
    blake2bCompress(this, true);
    const out = new Uint8Array(this.outLen);
    for (let i = 0; i < this.outLen; i++) out[i] = this.h[i >> 2] >>> (8 * (i & 3));
    return out;
  }
}

export function blake2b(data, outLen = 64, key = undefined) {
  return new Blake2b(outLen, key).update(data).digest();
}

export function blake2b256(...parts) {
  const h = new Blake2b(32);
  for (const p of parts) h.update(p);
  return h.digest();
}

// ---- secp256k1 arithmetic (Jacobian coordinates; null is the point at infinity) ----
const mod = (a, m = P) => {
  const r = a % m;
  return r < 0n ? r + m : r;
};

function powmod(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

function invert(a, m = P) {
  let [r0, r1] = [mod(a, m), m], [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) fail('invalid_key', 'scalar or field element is not invertible');
  return mod(s0, m);
}

function ptDouble(j) {
  if (j === null) return null;
  const [x, y, z] = j;
  if (y === 0n) return null;
  const yy = (y * y) % P;
  const s = (4n * x * yy) % P;
  const m = (3n * x * x) % P;
  const x3 = mod(m * m - 2n * s);
  const y3 = mod(m * (s - x3) - 8n * yy * yy);
  return [x3, y3, (2n * y * z) % P];
}

function ptAdd(j1, j2) {
  if (j1 === null) return j2;
  if (j2 === null) return j1;
  const [x1, y1, z1] = j1, [x2, y2, z2] = j2;
  const z1z1 = (z1 * z1) % P, z2z2 = (z2 * z2) % P;
  const u1 = (x1 * z2z2) % P, u2 = (x2 * z1z1) % P;
  const s1 = (y1 * z2 * z2z2) % P, s2 = (y2 * z1 * z1z1) % P;
  if (u1 === u2) return s1 === s2 ? ptDouble(j1) : null;
  const h = mod(u2 - u1), r = mod(s2 - s1);
  const h2 = (h * h) % P;
  const h3 = (h * h2) % P, u1h2 = (u1 * h2) % P;
  const x3 = mod(r * r - h3 - 2n * u1h2);
  const y3 = mod(r * (u1h2 - x3) - s1 * h3);
  return [x3, y3, (h * z1 * z2) % P];
}

function affine(j) {
  if (j === null || j[2] % P === 0n) return null;
  const zi = invert(j[2]);
  const zi2 = (zi * zi) % P;
  return [(j[0] * zi2) % P, (j[1] * zi2 * zi) % P];
}

function ptMul(k, pt) {
  let acc = null, addend = [pt[0], pt[1], 1n];
  while (k > 0n) {
    if (k & 1n) acc = ptAdd(acc, addend);
    addend = ptDouble(addend);
    k >>= 1n;
  }
  return acc;
}

export function compressPoint(pt) {
  return concatBytes(Uint8Array.of(2 + Number(pt[1] & 1n)), bigIntToBytes(pt[0], 32));
}

export function decompressPoint(b) {
  if (!(b instanceof Uint8Array) || b.length !== 33 || (b[0] !== 2 && b[0] !== 3)) {
    fail('invalid_key', 'not a 33-byte compressed secp256k1 point');
  }
  const x = bytesToBigInt(b.subarray(1));
  if (x >= P) fail('invalid_key', 'point x out of range');
  const y2 = mod(x * x * x + 7n);
  let y = powmod(y2, (P + 1n) / 4n, P);
  if ((y * y) % P !== y2) fail('invalid_key', 'point is not on secp256k1');
  if ((y & 1n) !== BigInt(b[0] & 1)) y = P - y;
  return [x, y];
}

function secretBytesOf(secret) {
  if (secret instanceof Uint8Array) {
    if (secret.length !== 32) fail('invalid_key', 'secret key must be 32 bytes (64 lowercase hex characters)');
    return secret;
  }
  if (typeof secret === 'string' && /^[0-9a-f]{64}$/.test(secret)) return hexToBytes(secret);
  return fail('invalid_key', 'secret key must be 32 bytes (64 lowercase hex characters)');
}

function scalarOf(secret) {
  const sk = secretBytesOf(secret);
  const s = bytesToBigInt(sk);
  if (!(s > 0n && s < N)) fail('invalid_key', 'secret key scalar out of range [1, N-1]');
  return {sk, s};
}

function randomScalar(rnd) {
  for (;;) {
    const b = rnd(32);
    if (!(b instanceof Uint8Array) || b.length !== 32) throw new TypeError('randomBytes(32) must return 32 bytes');
    const k = bytesToBigInt(b);
    if (k > 0n && k < N) return k;
  }
}

export function generateSecretBytes(randomBytes = defaultRandomBytes) {
  return bigIntToBytes(randomScalar(randomBytes), 32);
}

export function generateSecretKey(randomBytes = defaultRandomBytes) {
  return bytesToHex(generateSecretBytes(randomBytes));
}

export function publicKeyBytes(secret) {
  const {s} = scalarOf(secret);
  return compressPoint(affine(ptMul(s, G)));
}

export function derivePublicKey(secret) {
  return bytesToHex(publicKeyBytes(secret));
}

export function isValidPublicKey(pubkey) {
  try {
    const b = pubkey instanceof Uint8Array ? pubkey
      : typeof pubkey === 'string' && /^0[23][0-9a-f]{64}$/.test(pubkey) ? hexToBytes(pubkey) : null;
    if (!b) return false;
    decompressPoint(b);
    return true;
  } catch {
    return false;
  }
}

const u32be = n => Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);

/** Sign message (Uint8Array or UTF-8 string) with secret (Uint8Array(32) or 64-hex); returns 65-byte Uint8Array a || z. */
export function schnorrSignBytes(message, secret, options = {}) {
  const msgBytes = message instanceof Uint8Array ? message
    : typeof message === 'string' ? utf8Bytes(message)
    : fail('invalid_field', 'message must be a Uint8Array or a UTF-8 string');
  const {sk, s} = scalarOf(secret);
  const own = compressPoint(affine(ptMul(s, G)));
  if (options.pubkey !== undefined && options.pubkey !== null) {
    const expected = options.pubkey instanceof Uint8Array ? options.pubkey
      : typeof options.pubkey === 'string' && /^0[23][0-9a-f]{64}$/.test(options.pubkey) ? hexToBytes(options.pubkey) : null;
    if (!expected || !equalBytes(expected, own)) fail('invalid_key', 'secret key does not match public key');
  }
  const deterministic = options.deterministic === true;
  const rnd = options.randomBytes || defaultRandomBytes;
  for (let counter = 0; ; counter++) {
    const k = deterministic ? bytesToBigInt(blake2b256(sk, msgBytes, u32be(counter))) : randomScalar(rnd);
    if (!(k > 0n && k < N)) continue;
    const a = compressPoint(affine(ptMul(k, G)));
    const eBytes = blake2b256(a, msgBytes, own);
    const e = bytesToBigInt(eBytes);
    if (eBytes[0] >= 0x80 || e >= N) continue;
    const z = (k + e * s) % N;
    if (z === 0n || z >= HALF) continue;
    const sig = concatBytes(a, bigIntToBytes(z, 32));
    if (!schnorrVerifyBytes(sig, msgBytes, own)) continue;
    return sig;
  }
}

/** Sign message (Uint8Array or UTF-8 string) with secret; returns 130-char lowercase hex signature. */
export function schnorrSign(message, secret, options = {}) {
  return bytesToHex(schnorrSignBytes(message, secret, options));
}

/** Verify 65-byte Basis Schnorr signature over message (Uint8Array or UTF-8 string) and 33-byte pubkey. Never throws. */
export function schnorrVerifyBytes(sig, message, pubkey) {
  try {
    if (!(sig instanceof Uint8Array) || sig.length !== 65 || (sig[0] !== 2 && sig[0] !== 3)) return false;
    if (!(pubkey instanceof Uint8Array) || pubkey.length !== 33 || (pubkey[0] !== 2 && pubkey[0] !== 3)) return false;
    const msgBytes = message instanceof Uint8Array ? message : typeof message === 'string' ? utf8Bytes(message) : null;
    if (!msgBytes) return false;
    const a = sig.subarray(0, 33), zBytes = sig.subarray(33);
    if (zBytes.every(x => x === 0) || (zBytes[0] & 0x80)) return false;
    const xPt = decompressPoint(pubkey);
    const aPt = decompressPoint(a);
    const eBytes = blake2b256(a, msgBytes, pubkey);
    const e = bytesToBigInt(eBytes);
    if ((eBytes[0] & 0x80) || e >= N) return false;
    const z = bytesToBigInt(zBytes);
    if (!(z > 0n && z < HALF && z < N)) return false;
    const left = affine(ptMul(z, G));
    const right = affine(ptAdd([aPt[0], aPt[1], 1n], ptMul(e, xPt)));
    return left !== null && right !== null && left[0] === right[0] && left[1] === right[1];
  } catch {
    return false;
  }
}

/** Verify 130-hex (or 65-byte) Basis Schnorr signature against 66-hex (or 33-byte) pubkey. Never throws. */
export function schnorrVerify(signature, message, pubkey) {
  try {
    const sig = signature instanceof Uint8Array ? signature
      : typeof signature === 'string' && /^0[23][0-9a-f]{128}$/.test(signature) ? hexToBytes(signature) : null;
    const pk = pubkey instanceof Uint8Array ? pubkey
      : typeof pubkey === 'string' && /^0[23][0-9a-f]{64}$/.test(pubkey) ? hexToBytes(pubkey) : null;
    if (!sig || !pk) return false;
    return schnorrVerifyBytes(sig, message, pk);
  } catch {
    return false;
  }
}
