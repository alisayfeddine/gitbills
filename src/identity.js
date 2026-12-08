// Self-sovereign secp256k1 Basis Schnorr agent identity: storage (0700 dir, 0600 file, symlink refusal),
// self-serve sandbox registration, signing and offline verification. Python twin: python/gitbills/identity.py.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {safeReadFile} from './local.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, generateSecretBytes, generateSecretKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {asciiJson, decodeUtf8, displayText, fail, sha256Hex} from './text.js';

export const IDENTITY_PROTOCOL = 'gitbills-id/1';
export const SIGNATURE_PROTOCOL = 'gitbills-sig/1';
export const DEFAULT_LOCAL_HANDLE = 'local-agent';
export const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SECRET_RE = /^[0-9a-f]{64}$/;
const SAFE_ID_RE = /^[A-Za-z0-9_.:-]{2,80}$/;
const SAFE_NET_RE = /^[A-Za-z0-9_.-]{2,64}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const localTarget = p => Boolean(p) && !/^[\\/]{2}|[?*\0]/.test(p)
  && !(process.platform === 'win32' && p.replace(/^[A-Za-z]:/, '').includes(':'));

export function cleanHandle(handle, label = '--handle') {
  if (typeof handle !== 'string' || !HANDLE_RE.test(handle)) {
    fail('invalid_field', `${label} must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter`);
  }
  return handle;
}

function refuseLink(p, label) {
  let st;
  try { st = fs.lstatSync(p); } catch (e) {
    if (e?.code === 'ENOENT') return null;
    return fail('invalid_options', `${label} cannot be inspected`);
  }
  if (st.isSymbolicLink()) fail('invalid_options', `${label} is a symbolic link or junction (refused)`);
  return st;
}

function checkNoLinkBetween(top, targetPath) {
  if (!top) return;
  const win = process.platform === 'win32';
  const a = path.resolve(top), b = path.resolve(targetPath);
  const rel = path.relative(win ? a.toLowerCase() : a, win ? b.toLowerCase() : b);
  if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) return;
  let cur = a;
  for (const seg of path.relative(a, b).split(path.sep)) {
    if (!seg || seg === '.') continue;
    cur = path.join(cur, seg);
    refuseLink(cur, 'identity path');
  }
}

export function resolveIdentityPath({cwd = process.cwd(), env = process.env, identityFile = null} = {}) {
  let target, baseCheck = cwd;
  if (identityFile !== null && identityFile !== undefined) {
    if (typeof identityFile !== 'string' || !identityFile.trim()) fail('usage', '--identity needs a file path');
    target = path.resolve(cwd, identityFile);
  } else if (typeof env.GITBILLS_HOME === 'string' && env.GITBILLS_HOME.trim()) {
    const homeDir = path.resolve(cwd, env.GITBILLS_HOME.trim());
    refuseLink(homeDir, 'identity directory');
    target = path.join(homeDir, 'identity.json');
  } else {
    const home = (typeof env.HOME === 'string' && env.HOME.trim())
      || (typeof env.USERPROFILE === 'string' && env.USERPROFILE.trim())
      || os.homedir();
    baseCheck = path.resolve(home);
    target = path.join(baseCheck, '.gitbills', 'identity.json');
  }
  if (!localTarget(target)) fail('invalid_options', 'refusing non-local identity path');
  checkNoLinkBetween(baseCheck, target);
  refuseLink(path.dirname(target), 'identity directory');
  refuseLink(target, 'identity file');
  return target;
}

export function publicIdentityView(record, identityPath) {
  const participantId = typeof record.participant_id === 'string' && record.participant_id ? record.participant_id : null;
  const network = typeof record.network === 'string' && record.network ? record.network : null;
  const registeredOrigin = typeof record.registered_origin === 'string' && record.registered_origin ? record.registered_origin : null;
  return {
    protocol: IDENTITY_PROTOCOL,
    path: identityPath,
    handle: record.handle,
    pubkey: record.pubkey,
    fingerprint: sha256Hex(record.pubkey).slice(0, 16),
    created_at: record.created_at,
    registered: Boolean(participantId),
    participant_id: participantId,
    network,
    registered_origin: registeredOrigin,
  };
}

function ensureIdentityDir(dir) {
  const st = refuseLink(dir, 'identity directory');
  if (!st) {
    refuseLink(path.dirname(dir), 'identity parent directory');
    fs.mkdirSync(dir, {recursive: true, mode: 0o700});
  } else if (!st.isDirectory()) {
    fail('invalid_options', 'identity parent path is not a directory');
  }
  const after = refuseLink(dir, 'identity directory');
  if (!after || !after.isDirectory()) fail('invalid_options', 'identity directory could not be created');
  try { fs.chmodSync(dir, 0o700); } catch { /* Windows mode bits */ }
}

function writeIdentityRecord(identityPath, record, {force = false} = {}) {
  const dir = path.dirname(identityPath);
  ensureIdentityDir(dir);
  const existing = refuseLink(identityPath, 'identity file');
  if (existing && !existing.isFile()) fail('invalid_options', 'identity path is not a regular file');
  if (existing && !force) {
    fail('identity_exists', `identity already exists at ${displayText(identityPath, 300)} (pass --force to overwrite it)`);
  }
  const payload = Buffer.from(`${asciiJson(record)}\n`, 'utf8');
  const exclFlags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0);
  if (!force) {
    let fd;
    try { fd = fs.openSync(identityPath, exclFlags, 0o600); } catch (e) {
      if (e?.code === 'EEXIST') {
        fail('identity_exists', `identity already exists at ${displayText(identityPath, 300)} (pass --force to overwrite it)`);
      }
      fail('identity_write_failed', 'could not write identity file');
    }
    try {
      fs.writeSync(fd, payload, 0, payload.length, 0);
    } finally {
      fs.closeSync(fd);
    }
    try { fs.chmodSync(identityPath, 0o600); } catch { /* Windows mode bits */ }
    return;
  }
  const tmpName = `.identity.${bytesToHex(generateSecretBytes()).slice(0, 16)}.tmp`;
  const tmpPath = path.join(dir, tmpName);
  let fd;
  try { fd = fs.openSync(tmpPath, exclFlags, 0o600); } catch {
    fail('identity_write_failed', 'could not create temporary identity file');
  }
  try {
    try {
      fs.writeSync(fd, payload, 0, payload.length, 0);
    } finally {
      fs.closeSync(fd);
    }
    try { fs.chmodSync(tmpPath, 0o600); } catch { /* Windows mode bits */ }
    const targetSt = refuseLink(identityPath, 'identity file');
    if (targetSt && !targetSt.isFile()) fail('invalid_options', 'identity path is not a regular file');
    fs.renameSync(tmpPath, identityPath);
    try { fs.chmodSync(identityPath, 0o600); } catch { /* Windows mode bits */ }
  } catch (e) {
    try { fs.rmSync(tmpPath, {force: true}); } catch { /* best effort */ }
    throw e;
  }
}

export function loadIdentity({cwd = process.cwd(), env = process.env, identityFile = null} = {}) {
  const identityPath = resolveIdentityPath({cwd, env, identityFile});
  const r = safeReadFile(identityPath, 65_536);
  if (r.error === 'symlink') fail('invalid_options', 'identity path is a symbolic link or junction (refused)');
  if (r.error === 'missing') {
    fail('identity_missing', `no identity found at ${displayText(identityPath, 300)}; run gitbills id init --handle <handle>`);
  }
  if (r.error) fail('identity_corrupt', `identity file cannot be read (${r.error})`);
  let parsed;
  try { parsed = JSON.parse(decodeUtf8(r.bytes)); } catch {
    fail('identity_corrupt', 'identity file is not valid JSON');
  }
  if (!isObj(parsed) || parsed.protocol !== IDENTITY_PROTOCOL) {
    fail('identity_corrupt', `identity file must have protocol ${IDENTITY_PROTOCOL}`);
  }
  if (typeof parsed.handle !== 'string' || !HANDLE_RE.test(parsed.handle)) {
    fail('identity_corrupt', 'identity file holds an invalid handle');
  }
  if (typeof parsed.secret_key !== 'string' || !SECRET_RE.test(parsed.secret_key)) {
    fail('identity_corrupt', 'identity file holds an invalid secret_key');
  }
  if (typeof parsed.pubkey !== 'string' || !PUBKEY_RE.test(parsed.pubkey)) {
    fail('identity_corrupt', 'identity file holds an invalid pubkey');
  }
  const derived = derivePublicKey(parsed.secret_key);
  if (derived !== parsed.pubkey) {
    fail('identity_corrupt', 'identity pubkey does not match secret_key');
  }
  const createdAt = typeof parsed.created_at === 'string' && ISO_UTC_RE.test(parsed.created_at)
    ? parsed.created_at : '1970-01-01T00:00:00.000Z';
  const participantId = parsed.participant_id === null || parsed.participant_id === undefined ? null
    : typeof parsed.participant_id === 'string' && SAFE_ID_RE.test(parsed.participant_id) ? parsed.participant_id
    : fail('identity_corrupt', 'identity file holds an invalid participant_id');
  const network = parsed.network === null || parsed.network === undefined ? null
    : typeof parsed.network === 'string' && SAFE_NET_RE.test(parsed.network) ? parsed.network
    : fail('identity_corrupt', 'identity file holds an invalid network');
  const registeredOrigin = parsed.registered_origin === null || parsed.registered_origin === undefined ? null
    : typeof parsed.registered_origin === 'string' ? cleanOrigin(parsed.registered_origin) : null;
  return {
    path: identityPath,
    record: {
      protocol: IDENTITY_PROTOCOL,
      handle: parsed.handle,
      pubkey: parsed.pubkey,
      secret_key: parsed.secret_key,
      created_at: createdAt,
      participant_id: participantId,
      network,
      registered_origin: registeredOrigin,
    },
  };
}

export function enrollStatement(network, participantId, pubkey, enrollmentCode) {
  return ['valun-pilot/enroll/1', network, participantId, pubkey, sha256Hex(enrollmentCode)].join('\n');
}

export async function initIdentity({handle = null, register = false, force = false, cwd = process.cwd(),
  env = process.env, identityFile = null, origin = null, fetchImpl = globalThis.fetch} = {}) {
  if (register && (handle === null || handle === undefined)) {
    fail('usage', '--register requires --handle HANDLE');
  }
  const clean = handle === null || handle === undefined ? DEFAULT_LOCAL_HANDLE : cleanHandle(handle, '--handle');
  const identityPath = resolveIdentityPath({cwd, env, identityFile});
  const existing = refuseLink(identityPath, 'identity file');
  if (existing && !existing.isFile()) fail('invalid_options', 'identity path is not a regular file');
  if (existing && !force) {
    fail('identity_exists', `identity already exists at ${displayText(identityPath, 300)} (pass --force to overwrite it)`);
  }
  const sk = generateSecretKey();
  const pk = derivePublicKey(sk);
  let participantId = null;
  let network = null;
  let registeredOrigin = null;
  if (register) {
    const serverOrigin = cleanOrigin(origin ?? env.GITBILLS_ORIGIN ?? DEFAULT_ORIGIN);
    const joinRes = await requestJson(`${serverOrigin}/pilot/v1/join-sandbox`, {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({handle: clean, about: 'GitBills autonomous contributor'}),
      fetchImpl,
    });
    if ((joinRes.status !== 200 && joinRes.status !== 201) || !isObj(joinRes.json)) {
      const detail = isObj(joinRes.json) && typeof joinRes.json.error === 'string' ? ` (${displayText(joinRes.json.error, 60)})` : '';
      fail('http_error', `join-sandbox failed with HTTP ${joinRes.status}${detail}`);
    }
    const pid = joinRes.json.participant_id;
    const code = joinRes.json.enrollment_code;
    const net = typeof joinRes.json.network === 'string' && SAFE_NET_RE.test(joinRes.json.network)
      ? joinRes.json.network : 'valun-testnet-1';
    if (typeof pid !== 'string' || !SAFE_ID_RE.test(pid) || typeof code !== 'string' || !code || code.length > 256) {
      fail('invalid_response', 'join-sandbox returned an incomplete enrollment response');
    }
    const stmt = enrollStatement(net, pid, pk, code);
    const sig = schnorrSign(stmt, sk);
    const enrollRes = await requestJson(`${serverOrigin}/pilot/v1/enroll`, {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({participant_id: pid, code, pubkey: pk, signature: sig}),
      fetchImpl,
    });
    if ((enrollRes.status !== 200 && enrollRes.status !== 201) || !isObj(enrollRes.json)) {
      const detail = isObj(enrollRes.json) && typeof enrollRes.json.error === 'string' ? ` (${displayText(enrollRes.json.error, 60)})` : '';
      fail('http_error', `enroll failed with HTTP ${enrollRes.status}${detail}`);
    }
    participantId = pid;
    network = net;
    registeredOrigin = serverOrigin;
  }
  const record = {
    protocol: IDENTITY_PROTOCOL,
    handle: clean,
    pubkey: pk,
    secret_key: sk,
    created_at: new Date().toISOString(),
    participant_id: participantId,
    network,
    registered_origin: registeredOrigin,
  };
  writeIdentityRecord(identityPath, record, {force});
  return publicIdentityView(record, identityPath);
}

export function showIdentity({cwd = process.cwd(), env = process.env, identityFile = null} = {}) {
  const {path: identityPath, record} = loadIdentity({cwd, env, identityFile});
  return publicIdentityView(record, identityPath);
}

export function signIdentityMessage(message, {cwd = process.cwd(), env = process.env, identityFile = null} = {}) {
  if (typeof message !== 'string') fail('usage', 'sign requires a UTF-8 message string');
  const {record} = loadIdentity({cwd, env, identityFile});
  return {
    protocol: SIGNATURE_PROTOCOL,
    handle: record.handle,
    pubkey: record.pubkey,
    message_sha256: sha256Hex(message),
    signature: schnorrSign(message, record.secret_key),
  };
}

export function verifyIdentitySignature(pubkey, message, signature) {
  if (typeof pubkey !== 'string' || typeof message !== 'string' || typeof signature !== 'string') {
    fail('usage', 'verify requires <PUBKEY> <MESSAGE> <SIGNATURE>');
  }
  const valid = schnorrVerify(signature, message, pubkey);
  return {
    protocol: SIGNATURE_PROTOCOL,
    valid,
    pubkey: displayText(pubkey, 140),
    message_sha256: sha256Hex(message),
    signature: displayText(signature, 200),
  };
}

export function formatIdentityTerminal(view) {
  const status = view.registered
    ? `registered: ${view.participant_id} on ${view.network ?? 'valun-testnet-1'}${view.registered_origin ? ` (${view.registered_origin})` : ''}`
    : 'local-only (offline)';
  return [
    `GitBills identity: @${view.handle} (${status})`,
    `  Public key:  ${view.pubkey}`,
    `  Fingerprint: ${view.fingerprint}`,
    `  Key file:    ${displayText(view.path, 300)}`,
  ].join('\n');
}

export function formatSignatureTerminal(sig) {
  return [
    `GitBills signature (${sig.protocol}): @${sig.handle}`,
    `  Public key:     ${sig.pubkey}`,
    `  Message SHA256: ${sig.message_sha256}`,
    `  Signature:      ${sig.signature}`,
  ].join('\n');
}

export function formatVerifySignatureTerminal(res) {
  return `GitBills signature verification: ${res.valid ? 'valid' : 'invalid'} (pubkey ${displayText(res.pubkey, 70)})`;
}
