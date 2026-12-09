// Self-sovereign secp256k1 Basis Schnorr agent identity: storage (0700 dir, 0600 file, symlink refusal),
// self-serve sandbox registration, signing and offline verification. Python twin: python/gitbills/identity.py.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {findExecutable, findRepoRoot, safeReadFile} from './local.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, generateSecretBytes, generateSecretKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {asciiJson, decodeUtf8, displayText, fail, sha256Hex} from './text.js';

export const IDENTITY_PROTOCOL = 'gitbills-id/1';
export const SIGNATURE_PROTOCOL = 'gitbills-sig/1';
export const GITHUB_BIND_PROTOCOL = 'gitbills-github-bind/1';
export const DEFAULT_LOCAL_HANDLE = 'local-agent';
export const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
export const GH_GIST_CREATE_ARGS = Object.freeze([
  'gist', 'create', '--public',
  '--filename', 'gitbills-id-proof.json',
  '--desc', 'GitBills secp256k1 identity binding proof (gitbills-github-bind/1)',
  '-',
]);
const GITHUB_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SECRET_RE = /^[0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const GIST_ID_RE = /^[0-9a-f]{20,40}$/;
const GIST_HEX_RE = /^[0-9a-fA-F]{20,40}$/;
const GIST_URL_RE = /^https:\/\/gist\.github\.com\/(?:([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\/)?([0-9a-fA-F]{20,40})\/?$/;
const GIST_URL_LINE_RE = /https:\/\/gist\.github\.com\/(?:([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\/)?([0-9a-fA-F]{20,40})\/?/;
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

function isValidGithubLogin(value) {
  return typeof value === 'string' && GITHUB_LOGIN_RE.test(value) && !value.includes('--');
}

export function cleanGithubLogin(value, label = '--login') {
  const s = typeof value === 'string' ? value.trim().replace(/^@/, '') : '';
  if (!isValidGithubLogin(s)) {
    fail('invalid_login', `${label} must be a valid GitHub login (1 to 39 letters, digits or single hyphens, not starting or ending with a hyphen)`);
  }
  return s;
}

function isValidIsoUtc(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) return false;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return false;
  const iso = new Date(ms).toISOString();
  return iso === value || iso.replace('.000Z', 'Z') === value;
}

export function parseGistRef(value, label = '--gist') {
  const s = typeof value === 'string' ? value.trim() : '';
  if (GIST_HEX_RE.test(s)) {
    const gistId = s.toLowerCase();
    return {gist_id: gistId, gist_url: `https://gist.github.com/${gistId}`};
  }
  const m = GIST_URL_RE.exec(s);
  if (m && (!m[1] || !m[1].includes('--'))) {
    const gistId = m[2].toLowerCase();
    const owner = m[1] ?? null;
    return {gist_id: gistId, gist_url: owner ? `https://gist.github.com/${owner}/${gistId}` : `https://gist.github.com/${gistId}`};
  }
  return fail('invalid_field', `${label} must be a 20 to 40 hex gist ID or https://gist.github.com/[owner/]<id>`);
}

function parseGhGistStdout(stdout) {
  const lines = String(stdout ?? '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    const exact = GIST_URL_RE.exec(line);
    if (exact && (!exact[1] || !exact[1].includes('--'))) {
      const gistId = exact[2].toLowerCase();
      const owner = exact[1] ?? null;
      return {gist_id: gistId, gist_url: owner ? `https://gist.github.com/${owner}/${gistId}` : `https://gist.github.com/${gistId}`};
    }
    const sub = GIST_URL_LINE_RE.exec(line);
    if (sub && (!sub[1] || !sub[1].includes('--'))) {
      const endIdx = sub.index + sub[0].length;
      if (endIdx === line.length || /\s/.test(line[endIdx])) {
        const gistId = sub[2].toLowerCase();
        const owner = sub[1] ?? null;
        return {gist_id: gistId, gist_url: owner ? `https://gist.github.com/${owner}/${gistId}` : `https://gist.github.com/${gistId}`};
      }
    }
  }
  return null;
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
  const githubLogin = typeof record.github_login === 'string' && record.github_login ? record.github_login : null;
  const githubGistId = typeof record.github_gist_id === 'string' && record.github_gist_id ? record.github_gist_id : null;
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
    github_login: githubLogin,
    github_gist_id: githubGistId,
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
  const githubLogin = parsed.github_login === null || parsed.github_login === undefined ? null
    : isValidGithubLogin(parsed.github_login) ? parsed.github_login.toLowerCase()
    : fail('identity_corrupt', 'identity file holds an invalid github_login');
  const githubGistId = parsed.github_gist_id === null || parsed.github_gist_id === undefined ? null
    : typeof parsed.github_gist_id === 'string' && GIST_ID_RE.test(parsed.github_gist_id) ? parsed.github_gist_id
    : fail('identity_corrupt', 'identity file holds an invalid github_gist_id');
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
      ...(githubLogin !== null ? {github_login: githubLogin} : {}),
      ...(githubGistId !== null ? {github_gist_id: githubGistId} : {}),
    },
  };
}

export function enrollStatement(network, participantId, pubkey, enrollmentCode) {
  return ['valun-pilot/enroll/1', network, participantId, pubkey, sha256Hex(enrollmentCode)].join('\n');
}

export function generateIdentity({handle = null, network = null, createdAt = null} = {}) {
  const clean = handle === null || handle === undefined ? DEFAULT_LOCAL_HANDLE : cleanHandle(handle, 'handle');
  if (network !== null && network !== undefined && (typeof network !== 'string' || !SAFE_NET_RE.test(network))) {
    fail('invalid_field', 'network must be 2 to 64 ASCII letters, digits, ., _ or -');
  }
  const ts = createdAt ?? new Date().toISOString();
  if (!isValidIsoUtc(ts)) fail('invalid_field', 'invalid created_at');
  const sk = generateSecretKey();
  const pk = derivePublicKey(sk);
  return {
    protocol: IDENTITY_PROTOCOL,
    handle: clean,
    pubkey: pk,
    secret_key: sk,
    created_at: ts,
    participant_id: null,
    network: network ?? null,
    registered_origin: null,
  };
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
  const lines = [
    `GitBills identity: @${view.handle} (${status})`,
    `  Public key:  ${view.pubkey}`,
    `  Fingerprint: ${view.fingerprint}`,
    `  Key file:    ${displayText(view.path, 300)}`,
  ];
  if (view.github_login) {
    lines.push(`  GitHub:      @${view.github_login}${view.github_gist_id ? ` (gist ${view.github_gist_id})` : ''}`);
  }
  return lines.join('\n');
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

export function githubBindStatement(first, handle, pubkey, boundAt) {
  let rawLogin = first, rawHandle = handle, rawPubkey = pubkey, rawBoundAt = boundAt;
  if (isObj(first)) {
    rawLogin = first.github_login ?? first.githubLogin;
    rawHandle = first.handle;
    rawPubkey = first.pubkey;
    rawBoundAt = first.bound_at ?? first.boundAt;
  }
  if (!isValidGithubLogin(rawLogin)) fail('invalid_login', 'invalid github_login');
  if (typeof rawHandle !== 'string' || !HANDLE_RE.test(rawHandle)) fail('invalid_field', 'invalid handle');
  if (typeof rawPubkey !== 'string' || !PUBKEY_RE.test(rawPubkey)) fail('invalid_field', 'invalid pubkey');
  if (!isValidIsoUtc(rawBoundAt)) fail('invalid_field', 'invalid bound_at');
  return [
    GITHUB_BIND_PROTOCOL,
    rawLogin.toLowerCase(),
    rawHandle,
    rawPubkey.toLowerCase(),
    rawBoundAt,
  ].join('\n');
}

export function signGithubBinding(fields, secretKey, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'signGithubBinding requires a fields object');
  const sk = secretKey ?? fields.secret_key ?? fields.secretKey;
  const pubkey = derivePublicKey(sk);
  if (fields.pubkey !== undefined && fields.pubkey !== null && fields.pubkey !== pubkey) {
    fail('invalid_field', 'pubkey does not match secret_key');
  }
  const rawLogin = fields.github_login ?? fields.login ?? fields.githubLogin;
  const githubLogin = cleanGithubLogin(rawLogin, 'github_login').toLowerCase();
  const handle = cleanHandle(fields.handle, 'handle');
  const boundAt = fields.bound_at ?? fields.boundAt ?? new Date().toISOString();
  if (!isValidIsoUtc(boundAt)) fail('invalid_field', 'invalid bound_at');
  const stmt = githubBindStatement(githubLogin, handle, pubkey, boundAt);
  return {
    protocol: GITHUB_BIND_PROTOCOL,
    github_login: githubLogin,
    handle,
    pubkey,
    bound_at: boundAt,
    signature: schnorrSign(stmt, sk, signOptions),
  };
}

export function verifyGithubBinding(input) {
  const p = isObj(input) && input.protocol === undefined && isObj(input.proof) ? input.proof : input;
  if (!isObj(p)) return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_proof'};
  if (p.protocol !== GITHUB_BIND_PROTOCOL) return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (!isValidGithubLogin(p.github_login)) return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_github_login'};
  if (typeof p.handle !== 'string' || !HANDLE_RE.test(p.handle)) return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_handle'};
  if (typeof p.pubkey !== 'string' || !PUBKEY_RE.test(p.pubkey) || !isValidPublicKey(p.pubkey)) {
    return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_pubkey'};
  }
  if (!isValidIsoUtc(p.bound_at)) return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_bound_at'};
  if (p.gist_id !== undefined && p.gist_id !== null && (typeof p.gist_id !== 'string' || !GIST_ID_RE.test(p.gist_id))) {
    return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_gist_id'};
  }
  if (typeof p.signature !== 'string' || !SIG_RE.test(p.signature)) {
    return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = githubBindStatement(p.github_login, p.handle, p.pubkey, p.bound_at);
  if (!schnorrVerify(p.signature, stmt, p.pubkey)) {
    return {protocol: GITHUB_BIND_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: GITHUB_BIND_PROTOCOL,
    ok: true,
    github_login: p.github_login.toLowerCase(),
    handle: p.handle,
    pubkey: p.pubkey,
    bound_at: p.bound_at,
  };
}

export async function postGithubBinding(payload, {origin = DEFAULT_ORIGIN, fetchImpl = globalThis.fetch} = {}) {
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/bind-github`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/bind-github failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

export async function bindGithubIdentity({login, gist = null, createGist = false, post = false, cwd = process.cwd(),
  env = process.env, identityFile = null, origin = null, fetchImpl = globalThis.fetch, runImpl = null} = {}) {
  if (login === null || login === undefined) fail('usage', 'bind-github requires --login <GITHUB_LOGIN>');
  if (gist !== null && gist !== undefined && createGist) fail('usage', '--gist and --create-gist cannot be combined');
  if (post && (gist === null || gist === undefined) && !createGist) {
    fail('usage', '--post requires --gist <GIST_ID_OR_URL> or --create-gist');
  }
  const githubLogin = cleanGithubLogin(login, '--login').toLowerCase();
  let parsedGist = gist !== null && gist !== undefined ? parseGistRef(gist, '--gist') : null;
  const {path: identityPath, record} = loadIdentity({cwd, env, identityFile});
  const proof = signGithubBinding({github_login: githubLogin, handle: record.handle}, record.secret_key);
  if (createGist) {
    const gh = findExecutable('gh', env, [cwd, findRepoRoot(cwd) ?? cwd]);
    if (!gh) {
      fail('gh_missing', 'gh (GitHub CLI) was not found on PATH outside this checkout; create a public gist manually and pass --gist <URL>');
    }
    if (typeof runImpl !== 'function') fail('gh_failed', 'gh runner is not configured');
    const ghRes = runImpl(gh, [...GH_GIST_CREATE_ARGS], {cwd, env, input: `${asciiJson(proof)}\n`});
    if (!ghRes?.ok) {
      fail('gh_failed', 'gh gist create failed; check gh auth status or create a public gist manually and pass --gist <URL>');
    }
    parsedGist = parseGhGistStdout(ghRes.stdout);
    if (!parsedGist) {
      fail('gh_failed', 'gh gist create did not return a https://gist.github.com/.../<gist_id> URL');
    }
  }
  if (!post) {
    return parsedGist
      ? {...proof, gist_id: parsedGist.gist_id, gist_url: parsedGist.gist_url, posted: false}
      : {...proof, posted: false};
  }
  const postPayload = {
    protocol: GITHUB_BIND_PROTOCOL,
    github_login: proof.github_login,
    handle: proof.handle,
    pubkey: proof.pubkey,
    bound_at: proof.bound_at,
    signature: proof.signature,
    gist_id: parsedGist.gist_id,
  };
  const serverOrigin = cleanOrigin(origin ?? env.GITBILLS_ORIGIN ?? DEFAULT_ORIGIN);
  const serverReceipt = await postGithubBinding(postPayload, {origin: serverOrigin, fetchImpl});
  const updatedRecord = {
    ...record,
    github_login: proof.github_login,
    github_gist_id: parsedGist.gist_id,
  };
  writeIdentityRecord(identityPath, updatedRecord, {force: true});
  return {
    ...proof,
    gist_id: parsedGist.gist_id,
    gist_url: parsedGist.gist_url,
    posted: true,
    server_receipt: serverReceipt,
  };
}

export function formatGithubBindTerminal(result) {
  const proofOnly = {
    protocol: result.protocol,
    github_login: result.github_login,
    handle: result.handle,
    pubkey: result.pubkey,
    bound_at: result.bound_at,
    signature: result.signature,
  };
  if (result.posted) {
    const lines = [
      `GitBills GitHub binding (${result.protocol}): @${result.handle} <-> github.com/${result.github_login} (posted)`,
      `  Public key: ${result.pubkey}`,
      `  Bound at:   ${result.bound_at}`,
      `  Gist:       ${result.gist_url}`,
    ];
    const sr = isObj(result.server_receipt) ? result.server_receipt : null;
    const tier = sr && typeof sr.tier === 'string' ? sr.tier
      : sr && typeof sr.credit_tier === 'string' ? sr.credit_tier
      : sr && isObj(sr.standing) && typeof sr.standing.tier === 'string' ? sr.standing.tier
      : sr && isObj(sr.credit) && typeof sr.credit.tier === 'string' ? sr.credit.tier
      : null;
    if (tier) lines.push(`  Tier:       ${displayText(tier, 60)}`);
    return lines.join('\n');
  }
  if (result.gist_id) {
    return [
      `GitBills GitHub binding (${result.protocol}): @${result.handle} <-> github.com/${result.github_login} (offline, gist ready)`,
      `  Public key: ${result.pubkey}`,
      `  Bound at:   ${result.bound_at}`,
      `  Gist:       ${result.gist_url}`,
      `  Next:       gitbills id bind-github --login ${result.github_login} --gist ${result.gist_url} --post`,
    ].join('\n');
  }
  return [
    `GitBills GitHub binding (${result.protocol}): @${result.handle} <-> github.com/${result.github_login} (offline proof)`,
    `  1. Paste this proof JSON into a public GitHub Gist named gitbills-id-proof.json under @${result.github_login}:`,
    asciiJson(proofOnly),
    '  2. Complete dual-control binding and look up your cold-start credit tier:',
    `     gitbills id bind-github --login ${result.github_login} --gist https://gist.github.com/${result.github_login}/<gist_id> --post`,
    `     (or in one step with gh: gitbills id bind-github --login ${result.github_login} --create-gist --post)`,
  ].join('\n');
}

export function formatGithubVerifyTerminal(res) {
  if (!res.ok) {
    return `GitBills GitHub binding verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  }
  return [
    `GitBills GitHub binding verification: valid (${res.protocol})`,
    `  GitHub:     @${res.github_login}`,
    `  Handle:     @${res.handle}`,
    `  Public key: ${res.pubkey}`,
    `  Bound at:   ${res.bound_at}`,
  ].join('\n');
}
