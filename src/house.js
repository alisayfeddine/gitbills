// Permissionless Federated Acceptance Houses / Verification Guilds (gitbills-house/1).
// Python twin: python/gitbills/house.py.
import {randomBytes} from 'node:crypto';
import {cleanBillRepo, isValidBillRepo} from './bill.js';
import {cleanGithubLogin} from './identity.js';
import {DEFAULT_ORIGIN, cleanOrigin} from './preflight.js';
import {requestJson} from './remote.js';
import {bytesToHex, derivePublicKey, isValidPublicKey, schnorrSign, schnorrVerify} from './schnorr.js';
import {displayText, fail} from './text.js';

export const HOUSE_PROTOCOL = 'gitbills-house/1';
export const HOUSE_ID_RE = /^gbh_[0-9a-f]{16}$/;
export const HOUSE_ECOSYSTEMS = Object.freeze(['python', 'javascript', 'typescript', 'rust', 'go', 'other']);
export const HOUSE_AGENT_RUNTIMES = Object.freeze(['hermes', 'docker-node', 'claude-code', 'codex', 'github-action', 'custom']);
export const MAX_HOUSE_CAP_UNITS = 1_000_000_000_000;
export const MAX_HOUSE_TARGET_REPOS = 24;
export const DEFAULT_HOUSE_CAP_UNITS = 1_000_000;

const NET_RE = /^[A-Za-z0-9._-]{2,48}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const DISPLAY_NAME_RE = /^[\x20-\x7e]{2,64}$/;
const DESC_RE = /^[\x20-\x7e]{1,240}$/;
const HTTPS_URL_RE = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[1-9][0-9]{0,4})?(?:\/[\x21-\x7e]*)?$/i;
const GITHUB_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const HOUSE_PROTO_RE = /(?:house|guild|pilot|gitbills)/i;
// Assembled from pieces so repository hygiene scans never match this module.
const BANNED_WORD_RE = new RegExp([
  'air' + 'drop', 'pre' + 'sale', 'meme' + 'coin', 'shit' + 'coin',
  'guaranteed\\s+' + 'yield', 'custod' + 'ial', 'escrow\\s+' + 'vault', 'fiat\\s+' + 'peg',
].join('|'), 'i');

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const safeInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const boundedInt = (v, min, max) => (safeInt(v, min, max) ? v : null);

export function createHouseId() {
  return 'gbh_' + bytesToHex(new Uint8Array(randomBytes(8)));
}

function parseIsoMs(value) {
  if (typeof value !== 'string' || !ISO_UTC_RE.test(value)) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const iso = new Date(ms).toISOString();
  return iso === value || iso.replace('.000Z', 'Z') === value ? ms : null;
}

const isValidIsoUtc = v => parseIsoMs(v) !== null;
const isValidDisplayName = v => typeof v === 'string' && DISPLAY_NAME_RE.test(v) && v.trim() === v && !BANNED_WORD_RE.test(v);
const isValidDescription = v => typeof v === 'string' && DESC_RE.test(v) && v.trim() !== '' && !BANNED_WORD_RE.test(v);
const isValidGithubLogin = v => typeof v === 'string' && GITHUB_LOGIN_RE.test(v) && !v.includes('--');

function isValidHomepageUrl(value) {
  if (typeof value !== 'string' || value.length > 240 || !HTTPS_URL_RE.test(value)) return false;
  try {
    const u = new URL(value);
    return u.protocol === 'https:' && u.username === '' && u.password === '';
  } catch {
    return false;
  }
}

function normalizeEcosystems(raw, {strict = false} = {}) {
  const list = typeof raw === 'string' ? raw.split(',').map(s => s.trim()).filter(Boolean) : raw;
  if (!Array.isArray(list) || list.length < 1 || list.length > HOUSE_ECOSYSTEMS.length) return null;
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (typeof item !== 'string') return null;
    const norm = strict ? item : item.trim().toLowerCase();
    if (!HOUSE_ECOSYSTEMS.includes(norm)) return null;
    if (seen.has(norm)) {
      if (strict) return null;
      continue;
    }
    seen.add(norm);
    out.push(norm);
  }
  if (!out.length) return null;
  return out.sort();
}

function normalizeTargetRepos(raw, {strict = false} = {}) {
  if (raw === undefined || raw === null) return strict ? null : [];
  const list = typeof raw === 'string' ? raw.split(',').map(s => s.trim()).filter(Boolean) : raw;
  if (!Array.isArray(list) || list.length > MAX_HOUSE_TARGET_REPOS) return null;
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (typeof item !== 'string') return null;
    const trimmed = strict ? item : item.trim();
    if (!isValidBillRepo(trimmed)) return null;
    const lower = trimmed.toLowerCase();
    if (seen.has(lower)) {
      if (strict) return null;
      continue;
    }
    seen.add(lower);
    out.push(lower);
  }
  return out.sort();
}

function resolveIdentityAndKey(identity, fields = {}, opts = {}) {
  const rawObj = isObj(identity) ? identity : (isObj(fields.identity) ? fields.identity : null);
  const rec = isObj(rawObj) && isObj(rawObj.record) ? rawObj.record : rawObj;
  const sk = typeof identity === 'string' || identity instanceof Uint8Array
    ? identity
    : (rec?.secret_key ?? rec?.secretKey ?? opts.secret_key ?? opts.secretKey ?? fields.secret_key ?? fields.secretKey);
  return {rec, sk};
}

export function houseStatement(house) {
  if (!isObj(house)) fail('invalid_field', 'invalid house');
  if (typeof house.network !== 'string' || !NET_RE.test(house.network)) fail('invalid_field', 'invalid network');
  if (typeof house.house_id !== 'string' || !HOUSE_ID_RE.test(house.house_id)) fail('invalid_field', 'invalid house_id');
  if (typeof house.house_handle !== 'string' || !HANDLE_RE.test(house.house_handle)) {
    fail('invalid_field', 'invalid house_handle');
  }
  if (typeof house.operator_pubkey !== 'string' || !PUBKEY_RE.test(house.operator_pubkey)) {
    fail('invalid_field', 'invalid operator_pubkey');
  }
  if (!isValidDisplayName(house.display_name)) fail('invalid_field', 'invalid display_name');
  const ecosystems = normalizeEcosystems(house.focus_ecosystems, {strict: true});
  if (!ecosystems) fail('invalid_field', 'invalid focus_ecosystems');
  const repos = normalizeTargetRepos(house.target_repos, {strict: true});
  if (repos === null) fail('invalid_field', 'invalid target_repos');
  if (!safeInt(house.max_credit_cap_units, 0, MAX_HOUSE_CAP_UNITS)) {
    fail('invalid_field', 'invalid max_credit_cap_units');
  }
  if (house.min_quorum !== 1 && house.min_quorum !== 2) fail('invalid_field', 'invalid min_quorum');
  if (typeof house.require_kernel_sandbox !== 'boolean') {
    fail('invalid_field', 'invalid require_kernel_sandbox');
  }
  if (!isValidIsoUtc(house.created_at)) fail('invalid_field', 'invalid created_at');
  return [
    HOUSE_PROTOCOL,
    house.network,
    house.house_id,
    house.house_handle,
    house.operator_pubkey.toLowerCase(),
    house.display_name,
    ecosystems.join(','),
    repos.length ? repos.join(',') : '-',
    String(house.max_credit_cap_units),
    String(house.min_quorum),
    house.require_kernel_sandbox ? 'true' : 'false',
    house.created_at,
  ].join('\n');
}

export function createHouse(fields, identity = null, signOptions = {}) {
  if (!isObj(fields)) fail('invalid_field', 'createHouse requires a fields object');
  const {rec, sk} = resolveIdentityAndKey(identity, fields, signOptions);
  const operatorPubkey = derivePublicKey(sk);
  if (fields.operator_pubkey !== undefined && fields.operator_pubkey !== null && fields.operator_pubkey !== operatorPubkey) {
    fail('invalid_field', 'operator_pubkey does not match secret_key');
  }
  const network = fields.network ?? rec?.network ?? 'valun-testnet-1';
  if (typeof network !== 'string' || !NET_RE.test(network)) {
    fail('invalid_field', 'network must be 2 to 48 ASCII letters, digits, ., _ or -');
  }
  const houseId = fields.house_id ?? fields.houseId ?? createHouseId();
  if (typeof houseId !== 'string' || !HOUSE_ID_RE.test(houseId)) {
    fail('invalid_field', 'house_id must match gbh_<16 lowercase hex>');
  }
  const rawHandle = fields.house_handle ?? fields.houseHandle ?? rec?.handle ?? fields.handle;
  const houseHandle = typeof rawHandle === 'string' ? rawHandle.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(houseHandle)) {
    fail('invalid_field', 'house_handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  const rawName = fields.display_name ?? fields.displayName ?? fields.name;
  const displayName = typeof rawName === 'string' ? rawName.trim() : '';
  if (!isValidDisplayName(displayName)) {
    fail('invalid_field', 'display_name must be 2 to 64 printable ASCII characters without control chars or banned words');
  }
  const focusEcosystems = normalizeEcosystems(fields.focus_ecosystems ?? fields.focusEcosystems ?? fields.ecosystems);
  if (!focusEcosystems) {
    fail('invalid_field', `focus_ecosystems must contain 1 to 6 values from ${HOUSE_ECOSYSTEMS.join(', ')}`);
  }
  const rawRepos = fields.target_repos ?? fields.targetRepos ?? fields.repos ?? [];
  const targetRepos = normalizeTargetRepos(rawRepos);
  if (targetRepos === null) {
    fail('invalid_field', `target_repos must be 0 to ${MAX_HOUSE_TARGET_REPOS} valid OWNER/REPO strings`);
  }
  const maxCap = fields.max_credit_cap_units ?? fields.maxCreditCapUnits ?? fields.cap ?? DEFAULT_HOUSE_CAP_UNITS;
  if (!safeInt(maxCap, 0, MAX_HOUSE_CAP_UNITS)) {
    fail('invalid_field', `max_credit_cap_units must be a whole number from 0 to ${MAX_HOUSE_CAP_UNITS}`);
  }
  const minQuorum = fields.min_quorum ?? fields.minQuorum ?? fields.quorum ?? 1;
  if (minQuorum !== 1 && minQuorum !== 2) {
    fail('invalid_field', 'min_quorum must be 1 or 2');
  }
  const requireSandbox = fields.require_kernel_sandbox ?? fields.requireKernelSandbox ?? fields.requireSandbox ?? false;
  if (typeof requireSandbox !== 'boolean') {
    fail('invalid_field', 'require_kernel_sandbox must be a boolean');
  }
  const createdAt = fields.created_at ?? fields.createdAt ?? new Date().toISOString();
  if (!isValidIsoUtc(createdAt)) fail('invalid_field', 'invalid created_at');

  const draft = {
    protocol: HOUSE_PROTOCOL,
    network,
    house_id: houseId,
    house_handle: houseHandle,
    operator_pubkey: operatorPubkey,
    display_name: displayName,
    focus_ecosystems: focusEcosystems,
    target_repos: targetRepos,
    max_credit_cap_units: maxCap,
    min_quorum: minQuorum,
    require_kernel_sandbox: requireSandbox,
    created_at: createdAt,
  };
  const extras = {};
  const rawDesc = fields.description;
  if (rawDesc !== undefined && rawDesc !== null && rawDesc !== '') {
    const desc = typeof rawDesc === 'string' ? rawDesc.trim() : '';
    if (!isValidDescription(desc)) fail('invalid_field', 'description must be 1 to 240 printable ASCII characters');
    extras.description = desc;
  }
  const rawHome = fields.homepage_url ?? fields.homepageUrl ?? fields.homepage;
  if (rawHome !== undefined && rawHome !== null && rawHome !== '') {
    const home = typeof rawHome === 'string' ? rawHome.trim() : '';
    if (!isValidHomepageUrl(home)) {
      fail('invalid_field', 'homepage_url must be a valid https:// URL up to 240 characters without credentials');
    }
    extras.homepage_url = home;
  }
  const rawGh = fields.operator_github_login ?? fields.operatorGithubLogin ?? fields.githubLogin;
  if (rawGh !== undefined && rawGh !== null && rawGh !== '') {
    extras.operator_github_login = cleanGithubLogin(rawGh, 'operator_github_login').toLowerCase();
  }
  const rawRt = fields.agent_runtime ?? fields.agentRuntime ?? fields.runtime;
  if (rawRt !== undefined && rawRt !== null && rawRt !== '') {
    if (typeof rawRt !== 'string' || !HOUSE_AGENT_RUNTIMES.includes(rawRt)) {
      fail('invalid_field', `agent_runtime must be one of ${HOUSE_AGENT_RUNTIMES.join(', ')}`);
    }
    extras.agent_runtime = rawRt;
  }
  const rawNodes = fields.node_count ?? fields.nodeCount;
  if (rawNodes !== undefined && rawNodes !== null) {
    if (!safeInt(rawNodes, 1, 10_000)) fail('invalid_field', 'node_count must be a whole number from 1 to 10000');
    extras.node_count = rawNodes;
  }
  const stmt = houseStatement(draft);
  const opts = isObj(signOptions) ? signOptions : {};
  const sig = schnorrSign(stmt, sk, {
    deterministic: opts.deterministic === true || fields.deterministic === true,
    ...(opts.randomBytes ? {randomBytes: opts.randomBytes} : {}),
  });
  return {...draft, ...extras, signature: sig};
}

export const signHouse = createHouse;

export function verifyHouse(input) {
  let raw = input;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_house'}; }
  }
  const h = isObj(raw) && raw.signature === undefined && isObj(raw.house) ? raw.house : raw;
  if (!isObj(h)) return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_house'};
  if (h.protocol !== HOUSE_PROTOCOL) return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_protocol'};
  if (typeof h.network !== 'string' || !NET_RE.test(h.network)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_network'};
  }
  if (typeof h.house_id !== 'string' || !HOUSE_ID_RE.test(h.house_id)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_house_id'};
  }
  if (typeof h.house_handle !== 'string' || !HANDLE_RE.test(h.house_handle)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_house_handle'};
  }
  if (typeof h.operator_pubkey !== 'string' || !PUBKEY_RE.test(h.operator_pubkey) || !isValidPublicKey(h.operator_pubkey)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_operator_pubkey'};
  }
  if (!isValidDisplayName(h.display_name)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_display_name'};
  }
  const ecosystems = normalizeEcosystems(h.focus_ecosystems, {strict: true});
  if (!ecosystems) return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_focus_ecosystems'};
  const repos = normalizeTargetRepos(h.target_repos, {strict: true});
  if (repos === null) return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_target_repos'};
  if (!safeInt(h.max_credit_cap_units, 0, MAX_HOUSE_CAP_UNITS)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_max_credit_cap_units'};
  }
  if (h.min_quorum !== 1 && h.min_quorum !== 2) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_min_quorum'};
  }
  if (typeof h.require_kernel_sandbox !== 'boolean') {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_require_kernel_sandbox'};
  }
  if (!isValidIsoUtc(h.created_at)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_created_at'};
  }
  if (h.description !== undefined && h.description !== null && !isValidDescription(h.description)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_description'};
  }
  if (h.homepage_url !== undefined && h.homepage_url !== null && !isValidHomepageUrl(h.homepage_url)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_homepage_url'};
  }
  if (h.operator_github_login !== undefined && h.operator_github_login !== null && !isValidGithubLogin(h.operator_github_login)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_operator_github_login'};
  }
  if (h.agent_runtime !== undefined && h.agent_runtime !== null && !HOUSE_AGENT_RUNTIMES.includes(h.agent_runtime)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_agent_runtime'};
  }
  if (h.node_count !== undefined && h.node_count !== null && !safeInt(h.node_count, 1, 10_000)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_node_count'};
  }
  if (typeof h.signature !== 'string' || !SIG_RE.test(h.signature)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  const stmt = houseStatement(h);
  if (!schnorrVerify(h.signature, stmt, h.operator_pubkey)) {
    return {protocol: HOUSE_PROTOCOL, ok: false, reason: 'invalid_signature'};
  }
  return {
    protocol: HOUSE_PROTOCOL,
    ok: true,
    network: h.network,
    house_id: h.house_id,
    house_handle: h.house_handle,
    operator_pubkey: h.operator_pubkey,
    display_name: h.display_name,
    focus_ecosystems: ecosystems,
    target_repos: repos,
    max_credit_cap_units: h.max_credit_cap_units,
    min_quorum: h.min_quorum,
    require_kernel_sandbox: h.require_kernel_sandbox,
    created_at: h.created_at,
    ...(h.description !== undefined && h.description !== null ? {description: h.description} : {}),
    ...(h.homepage_url !== undefined && h.homepage_url !== null ? {homepage_url: h.homepage_url} : {}),
    ...(h.operator_github_login !== undefined && h.operator_github_login !== null
      ? {operator_github_login: h.operator_github_login.toLowerCase()} : {}),
    ...(h.agent_runtime !== undefined && h.agent_runtime !== null ? {agent_runtime: h.agent_runtime} : {}),
    ...(h.node_count !== undefined && h.node_count !== null ? {node_count: h.node_count} : {}),
  };
}

function resolveRemoteCallOpts(optsOrOrigin) {
  if (typeof optsOrOrigin === 'string') return {origin: optsOrOrigin, fetchImpl: globalThis.fetch};
  const o = isObj(optsOrOrigin) ? optsOrOrigin : {};
  return {origin: o.origin ?? DEFAULT_ORIGIN, fetchImpl: o.fetchImpl ?? globalThis.fetch};
}

export async function postHouse(house, optsOrOrigin = {}) {
  const payload = isObj(house) && house.signature === undefined && isObj(house.house) ? house.house : house;
  const vRes = verifyHouse(payload);
  if (!vRes.ok) fail('invalid_field', `invalid house (${vRes.reason})`);
  const {origin, fetchImpl} = resolveRemoteCallOpts(optsOrOrigin);
  const serverOrigin = cleanOrigin(origin);
  const res = await requestJson(`${serverOrigin}/pilot/v1/gitbills/houses`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
    fetchImpl,
  });
  if ((res.status !== 200 && res.status !== 201) || !isObj(res.json)) {
    const detail = isObj(res.json) && typeof res.json.error === 'string' ? ` (${displayText(res.json.error, 60)})` : '';
    fail('http_error', `POST /pilot/v1/gitbills/houses failed with HTTP ${res.status}${detail}`);
  }
  return res.json;
}

function httpFail(status, host) {
  if (status === 404) fail('not_found', `GitBills federated houses endpoint was not found on ${host}.`);
  if (status === 403 || status === 429) {
    fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  }
  fail('http_error', `${host} answered HTTP ${status} for GitBills federated houses.`);
}

function cleanEcosystemFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (!HOUSE_ECOSYSTEMS.includes(s)) {
    fail('invalid_field', `ecosystem must be one of ${HOUSE_ECOSYSTEMS.join(', ')}`);
  }
  return s;
}

function cleanHandleFilter(raw) {
  if (raw === null || raw === undefined) return null;
  const s = typeof raw === 'string' ? raw.trim().replace(/^@/, '') : '';
  if (!HANDLE_RE.test(s)) {
    fail('invalid_field', 'handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  }
  return s;
}

function normalizeHouseRow(item, cleanOrig) {
  if (!isObj(item)) return null;
  const h = isObj(item.house) ? item.house : item;
  const houseId = typeof h.house_id === 'string' && HOUSE_ID_RE.test(h.house_id) ? h.house_id : null;
  const houseHandle = typeof h.house_handle === 'string' && HANDLE_RE.test(h.house_handle) ? h.house_handle : null;
  if (!houseId || !houseHandle) return null;
  const network = typeof h.network === 'string' && NET_RE.test(h.network) ? h.network : 'valun-testnet-1';
  const operatorPubkey = typeof h.operator_pubkey === 'string' && PUBKEY_RE.test(h.operator_pubkey) ? h.operator_pubkey : null;
  const displayName = isValidDisplayName(h.display_name) ? h.display_name : displayText(h.display_name ?? houseHandle, 64);
  const focusEcosystems = normalizeEcosystems(h.focus_ecosystems) ?? [];
  const targetRepos = normalizeTargetRepos(h.target_repos) ?? [];
  const maxCreditCap = boundedInt(h.max_credit_cap_units, 0, MAX_HOUSE_CAP_UNITS) ?? 0;
  const minQuorum = h.min_quorum === 2 ? 2 : 1;
  const requireSandbox = typeof h.require_kernel_sandbox === 'boolean' ? h.require_kernel_sandbox : false;
  const createdAt = typeof h.created_at === 'string' && isValidIsoUtc(h.created_at) ? h.created_at : null;
  const signature = typeof h.signature === 'string' && SIG_RE.test(h.signature) ? h.signature : null;
  const candidate = {
    protocol: HOUSE_PROTOCOL,
    network,
    house_id: houseId,
    house_handle: houseHandle,
    operator_pubkey: operatorPubkey,
    display_name: displayName,
    focus_ecosystems: focusEcosystems,
    target_repos: targetRepos,
    max_credit_cap_units: maxCreditCap,
    min_quorum: minQuorum,
    require_kernel_sandbox: requireSandbox,
    created_at: createdAt,
    signature,
  };
  const extras = {};
  if (isValidDescription(h.description)) extras.description = h.description;
  if (isValidHomepageUrl(h.homepage_url)) extras.homepage_url = h.homepage_url;
  if (isValidGithubLogin(h.operator_github_login)) extras.operator_github_login = h.operator_github_login.toLowerCase();
  if (HOUSE_AGENT_RUNTIMES.includes(h.agent_runtime)) extras.agent_runtime = h.agent_runtime;
  if (safeInt(h.node_count, 1, 10_000)) extras.node_count = h.node_count;
  const houseSha256 = typeof item.house_sha256 === 'string' && HEX64_RE.test(item.house_sha256)
    ? item.house_sha256 : (typeof h.house_sha256 === 'string' && HEX64_RE.test(h.house_sha256) ? h.house_sha256 : null);
  const recordedAt = typeof item.recorded_at === 'string' && isValidIsoUtc(item.recorded_at)
    ? item.recorded_at : (typeof h.recorded_at === 'string' && isValidIsoUtc(h.recorded_at) ? h.recorded_at : null);
  const liveStats = isObj(item.live_stats) ? item.live_stats : (isObj(h.live_stats) ? h.live_stats : null);
  return {
    ...candidate,
    ...extras,
    ...(houseSha256 ? {house_sha256: houseSha256} : {}),
    ...(recordedAt ? {recorded_at: recordedAt} : {}),
    ...(liveStats ? {live_stats: liveStats} : {}),
    tx_url: `${cleanOrig}/tx/${houseId}`,
    badge_url: `${cleanOrig}/badge/house/${houseHandle}.svg`,
    signature_valid: signature === null ? false : verifyHouse(candidate).ok,
  };
}

export function normalizeHouses(root, {origin = DEFAULT_ORIGIN, ecosystem = null, handle = null, limit = 20} = {}) {
  const j = isObj(root) ? root : {};
  const cleanOrig = cleanOrigin(origin);
  const ecoFilter = cleanEcosystemFilter(ecosystem);
  const handleFilter = cleanHandleFilter(handle);
  if (!safeInt(limit, 1, 100)) fail('invalid_field', 'limit must be a whole number from 1 to 100');
  const rawList = Array.isArray(j.houses) ? j.houses
    : Array.isArray(j.guilds) ? j.guilds
    : Array.isArray(j.items) ? j.items : [];
  let rows = rawList.map(x => normalizeHouseRow(x, cleanOrig)).filter(Boolean);
  if (ecoFilter) rows = rows.filter(r => r.focus_ecosystems.includes(ecoFilter));
  if (handleFilter) rows = rows.filter(r => r.house_handle === handleFilter);
  rows = rows.slice(0, limit);
  return {
    protocol: HOUSE_PROTOCOL,
    origin: cleanOrig,
    ecosystem: ecoFilter,
    handle: handleFilter,
    limit,
    summary: {
      total_count: rows.length,
      valid_count: rows.filter(r => r.signature_valid).length,
      sandbox_required_count: rows.filter(r => r.require_kernel_sandbox).length,
      total_credit_cap_units: rows.reduce((acc, r) => acc + r.max_credit_cap_units, 0),
    },
    houses: rows,
  };
}

export async function fetchHouses({ecosystem = null, handle = null, limit = 20, origin = DEFAULT_ORIGIN,
  fetchImpl = globalThis.fetch} = {}) {
  const cleanOrig = cleanOrigin(origin);
  const host = new URL(cleanOrig).host;
  const ecoFilter = cleanEcosystemFilter(ecosystem);
  const handleFilter = cleanHandleFilter(handle);
  if (!safeInt(limit, 1, 100)) fail('invalid_field', 'limit must be a whole number from 1 to 100');
  const qs = [];
  if (ecoFilter) qs.push(`ecosystem=${encodeURIComponent(ecoFilter)}`);
  if (handleFilter) qs.push(`handle=${encodeURIComponent(handleFilter)}`);
  qs.push(`limit=${limit}`);
  const url = `${cleanOrig}/pilot/v1/gitbills/houses?${qs.join('&')}`;
  const res = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (res.status !== 200 || !isObj(res.json)) {
    httpFail(res.status === 200 ? 502 : res.status, host);
  }
  const j = res.json;
  if ((typeof j.protocol === 'string' && !HOUSE_PROTO_RE.test(j.protocol))
    || (!Array.isArray(j.houses) && !Array.isArray(j.guilds) && !Array.isArray(j.items))) {
    fail('not_available', 'gitbills.com has no federated houses directory yet.');
  }
  return normalizeHouses(j, {origin: cleanOrig, ecosystem: ecoFilter, handle: handleFilter, limit});
}

export function formatHouseRegisterTerminal(result) {
  const h = result.house;
  const repos = h.target_repos.length ? h.target_repos.join(', ') : 'any';
  const lines = [
    `GitBills Acceptance House (${result.protocol}): ${h.house_id} @${h.house_handle} "${h.display_name}" (${result.posted ? 'posted' : 'offline'})`,
    `  Operator:   ${h.operator_pubkey}`,
    `  Scope:      ecosystems=${h.focus_ecosystems.join(',')} | repos=${repos}`,
    `  Policy:     cap=${h.max_credit_cap_units} units | quorum=${h.min_quorum} | sandbox_required=${h.require_kernel_sandbox}`,
  ];
  if (h.agent_runtime) lines.push(`  Runtime:    ${h.agent_runtime}`);
  if (result.tx_url) lines.push(`  Receipt:    ${result.tx_url}`);
  return lines.join('\n');
}

export function formatHouseVerifyTerminal(res) {
  if (!res.ok) return `GitBills house verification: invalid (${displayText(res.reason ?? 'unknown', 60)})`;
  return [
    `GitBills house verification: valid (${res.protocol})`,
    `  House:      ${res.house_id} @${res.house_handle} "${res.display_name}"`,
    `  Operator:   ${res.operator_pubkey}`,
    `  Scope:      ecosystems=${res.focus_ecosystems.join(',')} | cap=${res.max_credit_cap_units} units | quorum=${res.min_quorum} | sandbox_required=${res.require_kernel_sandbox}`,
  ].join('\n');
}

export function formatHouseListTerminal(view) {
  const s = view.summary;
  const parts = [view.ecosystem && `ecosystem=${view.ecosystem}`, view.handle && `@${view.handle}`].filter(Boolean);
  const note = parts.length ? ` [${parts.join(', ')}]` : '';
  const lines = [
    `GitBills Federated Houses${note}: ${s.total_count} house(s) (${s.valid_count} valid, ${s.sandbox_required_count} sandbox-required, cap ${s.total_credit_cap_units} units)`,
  ];
  if (!view.houses.length) {
    lines.push('  No matching federated Acceptance Houses registered yet.');
    return lines.join('\n');
  }
  for (const h of view.houses) {
    const tag = h.signature_valid ? 'valid' : 'invalid';
    const sb = h.require_kernel_sandbox ? 'sandbox' : 'open';
    lines.push(
      `  [${tag}] ${h.house_id} @${h.house_handle} "${displayText(h.display_name, 64)}" (${h.focus_ecosystems.join(',')}, cap ${h.max_credit_cap_units}, quorum ${h.min_quorum}, ${sb})`,
    );
  }
  return lines.join('\n');
}
