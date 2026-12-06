// Online commands: bounded requests (no redirects, timeouts, byte caps) and views of checked fields only.
import {cleanLogin, cleanRepo, vouchCommand} from './vouch.js';
import {DEFAULT_ORIGIN} from './preflight.js';
import {decodeUtf8, displayText, mdCode, fail, GitBillsError} from './text.js';

export const VERSION = '0.1.0';
export const DEFAULT_GITHUB_API = 'https://api.github.com';
export const USER_AGENT = `gitbills-cli/${VERSION}`;
export const TIMEOUT_MS = 8000;
const MAX_JSON_BYTES = 2_097_152;
const SHA_RE = /^[0-9a-f]{40}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?$/;
const API_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~\/-]*)?$|^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~\/-]*)?$/;

/** The GitHub API base: https (any host, for GitHub Enterprise) or http on loopback, no trailing slash. */
export function cleanApiBase(value, fallback = DEFAULT_GITHUB_API) {
  const s = typeof value === 'string' ? value.trim().replace(/\/+$/, '') : '';
  return s && API_RE.test(s) ? s : fallback;
}

async function readCapped(res, maxBytes) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length > maxBytes) fail('response_too_large', `The answer is over ${maxBytes} bytes.`);
    return buf;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let n = 0;
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    n += value.length;
    if (n > maxBytes) {
      await reader.cancel().catch(() => {});
      fail('response_too_large', `The answer is over ${maxBytes} bytes.`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(n);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

/** One bounded request: {status, json, text}; throws timeout, network_error (redirects too) or response_too_large. */
export async function requestJson(url, {method = 'GET', body = null, headers = {}, timeoutMs = TIMEOUT_MS,
  maxBytes = MAX_JSON_BYTES, fetchImpl = globalThis.fetch} = {}) {
  const host = new URL(url).host;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    let res;
    try {
      res = await fetchImpl(url, {method, body, redirect: 'error', signal: ctl.signal,
        headers: {'user-agent': USER_AGENT, accept: 'application/json', ...headers}});
    } catch (e) {
      if (ctl.signal.aborted) fail('timeout', `No answer from ${host} within ${timeoutMs / 1000} s.`);
      fail('network_error', `Could not reach ${host} (redirects are refused).`);
    }
    let bytes;
    try {
      bytes = await readCapped(res, maxBytes);
    } catch (e) {
      if (e instanceof GitBillsError) throw e;
      fail(ctl.signal.aborted ? 'timeout' : 'network_error', `The answer from ${host} could not be read.`);
    }
    const text = decodeUtf8(bytes);
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    return {status: res.status, json, text};
  } finally {
    clearTimeout(timer);
  }
}

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
// An answer of the expected kind: its protocol (when it names one) matches, and it holds at least one expected field.
function expectShape(j, protocolRe, fields, what) {
  if ((typeof j.protocol === 'string' && !protocolRe.test(j.protocol)) || !fields.some(k => Object.hasOwn(j, k))) {
    fail('not_available', `gitbills.com has no ${what} yet.`);
  }
}
const githubHeaders = token => ({accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28',
  ...(token ? {authorization: `Bearer ${token}`} : {})});
function httpFail(status, host, what) {
  if (status === 404) fail('not_found', `${what} was not found on ${host} (or it is private).`);
  if (status === 403 || status === 429) fail('rate_limited', `${host} refused the request (HTTP ${status}): rate limited or forbidden; retry shortly.`);
  fail('http_error', `${host} answered HTTP ${status} for ${what}.`);
}

// policy OWNER/REPO: gitbills.com's copy of the repository's AGENTS.md, else the default branch's through the GitHub API.
export async function fetchRemotePolicy(repo, {origin = DEFAULT_ORIGIN, githubApi = DEFAULT_GITHUB_API, token = null, fetchImpl} = {}) {
  const slug = cleanRepo(repo);
  const url = `${origin}/api/v1/policy/${slug}`;
  try {
    const r = await requestJson(url, {fetchImpl, maxBytes: 524_288});
    if (r.status === 200 && isObj(r.json) && typeof r.json.agents_md === 'string' && r.json.agents_md.length <= 262_144) {
      return {repo: slug, source: url, text: r.json.agents_md};
    }
  } catch (e) {
    if (!(e instanceof GitBillsError)) throw e;
  }
  const api = `${githubApi}/repos/${slug}/contents/AGENTS.md`;
  const g = await requestJson(api, {fetchImpl, headers: githubHeaders(token), maxBytes: 524_288});
  if (g.status === 404) return {repo: slug, source: `https://github.com/${slug}`, text: null};
  if (g.status !== 200) httpFail(g.status, new URL(api).host, `${slug} AGENTS.md`);
  if (!isObj(g.json) || g.json.type !== 'file' || g.json.encoding !== 'base64' || typeof g.json.content !== 'string') {
    fail('invalid_response', `${slug} AGENTS.md is not a regular file on the default branch.`);
  }
  const bytes = Buffer.from(g.json.content.replace(/\s+/g, ''), 'base64');
  if (bytes.length > 262_144) fail('response_too_large', `${slug} AGENTS.md is over 262144 bytes.`);
  return {repo: slug, source: `https://github.com/${slug}/blob/HEAD/AGENTS.md`, text: decodeUtf8(bytes)};
}

// triage OWNER/REPO
export const TRIAGE_BUCKETS = Object.freeze([
  ['ready_for_review', 'Ready for review'],
  ['needs_vouch', 'Needs vouch'],
  ['batch_or_defer', 'Batch / defer'],
  ['attention_required', 'Attention required'],
]);
const BUCKET_ALIASES = {
  ready_for_review: 'ready_for_review', attention_required: 'attention_required',
  newcomers_awaiting_vouch: 'needs_vouch', needs_vouch_or_bond: 'needs_vouch', needs_vouch: 'needs_vouch',
  batch_triage_bursts_and_vendors: 'batch_or_defer', batch_or_defer: 'batch_or_defer',
};
const aliasOf = id => (typeof id === 'string' && Object.hasOwn(BUCKET_ALIASES, id) ? BUCKET_ALIASES[id] : undefined);
const prNumberOf = v => (Number.isSafeInteger(v) && v > 0 ? v : null);
const loginOf = v => {
  const s = typeof v === 'string' ? v : isObj(v) && typeof v.login === 'string' ? v.login : '';
  return LOGIN_RE.test(s) ? s : null;
};
const codeList = v => (Array.isArray(v) ? v.filter(x => typeof x === 'string' && /^[a-z0-9_]{1,64}$/.test(x)).slice(0, 8) : []);
const shaOf = v => (typeof v === 'string' && SHA_RE.test(v.toLowerCase()) ? v.toLowerCase() : null);

/** A triage answer (gitbills.com's buckets and rows) as gitbills-triage/1: four buckets of checked rows. */
export function normalizeTriage(json, repo, sourceUrl) {
  const j = isObj(json) ? json : {};
  const buckets = Object.fromEntries(TRIAGE_BUCKETS.map(([id]) => [id, []]));
  const byNumber = new Map();
  if (isObj(j.buckets)) {
    for (const [id, list] of Object.entries(j.buckets)) {
      const b = aliasOf(id);
      if (b && Array.isArray(list)) for (const n of list) if (prNumberOf(n)) byNumber.set(n, b);
    }
  }
  const rows = Array.isArray(j.prs) ? j.prs : [];
  const seen = new Set();
  for (const row of rows.slice(0, 100)) {
    if (!isObj(row)) continue;
    const number = prNumberOf(row.pr_number ?? row.number);
    if (number === null || seen.has(number)) continue;
    const bucket = aliasOf(row.bucket) ?? byNumber.get(number);
    if (!bucket) continue;
    seen.add(number);
    const head = shaOf(row.head_sha ?? (isObj(row.head) ? row.head.sha : null));
    buckets[bucket].push({
      number,
      title: displayText(typeof row.title === 'string' ? row.title : '', 120),
      author: loginOf(row.author ?? row.user),
      reasons: [...new Set([...codeList(row.bucket_reasons ?? row.reasons ?? row.attention_reasons), ...codeList(row.queue_flags)])],
      head_sha: head,
      vouch_command: bucket === 'needs_vouch' && head ? vouchCommand(head) : null,
    });
  }
  for (const [n, b] of byNumber) {
    if (!seen.has(n)) buckets[b].push({number: n, title: '', author: null, reasons: [], head_sha: null, vouch_command: null});
  }
  const skipped = (Array.isArray(j.skipped_too_large) ? j.skipped_too_large : [])
    .map(s => prNumberOf(isObj(s) ? s.pr_number ?? s.number : s)).filter(n => n !== null).slice(0, 50);
  const summary = isObj(j.summary) ? j.summary : {};
  const scanned = prNumberOf(summary.total_scanned) ?? Object.values(buckets).reduce((n, b) => n + b.length, 0);
  return {protocol: 'gitbills-triage/1', repo, source_url: sourceUrl, scanned, buckets, skipped_too_large: skipped};
}

export async function fetchTriage(repo, {origin = DEFAULT_ORIGIN, limit = 12, fetchImpl} = {}) {
  const slug = cleanRepo(repo);
  const post = `${origin}/pilot/v1/gate/triage-repo`;
  let r = await requestJson(post, {method: 'POST', fetchImpl, timeoutMs: 60_000,
    headers: {'content-type': 'application/json'}, body: JSON.stringify({repo: slug, limit})});
  if (r.status === 404 || r.status === 405) r = await requestJson(`${origin}/${slug}?format=json&limit=${limit}`, {fetchImpl, timeoutMs: 60_000});
  if (r.status !== 200 || !isObj(r.json)) httpFail(r.status === 200 ? 502 : r.status, new URL(origin).host, `the ${slug} triage`);
  expectShape(r.json, /triage/, ['prs', 'buckets'], `triage of ${slug}`);
  return normalizeTriage(r.json, slug, `${origin}/${slug}`);
}

/** Head commits for the rows in Needs vouch that came without one (GitHub's pull request API, at most `max`). */
export async function fillHeadShas(triage, {githubApi = DEFAULT_GITHUB_API, token = null, fetchImpl, max = 10} = {}) {
  const missing = triage.buckets.needs_vouch.filter(r => !r.head_sha).slice(0, max);
  await Promise.all(missing.map(async row => {
    try {
      row.head_sha = await fetchPrHead(triage.repo, row.number, {githubApi, token, fetchImpl});
      row.vouch_command = vouchCommand(row.head_sha);
    } catch { /* left without a command: gitbills receipt names the head */ }
  }));
  return triage;
}

export async function fetchPrHead(repo, number, {githubApi = DEFAULT_GITHUB_API, token = null, fetchImpl} = {}) {
  const url = `${githubApi}/repos/${cleanRepo(repo)}/pulls/${number}`;
  const r = await requestJson(url, {fetchImpl, headers: githubHeaders(token)});
  if (r.status !== 200) httpFail(r.status, new URL(url).host, `${repo}#${number}`);
  const sha = shaOf(isObj(r.json) && isObj(r.json.head) ? r.json.head.sha : null);
  if (!sha) fail('invalid_response', `${repo}#${number} came without a head commit.`);
  return sha;
}

const ghPull = (repo, n) => `https://github.com/${repo}/pull/${n}`;
export function formatTriageTerminal(t) {
  const lines = [`GitBills triage: ${t.repo}, ${t.scanned} open pull request(s) scanned`];
  for (const [id, label] of TRIAGE_BUCKETS) {
    const rows = t.buckets[id];
    lines.push(`  ${label} (${rows.length})`);
    for (const r of rows) {
      const by = r.author ? ` by @${r.author}` : '';
      const why = r.reasons.length ? ` (${r.reasons.join(', ')})` : '';
      lines.push(`    #${r.number}${r.title ? ` ${r.title}` : ''}${by}${why}`);
      if (id === 'needs_vouch') {
        lines.push(r.vouch_command ? `      ${r.vouch_command}` : `      gitbills receipt ${t.repo}#${r.number} (names the head commit to vouch for)`);
      }
    }
  }
  if (t.skipped_too_large.length) lines.push(`  Too large to scan: ${t.skipped_too_large.map(n => `#${n}`).join(', ')}`);
  lines.push(`  Live queue: ${t.source_url}`);
  return lines.join('\n');
}

export function formatTriageMarkdown(t) {
  const out = [`### GitBills triage: ${mdCode(t.repo)}`, '', `${t.scanned} open pull request(s) scanned.`, '',
    '| Bucket | Pull requests |', '|---|---|'];
  for (const [id, label] of TRIAGE_BUCKETS) {
    const rows = t.buckets[id];
    out.push(`| ${label} (${rows.length}) | ${rows.map(r => `[#${r.number}](${ghPull(t.repo, r.number)})`).join(', ') || '-'} |`);
  }
  const vouch = t.buckets.needs_vouch.filter(r => r.vouch_command);
  if (vouch.length) {
    out.push('', 'Vouch commands (a maintainer comments one after reviewing that exact commit):', '');
    for (const r of vouch) out.push(`- [#${r.number}](${ghPull(t.repo, r.number)}) ${mdCode(r.title || '?', 80)}: \`${r.vouch_command}\``);
  }
  const attention = t.buckets.attention_required;
  if (attention.length) {
    out.push('', 'Attention required:', '');
    for (const r of attention) out.push(`- [#${r.number}](${ghPull(t.repo, r.number)}) ${mdCode(r.title || '?', 80)}: ${r.reasons.map(x => mdCode(x)).join(', ') || 'see the receipt'}`);
  }
  if (t.skipped_too_large.length) out.push('', `Too large to scan: ${t.skipped_too_large.map(n => `[#${n}](${ghPull(t.repo, n)})`).join(', ')}`);
  out.push('', `[Live queue on GitBills](${t.source_url})`);
  return out.join('\n');
}

// receipt OWNER/REPO#N
const VERDICT_RE = /^[a-z_]{1,48}$/;
const sameOrigin = (url, origin) => typeof url === 'string' && url.startsWith(`${origin}/`) && /^[A-Za-z0-9:\/._~%?=&-]{1,400}$/.test(url);

/** A receipt answer as gitbills-receipt/1: checked fields only, URLs rebuilt from the repository and number. */
export function normalizeReceipt(json, repo, number, origin) {
  const j = isObj(json) ? json : {};
  const sec = isObj(j.security) ? j.security : {};
  const l1 = isObj(j.layer1) ? j.layer1 : isObj(j.slop) ? j.slop : {};
  const standing = isObj(j.standing) ? j.standing : {};
  const head = shaOf(j.head_sha);
  const verdict = typeof j.verdict === 'string' && VERDICT_RE.test(j.verdict) ? j.verdict : 'unknown';
  const open = j.state === 'open' && j.merged !== true;
  const receiptUrl = `${origin}/${repo}/pull/${number}`;
  return {
    protocol: 'gitbills-receipt/1',
    repo,
    pr_number: number,
    receipt_url: receiptUrl,
    pr_url: ghPull(repo, number),
    verdict,
    verdict_label: displayText(typeof j.verdict_label === 'string' ? j.verdict_label : '', 80),
    reasons: codeList(j.attention_reasons),
    state: j.merged === true ? 'merged' : typeof j.state === 'string' && /^(?:open|closed)$/.test(j.state) ? j.state : 'unknown',
    title: displayText(typeof j.title === 'string' ? j.title : '', 120),
    author: loginOf(j.author),
    head_sha: head,
    risk_grade: typeof sec.risk_grade === 'string' && /^[A-F]$/.test(sec.risk_grade) ? sec.risk_grade : '?',
    signal_count: prNumberOf(sec.signal_count) ?? 0,
    slop_score: Number.isSafeInteger(l1.score) ? l1.score : null,
    standing: displayText(typeof standing.label === 'string' ? standing.label : typeof j.standing === 'string' ? j.standing : '', 60),
    vouch_command: open && head && verdict === 'awaiting_maintainer_vouch' ? vouchCommand(head) : null,
    badge_svg_url: `${origin}/og/pr/${repo}/${number}.svg`,
    badge_png_url: sameOrigin(j.og_png_url, origin) ? j.og_png_url : sameOrigin(j.badge_png_url, origin) ? j.badge_png_url : null,
  };
}

export async function fetchReceipt(repo, number, {origin = DEFAULT_ORIGIN, fetchImpl} = {}) {
  const slug = cleanRepo(repo);
  const url = `${origin}/${slug}/pull/${number}?format=json`;
  const r = await requestJson(url, {fetchImpl, timeoutMs: 30_000});
  if (r.status !== 200 || !isObj(r.json)) httpFail(r.status === 200 ? 502 : r.status, new URL(origin).host, `${slug}#${number}`);
  expectShape(r.json, /receipt/, ['verdict'], `receipt for ${slug}#${number}`);
  return normalizeReceipt(r.json, slug, number, origin);
}

const badgeMarkdown = r => [`[![GitBills receipt](${r.badge_svg_url})](${r.receipt_url})`,
  ...(r.badge_png_url ? [`[![GitBills receipt](${r.badge_png_url})](${r.receipt_url})`] : [])];
export function formatReceiptTerminal(r) {
  const lines = [`GitBills receipt: ${r.repo}#${r.pr_number} (${r.state})${r.title ? ` ${r.title}` : ''}`,
    `  Verdict: ${r.verdict}${r.verdict_label ? ` (${r.verdict_label})` : ''}${r.reasons.length ? `: ${r.reasons.join(', ')}` : ''}`,
    `  Head commit: ${r.head_sha ?? 'unknown'}${r.author ? `, author @${r.author}` : ''}`,
    `  Security grade ${r.risk_grade} (${r.signal_count} signal(s)); slop ${r.slop_score ?? '?'}/100${r.standing ? `; standing: ${r.standing}` : ''}`];
  if (r.vouch_command) lines.push(`  Vouch (maintainers, after reviewing this commit): ${r.vouch_command}`);
  lines.push(`  Receipt: ${r.receipt_url}`);
  for (const b of badgeMarkdown(r)) lines.push(`  Badge: ${b}`);
  return lines.join('\n');
}
export function formatReceiptMarkdown(r) {
  const at = r.head_sha ? ` at commit \`${r.head_sha.slice(0, 12)}\`` : '';
  return [`**GitBills receipt:** [${r.repo}#${r.pr_number}](${r.receipt_url}) \`${r.verdict}\`${at}, security grade \`${r.risk_grade}\`, slop ${r.slop_score ?? '?'}/100`,
    ...badgeMarkdown(r)].join('\n');
}

// standing LOGIN
export const BREAKER = Object.freeze({threshold_pct: 22, min_judged: 25});
/** The Scout circuit breaker: suspended past 22% faults once 25 or more vouched outcomes are judged. */
export function breakerHealth(judged, faults) {
  if (!Number.isSafeInteger(judged) || !Number.isSafeInteger(faults) || judged < 0 || faults < 0 || faults > judged) {
    return {status: 'unknown', fault_pct: null};
  }
  const pct = judged ? Math.round((faults / judged) * 1000) / 10 : 0;
  if (judged < BREAKER.min_judged) return {status: 'warming_up', fault_pct: pct};
  return {status: pct > BREAKER.threshold_pct ? 'tripped' : 'healthy', fault_pct: pct};
}
const count = v => (Array.isArray(v) ? v.length : Number.isSafeInteger(v) && v >= 0 ? v : null);

/** A contributor answer as gitbills-standing/1. */
export function normalizeStanding(json, login, origin) {
  const j = isObj(json) ? json : {};
  const receipts = Array.isArray(j.merge_receipts) ? j.merge_receipts : [];
  const recent = receipts.filter(isObj).map(x => {
    const repo = typeof x.repo === 'string' ? x.repo : '';
    const n = prNumberOf(x.pr_number ?? x.number);
    try { return n ? `${cleanRepo(repo)}#${n}` : null; } catch { return null; }
  }).filter(Boolean).slice(0, 5);
  const scout = isObj(j.scout) ? j.scout : {};
  const cosigned = count(scout.cosigned);
  const merged = count(scout.merged);
  const faults = count(scout.faulted);
  const judged = count(scout.judged) ?? (merged !== null && faults !== null ? merged + faults : null);
  const cb = isObj(j.circuit_breaker) ? j.circuit_breaker : {};
  const local = breakerHealth(judged, faults);
  return {
    protocol: 'gitbills-standing/1',
    login,
    profile_url: `${origin}/contributors/${login}`,
    merge_receipts: count(j.merge_receipts) ?? 0,
    recent_receipts: recent,
    scout: {cosigned, merged, faulted: faults, judged},
    circuit_breaker: {
      status: typeof cb.status === 'string' && /^[a-z_]{1,32}$/.test(cb.status) ? cb.status : local.status,
      fault_pct: local.fault_pct,
      threshold_pct: BREAKER.threshold_pct,
      min_judged: BREAKER.min_judged,
    },
  };
}

export async function fetchStanding(login, {origin = DEFAULT_ORIGIN, fetchImpl} = {}) {
  const who = cleanLogin(login);
  const r = await requestJson(`${origin}/contributors/${who}?format=json`, {fetchImpl, timeoutMs: 30_000});
  if (r.status !== 200 || !isObj(r.json)) httpFail(r.status === 200 ? 502 : r.status, new URL(origin).host, `@${who}`);
  expectShape(r.json, /standing|contributor/, ['merge_receipts', 'scout', 'circuit_breaker'], `contributor standing for @${who}`);
  return normalizeStanding(r.json, who, origin);
}

export function formatStandingTerminal(s) {
  const n = v => (v === null ? '?' : String(v));
  const cb = s.circuit_breaker;
  const pct = cb.fault_pct === null ? 'fault rate unknown' : `${cb.fault_pct}% faults`;
  return [
    `GitBills standing: @${s.login}`,
    `  Verified merge receipts: ${s.merge_receipts}${s.recent_receipts.length ? ` (recent: ${s.recent_receipts.join(', ')})` : ''}`,
    `  Scout aval record: ${n(s.scout.cosigned)} co-signed, ${n(s.scout.merged)} merged, ${n(s.scout.faulted)} faulted (${n(s.scout.judged)} judged)`,
    `  Circuit breaker: ${cb.status} (${pct}; trips above ${cb.threshold_pct}% once ${cb.min_judged} outcomes are judged)`,
    `  Profile: ${s.profile_url}`,
  ].join('\n');
}
