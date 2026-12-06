// GitBills PR Gate logic (bin/gitbills-action.js runs it for action.yml). Fork-safe by construction: the pull request's
// diff, title and body, and the base branch's AGENTS.md and VOUCHED.td, are read as data through the GitHub API with
// the job's own token. Nothing is checked out and no pull request code runs, so pull_request_target is safe too.
import fs from 'node:fs';
import {evaluatePreflight, parseVouchedTd, lookupVouchedTd, parseVouchComment, requestJson, cleanApiBase, cleanRepo,
  cleanOrigin, mdCode, displayText, MAX_DIFF_BYTES, VOUCH_FILES, VERSION, parsePolicy, GitBillsError} from '../src/index.js';

export const MARKER = '<!-- gitbills-pr-gate -->';
const MAINTAINER = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const SHA_RE = /^[0-9a-f]{40}$/;
const PATH_RE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/;
const REF_RE = /^[A-Za-z0-9._\/-]{1,255}$/;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
export const escData = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = s => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

function readEvent(file) {
  if (!file) return {};
  const st = fs.statSync(file);
  if (!st.isFile() || st.size > 25_000_000) throw new GitBillsError('invalid_event', 'GITHUB_EVENT_PATH is not a readable event file.');
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function safePath(p, fallback) {
  const s = (p ?? '').trim();
  if (!s) return fallback;
  if (!PATH_RE.test(s) || s.split('/').some(seg => seg === '.' || seg === '..')) {
    throw new GitBillsError('invalid_input', `Not a repository-relative path: ${displayText(s, 120)}`);
  }
  return s;
}

/** The gate's standing reading for the pull request author. */
export function standingOf({pr, vouchList, comments}) {
  const login = isObj(pr.user) && typeof pr.user.login === 'string' ? pr.user.login : '';
  const isBot = (isObj(pr.user) && pr.user.type === 'Bot') || /\[bot\]$/i.test(login);
  const assoc = typeof pr.author_association === 'string' ? pr.author_association.toUpperCase() : 'NONE';
  const head = isObj(pr.head) && typeof pr.head.sha === 'string' ? pr.head.sha.toLowerCase() : '';
  const listed = vouchList ? lookupVouchedTd(vouchList, login) : 'unlisted';
  const vouches = [], scouts = [];
  for (const c of comments) {
    if (!isObj(c) || !isObj(c.user) || typeof c.user.login !== 'string' || c.user.type === 'Bot') continue;
    if (c.user.login.toLowerCase() === login.toLowerCase()) continue;
    const v = parseVouchComment(c.body);
    if (!v || v.sha !== head) continue;
    const by = c.user.login;
    if (v.scout) scouts.push({login: by, trusted: MAINTAINER.has(String(c.author_association).toUpperCase())
      || (vouchList !== null && lookupVouchedTd(vouchList, by) === 'vouched')});
    else if (MAINTAINER.has(String(c.author_association).toUpperCase())) vouches.push(by);
  }
  let standing;
  if (listed === 'denounced') standing = 'denounced';
  else if (isBot) standing = 'bot';
  else if (MAINTAINER.has(assoc)) standing = 'maintainer';
  else if (listed === 'vouched') standing = 'vouched';
  else if (vouches.length) standing = 'vouched_commit';
  else if (scouts.some(s => s.trusted)) standing = 'scout_vouched';
  else if (assoc === 'CONTRIBUTOR') standing = 'returning_contributor';
  else standing = 'newcomer';
  return {standing, login, head, vouched_by: vouches, scouts: scouts.map(s => s.login)};
}

function summaryMarkdown({repo, number, report, standing, verdict, extra, receiptUrl, tooLarge}) {
  const head = standing.head ? standing.head.slice(0, 12) : '?';
  const policy = !report.policy.found ? 'none' : report.policy.violations.length ? `${report.policy.violations.length} violation(s)` : 'met';
  const lines = [MARKER, `### GitBills PR Gate: \`${verdict}\``, '',
    `**Commit** \`${head}\` | **Grade** \`${report.risk_grade}\` (risk ${report.risk_score}/100) | **Slop** ${report.slop_score}/100`
      + ` | **AGENTS.md** ${policy} | **Standing** \`${standing.standing}\``, ''];
  if (tooLarge) lines.push(`The diff is over ${MAX_DIFF_BYTES} bytes, so it was not scanned: review it by hand.`, '');
  for (const e of extra) lines.push(`- ${e}`);
  if (extra.length) lines.push('');
  const shown = report.signals.filter(s => s.severity !== 'info').slice(0, 25);
  if (shown.length) {
    lines.push('| Severity | Finding | Where | Fix |', '|---|---|---|---|');
    for (const s of shown) {
      const where = s.path ? `${mdCode(s.path, 100)}${Number.isSafeInteger(s.line) ? ` line ${s.line}` : ''}` : '-';
      const what = s.detail && s.detail !== s.rule && s.source !== 'policy' ? `${s.rule}/${s.detail}` : s.rule;
      lines.push(`| ${s.severity} | ${mdCode(what, 80)} | ${where} | ${s.remediation.replace(/\|/g, '/')} |`);
    }
    lines.push('');
  } else if (!tooLarge) lines.push('No findings above info: the 14 security rules, the slop heuristics and the AGENTS.md policy all pass.', '');
  if (standing.standing === 'newcomer' && standing.head) {
    lines.push(`A first-time contributor: a maintainer who has reviewed commit \`${head}\` can fast-track it by commenting \`/gitbills vouch ${standing.head}\`.`, '');
  }
  if (standing.vouched_by.length) lines.push(`Vouched for this commit by ${standing.vouched_by.map(l => mdCode(l, 40)).join(', ')}.`, '');
  if (standing.scouts.length) lines.push(`Scout co-signs for this commit: ${standing.scouts.map(l => mdCode(l, 40)).join(', ')}.`, '');
  lines.push(`<sub>GitBills PR Gate ${VERSION} (${report.protocol}, ${report.rules_checked} security rules) read ${repo}#${number} through the GitHub API: no checkout, no code run.`
    + `${receiptUrl ? ` [Receipt](${receiptUrl})` : ''}</sub>`);
  return lines.join('\n');
}

/** Run the gate: returns the exit code (0 pass, 1 fail per fail-on or an error). */
export async function runAction({env = process.env, fetchImpl = globalThis.fetch, log = s => process.stdout.write(`${s}\n`)} = {}) {
  const api = cleanApiBase(env.GITHUB_API_URL);
  const token = (env.GITBILLS_TOKEN || env.GITHUB_TOKEN || '').trim();
  const failOn = (env.GITBILLS_FAIL_ON || 'blocked').trim().toLowerCase();
  const commentMode = (env.GITBILLS_COMMENT || 'auto').trim().toLowerCase();
  if (!['blocked', 'review', 'never'].includes(failOn)) throw new GitBillsError('invalid_input', 'fail-on must be blocked, review or never.');
  if (!['auto', 'true', 'false'].includes(commentMode)) throw new GitBillsError('invalid_input', 'comment must be auto, true or false.');
  const policyPath = safePath(env.GITBILLS_POLICY_FILE, 'AGENTS.md');
  const vouchPaths = env.GITBILLS_VOUCH_FILE && env.GITBILLS_VOUCH_FILE.trim() ? [safePath(env.GITBILLS_VOUCH_FILE, null)] : [...VOUCH_FILES];
  const requireVouchInput = (env.GITBILLS_REQUIRE_VOUCH || 'false').trim().toLowerCase() === 'true';
  const repo = cleanRepo(env.GITHUB_REPOSITORY);
  const event = readEvent(env.GITHUB_EVENT_PATH);
  const eventName = env.GITHUB_EVENT_NAME || '';

  let number = Number.parseInt(env.GITBILLS_PR_NUMBER || '', 10);
  if (!Number.isSafeInteger(number) || number < 1) {
    if (isObj(event.pull_request)) number = event.pull_request.number;
    else if (eventName === 'issue_comment' && isObj(event.issue)) {
      if (!isObj(event.issue.pull_request)) { log('GitBills PR Gate: this comment is on an issue, not a pull request; nothing to do.'); return 0; }
      if (!parseVouchComment(isObj(event.comment) ? event.comment.body : '')) { log('GitBills PR Gate: not a /gitbills vouch comment; nothing to do.'); return 0; }
      number = event.issue.number;
    }
  }
  if (!Number.isSafeInteger(number) || number < 1) {
    throw new GitBillsError('invalid_event', 'Run this action on pull_request, pull_request_target or issue_comment events (or set pr-number).');
  }

  const headers = {accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', ...(token ? {authorization: `Bearer ${token}`} : {})};
  const get = (p, extra = {}) => requestJson(`${api}${p}`, {fetchImpl, headers: {...headers, ...extra.headers}, maxBytes: extra.maxBytes, timeoutMs: 30_000});
  const need = async (p, what) => {
    const r = await get(p);
    if (r.status !== 200 || r.json === null) throw new GitBillsError('github_error', `GitHub API answered HTTP ${r.status} for ${what}.`);
    return r.json;
  };

  const pr = await need(`/repos/${repo}/pulls/${number}`, `${repo}#${number}`);
  const headSha = isObj(pr.head) && typeof pr.head.sha === 'string' ? pr.head.sha.toLowerCase() : '';
  const baseRef = isObj(pr.base) && typeof pr.base.ref === 'string' ? pr.base.ref : '';
  if (!SHA_RE.test(headSha) || !REF_RE.test(baseRef)) throw new GitBillsError('github_error', `${repo}#${number} came without a head commit or base branch.`);

  let diff = '', tooLarge = false;
  try {
    const d = await get(`/repos/${repo}/pulls/${number}`, {headers: {accept: 'application/vnd.github.v3.diff'}, maxBytes: MAX_DIFF_BYTES});
    if (d.status === 406 || d.status === 422) tooLarge = true;
    else if (d.status !== 200) throw new GitBillsError('github_error', `GitHub API answered HTTP ${d.status} for the ${repo}#${number} diff.`);
    else diff = d.text;
  } catch (e) {
    if (e?.code !== 'response_too_large') throw e;
    tooLarge = true;
  }

  // The base branch's files (never the pull request head's): regular files only, at most 256 KiB.
  const baseFile = async p => {
    const r = await get(`/repos/${repo}/contents/${p.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(baseRef)}`, {maxBytes: 524_288});
    if (r.status === 404) return null;
    if (r.status !== 200 || !isObj(r.json)) throw new GitBillsError('github_error', `GitHub API answered HTTP ${r.status} for ${p} on ${baseRef}.`);
    if (r.json.type !== 'file' || r.json.encoding !== 'base64' || typeof r.json.content !== 'string') {
      log(`::warning title=GitBills::${escData(`${p} on ${baseRef} is not a regular file (a link or a folder): ignored.`)}`);
      return null;
    }
    const bytes = Buffer.from(r.json.content.replace(/\s+/g, ''), 'base64');
    return bytes.length > 262_144 ? null : new TextDecoder('utf-8').decode(bytes);
  };
  const policyText = await baseFile(policyPath);
  let vouchList = null, vouchSource = null;
  for (const p of vouchPaths) {
    const t = await baseFile(p);
    if (t !== null) { vouchList = parseVouchedTd(t); vouchSource = p; break; }
  }
  const comments = [];
  for (let page = 1; page <= 3; page++) {
    const r = await get(`/repos/${repo}/issues/${number}/comments?per_page=100&page=${page}`);
    if (r.status !== 200 || !Array.isArray(r.json)) break;
    comments.push(...r.json);
    if (r.json.length < 100) break;
  }

  const origin = cleanOrigin(env.GITBILLS_ORIGIN);
  const report = evaluatePreflight({diff, title: typeof pr.title === 'string' ? pr.title.slice(0, 1000) : '',
    body: typeof pr.body === 'string' ? pr.body.slice(0, 65_536) : '', repo, prNumber: number, policy: policyText,
    policySource: policyText === null ? null : `${policyPath} on ${baseRef}`, origin, allowEmpty: true});
  const standing = standingOf({pr, vouchList, comments});
  const requireVouch = requireVouchInput || (policyText !== null && parsePolicy(policyText).rules.vouch === 'required');

  let verdict = tooLarge ? 'review_recommended' : report.verdict;
  const extra = [];
  const hardBlocked = verdict === 'blocked_security' || verdict === 'blocked_slop';
  if (standing.standing === 'denounced') {
    extra.push(`The author is denounced in ${vouchSource}: blocked by this repository's policy.`);
    if (!hardBlocked) verdict = 'blocked_policy';
  } else if (requireVouch && standing.standing === 'newcomer') {
    extra.push('This repository requires a maintainer vouch for first-time contributors (AGENTS.md or require-vouch).');
    if (!hardBlocked) verdict = 'blocked_policy';
  }
  const blocked = verdict.startsWith('blocked_');

  for (const s of report.signals) {
    if (s.source !== 'security' || !s.path || !['critical', 'high', 'medium'].includes(s.severity)) continue;
    const level = s.severity === 'medium' ? 'warning' : 'error';
    const at = Number.isSafeInteger(s.line) ? `,line=${s.line}` : '';
    log(`::${level} file=${escProp(s.path)}${at},title=${escProp(`GitBills ${s.rule}`)}::${escData(s.remediation)}`);
  }
  const summary = summaryMarkdown({repo, number, report, standing, verdict, extra, receiptUrl: report.receipt_url, tooLarge});
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${summary}\n`);
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, [`verdict=${verdict}`, `risk-grade=${report.risk_grade}`, `risk-score=${report.risk_score}`,
      `slop-score=${report.slop_score}`, `standing=${standing.standing}`, `head-sha=${headSha}`,
      `receipt-url=${report.receipt_url ?? ''}`].join('\n') + '\n');
  }
  log(`GitBills PR Gate: ${verdict} (grade ${report.risk_grade}, slop ${report.slop_score}/100, standing ${standing.standing}) for ${repo}#${number} at ${headSha.slice(0, 12)}`);

  if (commentMode !== 'false') {
    const mine = comments.find(c => isObj(c) && Number.isSafeInteger(c.id) && c.id > 0 && isObj(c.user) && c.user.type === 'Bot'
      && typeof c.body === 'string' && c.body.startsWith(MARKER));
    const body = JSON.stringify({body: summary});
    const url = mine ? `${api}/repos/${repo}/issues/comments/${mine.id}` : `${api}/repos/${repo}/issues/${number}/comments`;
    let r;
    try {
      r = await requestJson(url, {method: mine ? 'PATCH' : 'POST', body, fetchImpl, timeoutMs: 30_000,
        headers: {...headers, 'content-type': 'application/json'}});
    } catch { r = {status: 0}; }
    if (r.status !== 200 && r.status !== 201) {
      const msg = `Sticky comment not written (HTTP ${r.status}): a pull_request run from a fork gets a read-only token; the job summary has the full report.`;
      log(commentMode === 'true' ? `::warning title=GitBills::${escData(msg)}` : msg);
    }
  }
  return failOn === 'never' ? 0 : failOn === 'review' ? (verdict === 'ready' ? 0 : 1) : (blocked ? 1 : 0);
}
