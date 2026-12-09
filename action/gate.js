// GitBills PR Gate logic (bin/gitbills-action.js runs it for action.yml). Fork-safe by construction: the pull request's
// diff, title and body, and the base branch's AGENTS.md and VOUCHED.td, are read as data through the GitHub API with
// the job's own token. Nothing is checked out and no pull request code runs, so pull_request_target is safe too.
// It fails closed: a diff it cannot read in full blocks (unless on-too-large: review), the diff is pinned to the base
// and head commits it reports, and the run fails when the pull request moves while it runs.
import fs from 'node:fs';
import {evaluatePreflight, evaluatePolicy, parsePolicy, parseVouchedTd, lookupVouchedTd, parseVouchComment, requestJson,
  cleanApiBase, cleanRepo, cleanOrigin, mdCode, displayText, MAX_DIFF_BYTES, POLICY_MAX_BYTES, POLICY_REMEDIATIONS,
  VOUCH_FILES, VERSION, GitBillsError, provePullRequest, createAttestationFromProof, formatAttestationTrailer,
  generateIdentity} from '../src/index.js';

export const MARKER = '<!-- gitbills-pr-gate -->';
export const STATUS_CONTEXT = 'gitbills/pr-gate';
const MAINTAINER = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const WRITE_ROLES = new Set(['admin', 'maintain', 'write']);
const SHA_RE = /^[0-9a-f]{40}$/;
const PATH_RE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/;
const REF_RE = /^[A-Za-z0-9._\/-]{1,255}$/;
const MAX_FILE_PAGES = 30;  // GitHub lists at most 3,000 files of a pull request
const MAX_PERMISSION_CHECKS = 8;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const shaOf = v => (typeof v === 'string' && SHA_RE.test(v.toLowerCase()) ? v.toLowerCase() : null);
const count = v => (Number.isSafeInteger(v) && v >= 0 ? v : 0);
export const escData = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = s => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
const commitLink = (repo, number, sha) => `https://github.com/${repo}/pull/${number}/commits/${sha}`;

/** Untrusted text in at most `max` UTF-16 units: never cut inside a surrogate pair, a lone surrogate written as U+FFFD. */
export function cleanText(v, max) {
  if (typeof v !== 'string') return '';
  let out = '';
  for (let i = 0; i < v.length && out.length < max; i++) {
    const c = v.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < v.length && (v.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      if (out.length + 2 > max) break;
      out += v.slice(i, i + 2);
      i++;
    } else out += (c & 0xf800) === 0xd800 ? String.fromCharCode(0xfffd) : v[i];
  }
  return out;
}

function readEvent(file) {
  if (!file) return {};
  const st = fs.lstatSync(file);
  if (st.isSymbolicLink() || !st.isFile() || st.size > 25_000_000) {
    throw new GitBillsError('invalid_event', 'GITHUB_EVENT_PATH is not a readable regular event file.');
  }
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function checkNotSymlink(file, label) {
  if (!file) return;
  let st = null;
  try { st = fs.lstatSync(file); } catch (e) {
    if (e?.code === 'ENOENT') return;
    throw new GitBillsError('invalid_file', `${label} cannot be inspected.`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new GitBillsError('symlink_refused', `${label} is a symbolic link or not a regular file: refused.`);
  }
}

function appendSafeFile(file, text, label) {
  checkNotSymlink(file, label);
  const flags = fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | (fs.constants.O_NOFOLLOW ?? 0);
  let fd;
  try { fd = fs.openSync(file, flags, 0o600); } catch {
    throw new GitBillsError('symlink_refused', `${label} could not be opened safely as a regular file.`);
  }
  try {
    if (!fs.fstatSync(fd).isFile()) throw new GitBillsError('symlink_refused', `${label} is not a regular file: refused.`);
    fs.writeSync(fd, text, null, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function safePath(p, fallback) {
  const s = (p ?? '').trim();
  if (!s) return fallback;
  if (!PATH_RE.test(s) || s.split('/').some(seg => seg === '.' || seg === '..')) {
    throw new GitBillsError('invalid_input', `Not a repository-relative path: ${displayText(s, 120)}`);
  }
  return s;
}

/**
 * The gate's standing reading for the pull request author at commit `head`. OWNER, MEMBER and COLLABORATOR count as
 * maintainers unless `denied` (lowercased logins) says GitHub reports no write access. A bot is never exempt: it is
 * `vouched` only when VOUCHED.td lists it (`name[bot]`), else `bot`, which require-vouch holds like a newcomer.
 */
export function standingOf({pr, vouchList, comments, head, denied = new Set()}) {
  const login = isObj(pr.user) && typeof pr.user.login === 'string' ? pr.user.login : '';
  const isBot = (isObj(pr.user) && pr.user.type === 'Bot') || /\[bot\]$/i.test(login);
  const assoc = typeof pr.author_association === 'string' ? pr.author_association.toUpperCase() : 'NONE';
  const canWrite = (who, association) => MAINTAINER.has(association) && !denied.has(who.toLowerCase());
  const listed = vouchList ? lookupVouchedTd(vouchList, login) : 'unlisted';
  const vouches = [], scouts = [];
  for (const c of comments) {
    if (!isObj(c) || !isObj(c.user) || typeof c.user.login !== 'string' || c.user.type === 'Bot') continue;
    if (c.user.login.toLowerCase() === login.toLowerCase()) continue;
    const v = parseVouchComment(c.body);
    if (!v || v.sha !== head) continue;
    const by = c.user.login, a = String(c.author_association).toUpperCase();
    if (v.scout) scouts.push({login: by, trusted: canWrite(by, a) || (vouchList !== null && lookupVouchedTd(vouchList, by) === 'vouched')});
    else if (canWrite(by, a)) vouches.push(by);
  }
  let standing;
  if (listed === 'denounced') standing = 'denounced';
  else if (!isBot && canWrite(login, assoc)) standing = 'maintainer';
  else if (listed === 'vouched') standing = 'vouched';
  else if (vouches.length) standing = 'vouched_commit';
  else if (scouts.some(s => s.trusted)) standing = 'scout_vouched';
  else if (isBot) standing = 'bot';
  else if (assoc === 'CONTRIBUTOR') standing = 'returning_contributor';
  else standing = 'newcomer';
  return {standing, login, head, vouched_by: vouches, scouts: scouts.map(s => s.login)};
}

// `agents: maintainers_only` in AGENTS.md is about who opens the pull request, which the offline preflight cannot know:
// the gate exempts a maintainer, a login VOUCHED.td lists and a commit a maintainer vouched for.
const AGENTS_EXEMPT = new Set(['maintainer', 'vouched', 'vouched_commit']);
const AGENTS_RULE = 'agents_maintainers_only';
function exemptFromAgentsRule(report) {
  const shown = report.signals.filter(s => !(s.source === 'policy' && s.rule === AGENTS_RULE));
  report.signal_count -= report.signals.length - shown.length;
  report.signals = shown;
  report.policy.violations = report.policy.violations.filter(r => r !== AGENTS_RULE);
  if (report.verdict === 'blocked_policy' && !report.policy.violations.length) {
    report.verdict = shown.some(s => s.severity !== 'info') ? 'review_recommended' : 'ready';
    report.ok = true;
    report.exit_code = 0;
  }
}

// The AGENTS.md rules a file list can still check when the diff cannot be read: the caps (from the pull request's own
// counts), tests, protected paths and policy files. Dependencies need the diff and stay unchecked.
function policyFromFiles(rules, pr, files, {title, body, policyPath, requireLinkedIssue = false}) {
  const parsed = {files: files.map(f => ({...f, path: f.newPath ?? f.oldPath, isNew: f.oldPath === null, isDeleted: f.newPath === null,
    renamedFrom: null, added: [], removed: [], context: []})), linesAdded: 0, linesRemoved: 0, problems: []};
  parsed.paths = [...new Set(parsed.files.map(f => f.path))].sort();
  const out = [];
  const nFiles = Math.max(count(pr.changed_files), parsed.paths.length), nLines = count(pr.additions) + count(pr.deletions);
  if (rules && rules.max_files_changed !== null && nFiles > rules.max_files_changed) {
    out.push({rule: 'max_files_changed_exceeded', detail: `${nFiles} files changed, at most ${rules.max_files_changed} allowed`, severity: 'high', path: null});
  }
  if (rules && rules.max_lines_changed !== null && nLines > rules.max_lines_changed) {
    out.push({rule: 'max_lines_changed_exceeded', detail: `${nLines} lines changed, at most ${rules.max_lines_changed} allowed`, severity: 'high', path: null});
  }
  const baseRules = rules ? {...rules, max_files_changed: null, max_lines_changed: null} : null;
  return [...out, ...evaluatePolicy(parsed, baseRules, {title, body, policyPath, requireLinkedIssue})];
}

function summaryMarkdown({repo, number, origin, report, standing, effective, verdict, extra, vouchSource, scanned,
  proveSummary = null, proveRan = false, proveVerdict = 'not_run'}) {
  const safeRepo = cleanRepo(repo);
  if (!Number.isSafeInteger(number) || number < 1) throw new GitBillsError('invalid_input', 'PR number must be a positive integer.');
  const safeOrigin = cleanOrigin(origin);
  const prReceiptUrl = `${safeOrigin}/${safeRepo}/pull/${number}`;
  const prBadgeUrl = `${safeOrigin}/badge/pr/${safeRepo}/${number}.svg`;
  const prBadgeMd = `[![GitBills PR](${prBadgeUrl})](${prReceiptUrl})`;
  const queueUrl = `${safeOrigin}/${safeRepo}`;
  const head = standing.head ? standing.head.slice(0, 12) : '?';
  const policy = !report.policy.found
    ? (report.policy.violations.length ? `${report.policy.violations.length} violation(s)` : 'none')
    : report.policy.violations.length ? `${report.policy.violations.length} violation(s)` : 'met';
  const vouchedStanding = `${mdCode(standing.standing, 40)}${vouchSource ? ` (${mdCode(vouchSource, 80)})` : ''}`;
  const metrics = scanned
    ? `**14-Rule Security** ${mdCode(report.risk_grade, 4)} (risk ${count(report.risk_score)}/100) | **Layer 1 Diff Check** \`${count(report.slop_score)}/100\``
    : '**14-Rule Security** `not scanned` | **Layer 1 Diff Check** `not scanned`';
  const lines = [
    MARKER,
    `### GitBills PR Gate: ${mdCode(verdict, 40)}`,
    '',
    `**Commit** \`${head}\` | ${metrics} | **AGENTS.md** \`${policy}\` | **VOUCHED.td** ${vouchedStanding}`,
    '',
  ];
  for (const e of extra) lines.push(`- ${e}`);
  if (extra.length) lines.push('');
  const shown = report.signals.filter(s => s.severity !== 'info').slice(0, 25);
  if (shown.length) {
    lines.push('| Severity | Finding | Where | Fix |', '|---|---|---|---|');
    for (const s of shown) {
      const sev = ['critical', 'high', 'medium', 'low', 'info'].includes(s.severity) ? s.severity : mdCode(s.severity, 20);
      const where = s.path ? `${mdCode(s.path, 100)}${Number.isSafeInteger(s.line) ? ` line ${s.line}` : ''}` : '-';
      const what = s.detail && s.detail !== s.rule && s.source !== 'policy' ? `${s.rule}/${s.detail}` : s.rule;
      const finding = s.source === 'policy' && s.detail ? `${mdCode(what, 80)} (${mdCode(s.detail, 80)})` : mdCode(what, 80);
      const fix = String(s.remediation ?? '').replace(/[\r\n]+/g, ' ').replace(/\|/g, '/');
      lines.push(`| ${sev} | ${finding} | ${where} | ${fix} |`);
    }
    const hiddenAboveInfo = report.signals.filter(s => s.severity !== 'info').length - shown.length;
    if (hiddenAboveInfo > 0) lines.push('', `_${hiddenAboveInfo} more finding(s) omitted; open the full PR receipt below._`);
    lines.push('');
  } else if (scanned) lines.push('No findings above info: the 14 security rules, the slop heuristics and the AGENTS.md policy all pass.', '');
  if (proveSummary) {
    lines.push(
      `**Verified Execution Proof:** \`proven\` (\`${proveSummary.attestation_id}\` by \`@${proveSummary.attester_handle}\`, fail-before exit ${proveSummary.fail_before_exit} -> pass-after exit ${proveSummary.pass_after_exit})`,
      `\`${proveSummary.trailer}\``,
      '',
    );
  }
  if ((effective === 'newcomer' || effective === 'bot') && standing.head) {
    lines.push(`Not vouched for yet: a maintainer who has read commit [\`${head}\`](${commitLink(safeRepo, number, standing.head)}) can fast-track it by commenting \`/gitbills vouch ${standing.head}\`.`, '');
  }
  if (standing.vouched_by.length) lines.push(`Vouched for this commit by ${standing.vouched_by.map(l => mdCode(l, 40)).join(', ')}.`, '');
  if (standing.scouts.length) lines.push(`Scout co-signs for this commit: ${standing.scouts.map(l => mdCode(l, 40)).join(', ')}.`, '');
  lines.push(`**Maintainer Cockpit:** [Open PR Receipt on GitBills](${prReceiptUrl}) | [Triage ${safeRepo} Open PR Queue](${queueUrl}) | CLI: \`gh extension install fitzss/gh-bills\``, '');
  lines.push(`**PR Badge:** ${prBadgeMd} | Embed: \`${prBadgeMd}\``, '');
  const modeFoot = proveRan
    ? `checked ${safeRepo}#${number} with local prove-command (${mdCode(proveVerdict, 32)}). [Receipt](${prReceiptUrl})`
    : `read ${safeRepo}#${number} through the GitHub API: no checkout, no code run. [Receipt](${prReceiptUrl})`;
  lines.push(`<sub>GitBills PR Gate ${VERSION} (${report.protocol}, ${report.rules_checked} security rules) ${modeFoot}</sub>`);
  return lines.join('\n');
}

/** Run the gate: returns the exit code (0 pass, 1 fail per fail-on or an error). */
export async function runAction({env = process.env, fetchImpl = globalThis.fetch, proveImpl = provePullRequest,
  log = s => process.stdout.write(`${s}\n`)} = {}) {
  const api = cleanApiBase(env.GITHUB_API_URL);
  const token = (env.GITBILLS_TOKEN || env.GITHUB_TOKEN || '').trim();
  const failOn = (env.GITBILLS_FAIL_ON || 'blocked').trim().toLowerCase();
  const commentMode = (env.GITBILLS_COMMENT || 'auto').trim().toLowerCase();
  const onTooLarge = (env.GITBILLS_ON_TOO_LARGE || 'block').trim().toLowerCase();
  if (!['blocked', 'review', 'never'].includes(failOn)) throw new GitBillsError('invalid_input', 'fail-on must be blocked, review or never.');
  if (!['auto', 'true', 'false'].includes(commentMode)) throw new GitBillsError('invalid_input', 'comment must be auto, true or false.');
  if (!['block', 'review'].includes(onTooLarge)) throw new GitBillsError('invalid_input', 'on-too-large must be block or review.');
  const proveCommand = (env.GITBILLS_PROVE_COMMAND || '').trim();
  const rawProveTimeout = (env.GITBILLS_PROVE_TIMEOUT || '120').trim();
  if (!/^[1-9][0-9]{0,2}$/.test(rawProveTimeout) || Number(rawProveTimeout) > 600) {
    throw new GitBillsError('invalid_input', 'prove-timeout must be 1 to 600 seconds.');
  }
  const proveTimeout = Number(rawProveTimeout);
  const rawAllowForkProve = (env.GITBILLS_ALLOW_FORK_PROVE || 'false').trim().toLowerCase();
  if (!['true', 'false'].includes(rawAllowForkProve)) {
    throw new GitBillsError('invalid_input', 'allow-fork-prove must be true or false.');
  }
  const allowForkProve = rawAllowForkProve === 'true';
  const sandbox = (env.GITBILLS_SANDBOX || 'auto').trim().toLowerCase();
  if (!['auto', 'bwrap', 'none'].includes(sandbox)) {
    throw new GitBillsError('invalid_input', 'sandbox must be auto, bwrap or none.');
  }
  const rawFailOnTautological = (env.GITBILLS_FAIL_ON_TAUTOLOGICAL || 'true').trim().toLowerCase();
  if (!['true', 'false'].includes(rawFailOnTautological)) {
    throw new GitBillsError('invalid_input', 'fail-on-tautological must be true or false.');
  }
  const failOnTautological = rawFailOnTautological === 'true';
  const rawRequireLinkedIssue = (env.GITBILLS_REQUIRE_LINKED_ISSUE || 'false').trim().toLowerCase();
  if (!['true', 'false'].includes(rawRequireLinkedIssue)) {
    throw new GitBillsError('invalid_input', 'require-linked-issue must be true or false.');
  }
  const requireLinkedIssue = rawRequireLinkedIssue === 'true';
  const policyPath = safePath(env.GITBILLS_POLICY_FILE, 'AGENTS.md');
  const vouchPaths = env.GITBILLS_VOUCH_FILE && env.GITBILLS_VOUCH_FILE.trim() ? [safePath(env.GITBILLS_VOUCH_FILE, null)] : [...VOUCH_FILES];
  const requireVouchInput = (env.GITBILLS_REQUIRE_VOUCH || 'false').trim().toLowerCase() === 'true';
  const repo = cleanRepo(env.GITHUB_REPOSITORY);
  checkNotSymlink(env.GITHUB_STEP_SUMMARY, 'GITHUB_STEP_SUMMARY');
  checkNotSymlink(env.GITHUB_OUTPUT, 'GITHUB_OUTPUT');
  const event = readEvent(env.GITHUB_EVENT_PATH);
  const eventName = env.GITHUB_EVENT_NAME || '';

  // An issue_comment run starts only for a vouch command (either name) that could count: a maintainer's, or a Scout
  // co-sign from a login VOUCHED.td lists, for the current head. Anything else returns before a single API call.
  let number = Number.parseInt(env.GITBILLS_PR_NUMBER || '', 10);
  let trigger = null;
  if (!Number.isSafeInteger(number) || number < 1) {
    if (isObj(event.pull_request)) number = event.pull_request.number;
    else if (eventName === 'issue_comment' && isObj(event.issue)) {
      if (!isObj(event.issue.pull_request)) { log('GitBills PR Gate: this comment is on an issue, not a pull request; nothing to do.'); return 0; }
      const c = isObj(event.comment) ? event.comment : {};
      const v = parseVouchComment(c.body);
      if (!v) { log('GitBills PR Gate: not a /gitbills vouch comment; nothing to do.'); return 0; }
      const by = isObj(c.user) ? c.user : {};
      const maintainer = MAINTAINER.has(String(c.author_association ?? '').toUpperCase());
      if (by.type === 'Bot' || typeof by.login !== 'string' || (!maintainer && !v.scout)) {
        log('GitBills PR Gate: only a maintainer\'s vouch, or a listed Scout\'s --scout co-sign, can count; nothing to do.');
        return 0;
      }
      trigger = {sha: v.sha, login: by.login, maintainer};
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
  const apiHead = shaOf(isObj(pr.head) ? pr.head.sha : null);
  const baseSha = shaOf(isObj(pr.base) ? pr.base.sha : null);
  const baseRef = isObj(pr.base) && typeof pr.base.ref === 'string' ? pr.base.ref : '';
  if (!apiHead || !baseSha || !REF_RE.test(baseRef)) throw new GitBillsError('github_error', `${repo}#${number} came without a head commit or base branch.`);
  // The commit this run reports on: the one the event names (its check run sits there), else the current head.
  const evHead = isObj(event.pull_request) && event.pull_request.number === number && isObj(event.pull_request.head) ? shaOf(event.pull_request.head.sha) : null;
  const headSha = evHead ?? apiHead;
  const author = isObj(pr.user) && typeof pr.user.login === 'string' ? pr.user.login : '';

  // The base branch's files (never the pull request head's): regular files only, at most 256 KiB, or the run fails.
  const tooBig = p => new GitBillsError('base_file_too_large',
    `${p} on ${baseRef} is over ${POLICY_MAX_BYTES} bytes: the gate will not check against part of it. Trim it, or point policy-file or vouch-file at a smaller file.`);
  const baseFile = async p => {
    let r;
    try {
      r = await get(`/repos/${repo}/contents/${p.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(baseRef)}`, {maxBytes: 524_288});
    } catch (e) {
      if (e?.code === 'response_too_large') throw tooBig(p);
      throw e;
    }
    if (r.status === 404) return null;
    if (r.status !== 200 || !isObj(r.json)) throw new GitBillsError('github_error', `GitHub API answered HTTP ${r.status} for ${p} on ${baseRef}.`);
    if (r.json.type === 'file' && r.json.encoding !== 'base64') throw tooBig(p);
    if (r.json.type !== 'file' || typeof r.json.content !== 'string') {
      log(`::warning title=GitBills::${escData(`${p} on ${baseRef} is not a regular file (a link or a folder): ignored.`)}`);
      return null;
    }
    const bytes = Buffer.from(r.json.content.replace(/\s+/g, ''), 'base64');
    if (bytes.length > POLICY_MAX_BYTES) throw tooBig(p);
    return new TextDecoder('utf-8').decode(bytes);
  };
  const quiet = why => { log(`GitBills PR Gate: ${why}; nothing to do.`); return 0; };
  if (trigger && trigger.sha !== apiHead) return quiet(`the vouch names ${trigger.sha.slice(0, 12)}, but the head is ${apiHead.slice(0, 12)}`);
  if (trigger && trigger.login.toLowerCase() === author.toLowerCase()) return quiet('nobody vouches for their own pull request');
  let vouchList = null, vouchSource = null;
  for (const p of vouchPaths) {
    const t = await baseFile(p);
    if (t !== null) { vouchList = parseVouchedTd(t); vouchSource = p; break; }
  }
  if (trigger && !trigger.maintainer && !(vouchList && lookupVouchedTd(vouchList, trigger.login) === 'vouched')) {
    return quiet('the Scout is not listed in VOUCHED.td');
  }
  const policyText = await baseFile(policyPath);
  const policySource = policyText === null ? null : `${policyPath} on ${baseRef}`;

  // The diff between the base and the head this run names (never "whatever the head is by now").
  let diff = '', tooLarge = false;
  try {
    const d = await get(`/repos/${repo}/compare/${baseSha}...${headSha}`, {headers: {accept: 'application/vnd.github.v3.diff'}, maxBytes: MAX_DIFF_BYTES});
    if (d.status === 406 || d.status === 422) tooLarge = true;
    else if (d.status !== 200) throw new GitBillsError('github_error', `GitHub API answered HTTP ${d.status} for the ${repo}#${number} diff.`);
    else {
      diff = d.text;
      // A diff with fewer files than the pull request reports was cut short: it is not the whole change.
      if (headSha === apiHead && Number.isSafeInteger(pr.changed_files) && (diff.match(/^diff --git /gm) ?? []).length < pr.changed_files) tooLarge = true;
    }
  } catch (e) {
    if (e?.code !== 'response_too_large') throw e;
    tooLarge = true;
  }
  const comments = [];
  for (let page = 1; page <= 3; page++) {
    const r = await get(`/repos/${repo}/issues/${number}/comments?per_page=100&page=${page}`);
    if (r.status !== 200 || !Array.isArray(r.json)) break;
    comments.push(...r.json);
    if (r.json.length < 100) break;
  }

  // MEMBER and COLLABORATOR are checked against GitHub's permission for this repository (org members and read or triage
  // collaborators cannot vouch); when the token cannot tell, the association stands.
  const denied = new Set();
  const asked = new Set();
  const check = async (login, assoc) => {
    const key = login.toLowerCase();
    if ((assoc !== 'MEMBER' && assoc !== 'COLLABORATOR') || asked.has(key) || asked.size >= MAX_PERMISSION_CHECKS) return;
    asked.add(key);
    let r;
    try { r = await get(`/repos/${repo}/collaborators/${encodeURIComponent(login)}/permission`); } catch { return; }
    if (r.status === 404 || (r.status === 200 && isObj(r.json) && !WRITE_ROLES.has(String(r.json.role_name ?? r.json.permission ?? '').toLowerCase()))) denied.add(key);
  };
  if (!(isObj(pr.user) && pr.user.type === 'Bot')) await check(author, String(pr.author_association ?? '').toUpperCase());
  for (const c of comments) {
    if (!isObj(c) || !isObj(c.user) || typeof c.user.login !== 'string' || c.user.type === 'Bot') continue;
    if (parseVouchComment(c.body)?.sha === headSha) await check(c.user.login, String(c.author_association ?? '').toUpperCase());
  }

  const standing = standingOf({pr, vouchList, comments, head: headSha, denied});
  const exempt = AGENTS_EXEMPT.has(standing.standing);
  const policy = policyText === null ? null : parsePolicy(policyText);
  // `scout_vouches: maintainers_only` (gitbills.com's `disabled`): a Scout co-sign counts for nothing, so the vouch rules
  // judge the author as they stand without the co-signs. The standing output still reports the co-sign.
  const discounted = standing.standing === 'scout_vouched' && policy?.rules.scout_vouches === 'maintainers_only';
  const effective = discounted ? standingOf({pr, vouchList, head: headSha, denied,
    comments: comments.filter(c => !(isObj(c) && parseVouchComment(c.body)?.scout))}).standing : standing.standing;
  const origin = cleanOrigin(env.GITBILLS_ORIGIN);
  const title = cleanText(pr.title, 1000), body = cleanText(pr.body, 65_536);
  const options = {title, body, repo, prNumber: number, policy: policyText, policySource, policyPath, origin, allowEmpty: true,
    requireLinkedIssue};
  let report = null;
  if (!tooLarge) {
    try { report = evaluatePreflight({...options, diff}); } catch (e) {
      if (e?.code !== 'diff_too_large') throw e;
      tooLarge = true;
    }
  }
  const extra = [];
  let verdict;
  if (tooLarge) {
    report = evaluatePreflight({...options, diff: ''});
    const files = [];
    for (let page = 1; page <= MAX_FILE_PAGES; page++) {
      const r = await get(`/repos/${repo}/pulls/${number}/files?per_page=100&page=${page}`);
      if (r.status !== 200 || !Array.isArray(r.json)) throw new GitBillsError('github_error', `GitHub API answered HTTP ${r.status} for the ${repo}#${number} file list.`);
      for (const f of r.json) {
        if (!isObj(f) || typeof f.filename !== 'string' || f.filename.length > 4096) continue;
        const old = typeof f.previous_filename === 'string' && f.previous_filename.length <= 4096 ? f.previous_filename : f.filename;
        files.push({oldPath: f.status === 'added' ? null : old, newPath: f.status === 'removed' ? null : f.filename});
      }
      if (r.json.length < 100) break;
    }
    const findings = (policy?.found || requireLinkedIssue
      ? policyFromFiles(policy?.found ? policy.rules : null, pr, files, {title, body, policyPath, requireLinkedIssue})
      : []).filter(f => !(exempt && f.rule === AGENTS_RULE));
    report.signals = findings.map(f => ({source: 'policy', rule: f.rule, detail: f.detail, severity: f.severity, path: f.path, line: null,
      remediation: POLICY_REMEDIATIONS[f.rule]}));
    report.signal_count = report.signals.length;
    report.policy.violations = findings.filter(f => f.severity !== 'info').map(f => f.rule);
    report.files_changed = Math.max(count(pr.changed_files), files.length);
    report.lines_added = count(pr.additions);
    report.lines_removed = count(pr.deletions);
    verdict = report.policy.violations.length || onTooLarge === 'block' ? 'blocked_policy' : 'review_recommended';
    extra.push(`The diff (${report.files_changed} files, +${report.lines_added} -${report.lines_removed}) is too large to read in full, so the 14 security rules and the slop heuristics did not run: `
      + (onTooLarge === 'block' ? 'blocked until a maintainer reviews it by hand (on-too-large: review lets it through as review_recommended).' : 'review it by hand.'));
  } else {
    if (exempt) exemptFromAgentsRule(report);
    verdict = report.verdict;
  }

  const requireVouch = requireVouchInput || policy?.rules.vouch === 'required';
  const hardBlocked = verdict === 'blocked_security' || verdict === 'blocked_slop';
  const held = requireVouch && (effective === 'newcomer' || effective === 'bot');
  if (standing.standing === 'denounced') {
    extra.push(`The author is denounced in ${mdCode(vouchSource, 80)}: blocked by this repository's policy.`);
    if (!hardBlocked) verdict = 'blocked_policy';
  } else if (held) {
    extra.push(`This repository requires a maintainer vouch for ${effective === 'bot' ? 'bot accounts VOUCHED.td does not list' : 'first-time contributors'} (AGENTS.md or require-vouch).`);
    if (!hardBlocked) verdict = 'blocked_policy';
  }
  if (discounted) extra.push(`AGENTS.md disables Scout co-signs (\`scout_vouches\`)${held ? ': waiting for a maintainer vouch' : ', so they do not count'}.`);

  for (const s of report.signals) {
    if (s.source !== 'security' || !s.path || !['critical', 'high', 'medium'].includes(s.severity)) continue;
    const level = s.severity === 'medium' ? 'warning' : 'error';
    const at = Number.isSafeInteger(s.line) ? `,line=${s.line}` : '';
    log(`::${level} file=${escProp(s.path)}${at},title=${escProp(`GitBills ${s.rule}`)}::${escData(s.remediation)}`);
  }
  // The pull request must still be at the commit this run read: else the report is about a commit nobody will merge.
  let now = null;
  try {
    const again = await get(`/repos/${repo}/pulls/${number}`);
    now = again.status === 200 && isObj(again.json) && isObj(again.json.head) ? shaOf(again.json.head.sha) : null;
  } catch { now = null; }
  if (now !== headSha) {
    extra.unshift(`The pull request moved to ${now ? `\`${now.slice(0, 12)}\`` : 'an unknown commit'} while this run read \`${headSha.slice(0, 12)}\`: this report is stale, so the run fails. The new head gets its own run.`);
  }

  const prBadgeUrl = `${origin}/badge/pr/${repo}/${number}.svg`;
  let proveVerdict = 'not_run';
  let attestationId = '';
  let attestationTrailer = '';
  let proveSummary = null;
  let proveRan = false;

  if (proveCommand && now === headSha) {
    const headRepoFull = isObj(pr.head) && isObj(pr.head.repo) && typeof pr.head.repo.full_name === 'string'
      ? pr.head.repo.full_name : '';
    const isFork = !headRepoFull || headRepoFull.toLowerCase() !== repo.toLowerCase();
    if (isFork && !allowForkProve) {
      proveVerdict = 'skipped_fork';
      extra.push('Execution proof (`prove-command`) skipped on external fork pull request for RCE protection (set `allow-fork-prove: \'true\'` only in an isolated sandbox).');
    } else {
      proveRan = true;
      const proof = await proveImpl({
        cwd: env.GITBILLS_PROVE_CWD || env.GITHUB_WORKSPACE || process.cwd(),
        base: baseSha,
        head: headSha,
        shellCommand: proveCommand,
        timeout: proveTimeout,
        sandbox,
        repo,
        env,
      });
      proveVerdict = isObj(proof) && typeof proof.verdict === 'string' && /^[\x21-\x7e]{1,48}$/.test(proof.verdict)
        ? proof.verdict : 'failed';
      if (isObj(proof) && proof.verdict === 'proven') {
        const rawKey = (env.GITBILLS_SIGNING_KEY || '').trim();
        const rawHandle = (env.GITBILLS_SIGNER_HANDLE || '').trim().replace(/^@/, '') || 'gh-actions-runner';
        const network = (env.GITBILLS_NETWORK || '').trim() || 'valun-testnet-1';
        const signer = rawKey
          ? {secret_key: rawKey, handle: rawHandle, network}
          : generateIdentity({handle: rawHandle, network});
        const att = createAttestationFromProof({...proof, test_command: proof.test_command ?? proveCommand}, signer, {
          attester_handle: rawHandle,
          repo,
          pr_number: number,
          network,
        });
        const fullTrailer = formatAttestationTrailer(att);
        const singleLineTrailer = fullTrailer.split('\n').find(l => l.startsWith('GitBills-Attestation: '))
          ?? fullTrailer.replace(/[\r\n]+/g, ' ');
        proveVerdict = 'proven';
        attestationId = att.attestation_id;
        attestationTrailer = singleLineTrailer;
        proveSummary = {
          verdict: 'proven',
          attestation_id: att.attestation_id,
          attester_handle: att.attester_handle,
          fail_before_exit: att.fail_before_exit,
          pass_after_exit: att.pass_after_exit,
          trailer: singleLineTrailer,
        };
      } else if (proveVerdict === 'tautological_test' && failOnTautological) {
        extra.push('Execution proof (`prove-command`) returned `tautological_test` (test passed before the fix): blocked by `fail-on-tautological`.');
        if (!verdict.startsWith('blocked_')) verdict = 'blocked_slop';
      } else {
        extra.push(`Execution proof (\`prove-command\`) finished with verdict ${mdCode(proveVerdict, 40)} (no attestation signed).`);
      }
    }
  }

  const blocked = verdict.startsWith('blocked_');
  const code = failOn === 'never' ? 0 : failOn === 'review' ? (verdict === 'ready' ? 0 : 1) : (blocked ? 1 : 0);

  const summary = summaryMarkdown({
    repo, number, origin, report, standing, effective, verdict, extra, vouchSource, scanned: !tooLarge,
    proveSummary, proveRan, proveVerdict,
  });
  if (env.GITHUB_STEP_SUMMARY) appendSafeFile(env.GITHUB_STEP_SUMMARY, `${summary}\n`, 'GITHUB_STEP_SUMMARY');
  if (env.GITHUB_OUTPUT) {
    const q = v => (tooLarge ? '?' : v);
    appendSafeFile(env.GITHUB_OUTPUT, [
      `verdict=${verdict}`,
      `risk-grade=${q(report.risk_grade)}`,
      `risk-score=${q(report.risk_score)}`,
      `slop-score=${q(report.slop_score)}`,
      `standing=${standing.standing}`,
      `head-sha=${headSha}`,
      `receipt-url=${report.receipt_url ?? ''}`,
      `pr-badge-url=${prBadgeUrl}`,
      `prove-verdict=${proveVerdict}`,
      `attestation-id=${attestationId}`,
      `attestation-trailer=${attestationTrailer}`,
    ].join('\n') + '\n', 'GITHUB_OUTPUT');
  }
  if (now !== headSha) {
    log(`::error title=GitBills PR Gate::${escData(`${repo}#${number} moved from ${headSha} to ${now ?? 'an unknown commit'} during this run: re-run the gate on the new head.`)}`);
    return 1;
  }
  log(`GitBills PR Gate: ${verdict} (${tooLarge ? 'not scanned' : `grade ${report.risk_grade}, slop ${report.slop_score}/100`}, standing ${standing.standing}) for ${repo}#${number} at ${headSha.slice(0, 12)}`);

  const write = async (url, method, payload) => {
    try {
      return (await requestJson(url, {method, body: JSON.stringify(payload), fetchImpl, timeoutMs: 30_000,
        headers: {...headers, 'content-type': 'application/json'}})).status;
    } catch { return 0; }
  };
  if (commentMode !== 'false') {
    const mine = comments.find(c => isObj(c) && Number.isSafeInteger(c.id) && c.id > 0 && isObj(c.user) && c.user.type === 'Bot'
      && typeof c.body === 'string' && c.body.startsWith(MARKER));
    const status = mine ? await write(`${api}/repos/${repo}/issues/comments/${mine.id}`, 'PATCH', {body: summary})
      : await write(`${api}/repos/${repo}/issues/${number}/comments`, 'POST', {body: summary});
    if (status !== 200 && status !== 201) {
      const msg = `Sticky comment not written (HTTP ${status}): a pull_request run from a fork gets a read-only token; the job summary has the full report.`;
      log(commentMode === 'true' ? `::warning title=GitBills::${escData(msg)}` : msg);
    }
  }
  // A commit status on the head too, so a re-check a vouch comment starts reaches the pull request (statuses: write).
  const description = `${verdict}${tooLarge ? ' (not scanned)' : ` (grade ${report.risk_grade}, slop ${report.slop_score}/100)`}`.slice(0, 140);
  const st = await write(`${api}/repos/${repo}/statuses/${headSha}`, 'POST', {state: code === 0 ? 'success' : 'failure', context: STATUS_CONTEXT,
    description, ...(report.receipt_url ? {target_url: report.receipt_url} : {})});
  if (st !== 201 && st !== 200) log(`Commit status ${STATUS_CONTEXT} not set (HTTP ${st}): grant statuses: write to set it.`);
  return code;
}
