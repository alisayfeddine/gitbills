// GitBills for VS Code, Cursor and Windsurf: the logic, with no VS Code API, so node --test runs it (test/vscode.test.js).
// The gitbills.command setting as an argument list; the runner (execFile and an argument array, never a shell; one
// process at a time; 15 seconds and 1 MiB of output at most); a gitbills-preflight/1 report, or the reason there is
// none, as status-bar text and a plain-text tooltip; the receipt preflight --markdown prints; a remote's repository.
'use strict';
const childProcess = require('child_process');
const path = require('path');
const MANIFEST = require('./package.json');

const PROTOCOL = 'gitbills-preflight/1';
const DEFAULT_ORIGIN = 'https://gitbills.com';
// The pinned default is written once, in package.json (contributes.configuration).
const DEFAULT_COMMAND = Object.freeze([...MANIFEST.contributes.configuration.properties['gitbills.command'].default]);
const TIMEOUT_MS = 15000;
const MAX_OUTPUT_BYTES = 1048576;
const SHOWN_SIGNALS = 5;

// ---------- text from gitbills or a report: one line, hidden characters as [U+XXXX] (src/text.js displayText) ----------
const HIDDEN_RANGES = [[0x00, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x34f, 0x34f], [0x61c, 0x61c], [0x115f, 0x1160],
  [0x17b4, 0x17b5], [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164],
  [0xd800, 0xdfff], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff9, 0xfffb], [0xe0000, 0xe007f]];
function plainText(value, max = 200) {
  const out = [];
  let n = 0;
  for (const ch of String(value ?? '')) {
    if (n === max) { out.push('...'); break; }
    const cp = ch.codePointAt(0);
    out.push(cp >= 0x09 && cp <= 0x0d ? ' ' : HIDDEN_RANGES.some(([a, b]) => cp >= a && cp <= b)
      ? `[U+${cp.toString(16).toUpperCase().padStart(4, '0')}]` : ch);
    n++;
  }
  return out.join('').trim();
}
// VS Code makes [label](target) in a notification a link, command: targets included; text from gitbills never is one.
const noLinks = s => s.replace(/\]\(/g, '] (');
const shown = (value, max) => (typeof value === 'string' ? noLinks(plainText(value, max)) : '?');
const num = v => (Number.isSafeInteger(v) ? String(v) : '?');

// ---------- settings ----------
/**
 * The gitbills.command setting as {file, args}, else {error}: an array of the executable and its first arguments, or
 * one string, the executable alone (never split: nothing here is a shell). The executable is a name found on PATH or
 * an absolute path, never a relative one. Unset is the pinned default.
 */
function resolveCommand(value) {
  const list = value === undefined || value === null ? DEFAULT_COMMAND : typeof value === 'string' ? [value] : value;
  if (!Array.isArray(list) || list.length < 1 || list.length > 32
    || !list.every(a => typeof a === 'string' && a.length >= 1 && a.length <= 4096 && !/[\x00-\x1f\x7f]/.test(a))) {
    return {error: 'gitbills.command must be an executable, or an array of the executable and its arguments: 1 to 32 non-empty strings without control characters.'};
  }
  const file = list[0];
  if (file.trim() !== file) return {error: 'gitbills.command: the executable must not start or end with a space.'};
  if (/[\\/:]/.test(file) && !path.isAbsolute(file)) {
    return {error: 'gitbills.command: name the executable (found on PATH) or give its absolute path, not a relative one.'};
  }
  return {file, args: list.slice(1)};
}

const ORIGIN_RE = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[1-9][0-9]{0,4})?$|^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[1-9][0-9]{0,4})?$/;
/** The gitbills.origin setting, read as src/preflight.js reads one (https, or http on loopback, no path); else null. */
function cleanOrigin(value) {
  if (typeof value !== 'string') return null;
  const s = value.trim().toLowerCase().replace(/\/+$/, '');
  return s.length <= 253 && ORIGIN_RE.test(s) && !/(?:^|[./])xn--/.test(s) ? s : null;
}

// ---------- running gitbills ----------
/** How a run ended, from execFile's callback: {code, stdout, stderr, failure}; failure says why there is no exit status. */
function settle(error, stdout, stderr) {
  const r = {code: 0, stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), failure: null};
  if (!error) return r;
  r.code = null;
  if (error.code === 'ENOENT') r.failure = 'not_found';
  else if (error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') r.failure = 'too_large';
  else if (error.killed) r.failure = 'timeout';  // the runner kills a child only when its time is up, or on dispose
  else if (Number.isSafeInteger(error.code)) r.code = error.code;
  else r.failure = error.signal ? 'signal' : 'not_runnable';
  return r;
}

/**
 * The gitbills runner: one process at a time (each run waits for the one before it), an argument array and no shell,
 * at most 15 seconds and 1 MiB per output stream. It runs from `cwd`, this extension's own folder, never the
 * workspace: on Windows a bare name is looked for in the current folder first, and npx and uvx read config files from
 * it, so a checkout's planted uvx.exe, .npmrc or uv.toml never comes into play. The repository goes in as --cwd.
 */
function createRunner({execFile = childProcess.execFile, cwd = __dirname, env = process.env, timeoutMs = TIMEOUT_MS,
  maxBytes = MAX_OUTPUT_BYTES} = {}) {
  let tail = Promise.resolve(), child = null, closed = false;
  const launch = (command, args, extraEnv) => new Promise(resolve => {
    if (closed) { resolve({code: null, stdout: '', stderr: '', failure: 'closed'}); return; }
    const done = (error, stdout, stderr) => {
      child = null;
      const r = settle(error, stdout, stderr);
      resolve(closed ? {...r, failure: 'closed'} : r);
    };
    try {
      child = execFile(command.file, [...command.args, ...args], {cwd, env: {...env, ...extraEnv}, encoding: 'utf8', shell: false,
        windowsHide: true, timeout: timeoutMs, maxBuffer: maxBytes}, done);
    } catch (error) {
      done(error, '', '');
    }
  });
  return {
    run(command, args, extraEnv = {}) {
      const job = tail.then(() => launch(command, args, extraEnv));
      tail = job;
      return job;
    },
    dispose() {
      closed = true;
      if (child) child.kill();
    },
  };
}

/**
 * One task at a time, coalesced: request() starts task() unless a run is waiting to start, which it then joins. While
 * a run goes on, any number of requests leave exactly one rerun to follow it. Each request's promise ends with the run
 * that covers it.
 */
function singleFlight(task) {
  let tail = Promise.resolve(), waiting = null;
  return function request() {
    if (waiting) return waiting;
    const run = tail.then(() => { waiting = null; return task(); }).then(() => undefined, () => undefined);
    waiting = run;
    tail = run;
    return run;
  };
}

// ---------- what a run means ----------
const STATES = Object.freeze({
  ready: Object.freeze({text: '$(shield) GitBills: ready', tone: 'ok'}),
  review: Object.freeze({text: '$(eye) GitBills: review', tone: 'warning'}),
  blocked: Object.freeze({text: '$(error) GitBills: blocked', tone: 'error'}),
  unknown: Object.freeze({text: "$(question) GitBills: can't check", tone: 'muted'}),
});
const VERDICT_STATES = new Map([['ready', 'ready'], ['empty_diff', 'ready'], ['review_recommended', 'review'],
  ['blocked_security', 'blocked'], ['blocked_slop', 'blocked'], ['blocked_policy', 'blocked']]);
const ADVICE = new Map([
  ['ready', 'Ready: GitBills: Copy PR Receipt Markdown copies the receipt for the pull request description.'],
  ['empty_diff', 'Nothing to check yet: no change against the base branch.'],
  ['review_recommended', 'Review recommended: fix each finding, or explain it in the pull request description.'],
  ['blocked_security', 'Blocked: fix every critical and high security finding, then run the preflight again.'],
  ['blocked_slop', 'Blocked: fix the slop findings, then run the preflight again.'],
  ['blocked_policy', "Blocked: the change breaks this repository's AGENTS.md policy; fix it, then run the preflight again."],
]);
const FAILURES = Object.freeze({
  not_found: 'the gitbills.command executable was not found on PATH. The default runs uvx: install uv (https://docs.astral.sh/uv/), or set gitbills.command to a gitbills executable.',
  timeout: 'it ran for more than 15 seconds and was stopped. A first uvx run downloads gitbills: run the gitbills.command once in a terminal, then run the preflight again.',
  too_large: 'it printed more than 1 MiB.',
  signal: 'it was stopped by a signal.',
  not_runnable: 'the gitbills.command executable could not be started (on Windows a .cmd or .bat file needs a shell, which this extension never uses: name an .exe).',
  closed: 'the extension is shutting down.',
});
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const SOURCES = new Set(['security', 'policy', 'slop', 'diff']);

/** The status of a run that gave no verdict, with its reason as plain text. */
function cannotCheck(reason) {
  return {state: 'unknown', ...STATES.unknown, tooltip: `GitBills can't check this branch: ${shown(reason, 400)}`, verdict: null, repo: null};
}

// gitbills' own error line (the last "gitbills ..." line on stderr), else the last two lines (a runner's error), as text.
function errorLine(stderr) {
  const lines = String(stderr ?? '').split(/\r?\n/).map(l => l.trim()).filter(l => l && !/^gitbills preflight: note: /.test(l));
  const own = lines.filter(l => /^gitbills\b/.test(l)).pop();
  return shown(own ?? lines.slice(-2).join(' '), 300);
}
const notes = stderr => String(stderr ?? '').split(/\r?\n/).map(l => /^gitbills preflight: note: (.+)$/.exec(l.trim())).filter(Boolean)
  .slice(0, 2).map(m => m[1]);

function readReport(stdout) {
  let r;
  try { r = JSON.parse(stdout); } catch { return null; }
  return r && typeof r === 'object' && !Array.isArray(r) && r.protocol === PROTOCOL && VERDICT_STATES.has(r.verdict) ? r : null;
}

/** A gitbills-preflight/1 report as tooltip lines: verdict, grade, counts, the top findings with their fixes, advice. */
function reportTooltip(r, extra = []) {
  const lines = [`GitBills preflight: ${r.verdict} (${PROTOCOL}, offline)`];
  if (r.verdict !== 'empty_diff') {
    const p = r.policy && typeof r.policy === 'object' ? r.policy : {};
    const broken = Array.isArray(p.violations) ? p.violations.length : 0;
    const policy = p.found !== true ? 'no AGENTS.md policy' : broken ? `AGENTS.md policy: ${broken} violation(s)` : 'AGENTS.md policy met';
    const grade = typeof r.risk_grade === 'string' && /^[ABCDF]$/.test(r.risk_grade) ? r.risk_grade : '?';
    lines.push(`Grade ${grade}: security risk ${num(r.risk_score)}/100; slop ${num(r.slop_score)}/100; ${policy}`);
    lines.push(`${num(r.files_changed)} file(s), +${num(r.lines_added)} -${num(r.lines_removed)}, ${num(r.signal_count)} signal(s)`);
  }
  const signals = (Array.isArray(r.signals) ? r.signals : []).filter(s => s && typeof s === 'object').slice(0, SHOWN_SIGNALS);
  for (const s of signals) {
    const detail = typeof s.detail !== 'string' || !s.detail || s.detail === s.rule ? ''
      : s.source === 'policy' ? ` (${shown(s.detail, 120)})` : `/${shown(s.detail, 60)}`;
    const where = `${typeof s.path === 'string' && s.path ? ` in ${shown(s.path, 120)}` : ''}${Number.isSafeInteger(s.line) ? ` line ${s.line}` : ''}`;
    const severity = SEVERITIES.has(s.severity) ? s.severity : '?', source = SOURCES.has(s.source) ? s.source : '?';
    lines.push(`- ${severity} ${source} ${shown(s.rule, 60)}${detail}${where}: ${shown(s.remediation, 200)}`);
  }
  const total = Number.isSafeInteger(r.signal_count) ? r.signal_count : signals.length;
  if (total > signals.length) lines.push(`- ${total - signals.length} more: gitbills preflight lists them all.`);
  for (const n of extra) lines.push(`Note: ${shown(n, 200)}`);
  lines.push(ADVICE.get(r.verdict));
  return lines.join('\n');
}

/**
 * A preflight --json run as the status bar shows it: {state, text, tone, tooltip, verdict, repo}. A verdict needs a
 * gitbills-preflight/1 report and the exit status that goes with it (0: ready, review_recommended or empty_diff; 1: a
 * blocked_ verdict); anything else (exit 2, no runner, a timeout, a report its status contradicts) is "can't check".
 * Every value from the report is checked, or shown as plain text with hidden characters marked.
 */
function parsePreflightStatus(exitCode, stdout, stderr, failure = null) {
  if (failure) return cannotCheck(FAILURES[failure] ?? FAILURES.not_runnable);
  if (exitCode !== 0 && exitCode !== 1) {
    return cannotCheck(errorLine(stderr) || (exitCode === 2 ? 'gitbills could not check the change (exit 2).' : `gitbills exited with status ${num(exitCode)}.`));
  }
  const r = readReport(stdout);
  if (!r) return cannotCheck(errorLine(stderr) || `gitbills printed no ${PROTOCOL} report.`);
  const state = VERDICT_STATES.get(r.verdict);
  if ((state === 'blocked') !== (exitCode === 1)) return cannotCheck(`the report says ${r.verdict}, but gitbills exited with status ${exitCode}.`);
  return {state, ...STATES[state], tooltip: reportTooltip(r, notes(stderr)), verdict: r.verdict, repo: cleanSlug(r.repo)};
}

/** What preflight --markdown printed, to copy exactly as printed: {markdown, verdict, blocked}, else {error}. */
function parseMarkdownReceipt(exitCode, stdout, stderr, failure = null) {
  if (failure) return {error: FAILURES[failure] ?? FAILURES.not_runnable};
  if (exitCode !== 0 && exitCode !== 1) return {error: errorLine(stderr) || `gitbills exited with status ${num(exitCode)}.`};
  const m = /^\*\*GitBills preflight:\*\* `([a-z_]{1,40})`/.exec(String(stdout ?? ''));
  if (!m || !VERDICT_STATES.has(m[1])) return {error: errorLine(stderr) || 'gitbills printed no receipt.'};
  if ((VERDICT_STATES.get(m[1]) === 'blocked') !== (exitCode === 1)) return {error: `the receipt says ${m[1]}, but gitbills exited with status ${exitCode}.`};
  return {markdown: stdout, verdict: m[1], blocked: exitCode === 1};
}

// ---------- the repository on GitHub ----------
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const NAME_RE = /^[A-Za-z0-9_.-]{1,100}$/;
/** owner/repo, lowercased, when both parts are valid on GitHub (as src/vouch.js cleanRepo checks them); else null. */
function cleanSlug(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('/');
  if (parts.length !== 2 || !OWNER_RE.test(parts[0]) || !NAME_RE.test(parts[1]) || parts[1] === '.' || parts[1] === '..'
    || parts[1].endsWith('.git')) return null;
  return value.toLowerCase();
}
const REMOTE_RE = /^(?:https:\/\/(?:[^@/\s]+@)?github\.com\/|ssh:\/\/git@github\.com(?::22)?\/|git@github\.com:|git:\/\/github\.com\/)([^/\s]+)\/([^/\s]+?)(?:\.git)?\/?$/;
/** owner/repo of a github.com remote URL (https, ssh or git@github.com:), as src/local.js reads origin; else null. */
function parseGitRemoteSlug(url) {
  if (typeof url !== 'string' || url.length > 2048) return null;
  const m = REMOTE_RE.exec(url.trim());
  return m ? cleanSlug(`${m[1]}/${m[2]}`) : null;
}
/** The repository whose queue a pull request joins: the upstream remote's (a fork's parent), else origin's. */
function remoteSlug(remotes) {
  const list = Array.isArray(remotes) ? remotes : [];
  for (const name of ['upstream', 'origin']) {
    const r = list.find(x => x && x.name === name);
    const slug = r ? parseGitRemoteSlug(r.fetchUrl) ?? parseGitRemoteSlug(r.pushUrl) : null;
    if (slug) return slug;
  }
  return null;
}
/** The repository's triage queue on GitBills (origin checked, repository checked); null without a repository. */
function queueUrl(origin, slug) {
  const repo = cleanSlug(slug);
  return repo === null ? null : `${cleanOrigin(origin) ?? DEFAULT_ORIGIN}/${repo}`;
}
/** A branch and commit as one key (the git extension's HEAD): a change of either is a new key. */
const headKey = head => `${typeof head?.name === 'string' ? head.name : ''}\n${typeof head?.commit === 'string' ? head.commit : ''}`;

module.exports = {PROTOCOL, DEFAULT_ORIGIN, DEFAULT_COMMAND, TIMEOUT_MS, MAX_OUTPUT_BYTES, STATES, plainText, resolveCommand,
  cleanOrigin, settle, createRunner, singleFlight, cannotCheck, parsePreflightStatus, parseMarkdownReceipt, cleanSlug,
  parseGitRemoteSlug, remoteSlug, queueUrl, headKey};
