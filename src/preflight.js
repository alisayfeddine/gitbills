// The preflight report (gitbills-preflight/1): one diff through the 14-rule security X-Ray, the slop heuristics and
// the repository's AGENTS.md policy, offline, with a verdict, a grade and a two-line receipt for the PR description.
import {parseDiff, MAX_DIFF_BYTES} from './diff.js';
import {scanDiff, riskGrade, SEVERITY_POINTS, SEVERITY_RANK, RULE_IDS} from './scan.js';
import {evaluateSlop, SLOP_REMEDIATIONS, SLOP_POINTS} from './slop.js';
import {parsePolicy, evaluatePolicy, POLICY_REMEDIATIONS} from './policy.js';
import {cleanRepo} from './vouch.js';
import {displayText, mdCode, sha256Hex, hasLoneSurrogate, fail} from './text.js';
import {NPX_COMMAND, UVX_COMMAND} from './version.js';

export const PREFLIGHT_PROTOCOL = 'gitbills-preflight/1';
export const DEFAULT_ORIGIN = 'https://gitbills.com';
export const VERDICTS = Object.freeze(['ready', 'review_recommended', 'blocked_policy', 'blocked_slop', 'blocked_security', 'empty_diff']);
export const MAX_SIGNALS = 64;
export const MAX_TITLE_CHARS = 1000;
export const MAX_BODY_CHARS = 65_536;
const SOURCE_RANK = {security: 0, policy: 1, slop: 2, diff: 3};
const OPTION_KEYS = new Set(['diff', 'title', 'body', 'repo', 'prNumber', 'policy', 'policySource', 'policyPath', 'knownAiConfigRoots',
  'origin', 'allowEmpty', 'requireLinkedIssue']);
const ORIGIN_RE = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}(?::[1-9][0-9]{0,4})?$|^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[1-9][0-9]{0,4})?$/;
const slopSeverity = points => (points >= 90 ? 'critical' : points >= 50 ? 'high' : points >= 30 ? 'medium' : 'low');

/** A clean origin for receipt links and API calls (https, or http on loopback, no path); else the default. */
export function cleanOrigin(value, fallback = DEFAULT_ORIGIN) {
  if (typeof value !== 'string') return fallback;
  const s = value.trim().toLowerCase().replace(/\/+$/, '');
  return s.length <= 253 && ORIGIN_RE.test(s) && !/(?:^|[./])xn--/.test(s) ? s : fallback;
}

const text = (name, value, max) => {
  const s = value === undefined || value === null ? '' : value;
  if (typeof s !== 'string' || s.length > max) fail('invalid_field', `${name} must be a string of at most ${max} characters.`);
  if (hasLoneSurrogate(s)) fail('invalid_field', `${name} is not valid Unicode (a lone surrogate).`);
  return s;
};

/** The gitbills-preflight/1 report of one unified diff (types in index.d.ts). Throws GitBillsError on bad input. */
export function evaluatePreflight(options = {}) {
  const started = performance.now();
  const o = options ?? {};
  if (typeof o !== 'object' || Array.isArray(o)) fail('invalid_options', 'Pass the options as an object.');
  for (const k of Object.keys(o)) if (!OPTION_KEYS.has(k)) fail('invalid_options', `Unknown option ${JSON.stringify(k).slice(0, 40)}.`);
  const allowEmpty = o.allowEmpty === true;
  const requireLinkedIssue = o.requireLinkedIssue === true;
  const diff = o.diff === undefined || o.diff === null ? (allowEmpty ? '' : null) : o.diff;
  if (typeof diff !== 'string') fail('invalid_diff', 'Provide the unified diff as a string.');
  if (diff.length > MAX_DIFF_BYTES || Buffer.byteLength(diff, 'utf8') > MAX_DIFF_BYTES) {
    fail('diff_too_large', `The diff is over ${MAX_DIFF_BYTES} bytes (UTF-8): check it in smaller parts.`);
  }
  if (hasLoneSurrogate(diff)) fail('invalid_diff', 'The diff is not valid Unicode (a lone surrogate).');
  const title = text('title', o.title, MAX_TITLE_CHARS);
  const body = text('body', o.body, MAX_BODY_CHARS);
  const policyText = o.policy === undefined || o.policy === null ? null : text('policy', o.policy, 262_144);
  const policySource = typeof o.policySource === 'string' ? displayText(o.policySource, 200) : (policyText === null ? null : 'AGENTS.md');
  const policyPath = typeof o.policyPath === 'string' && o.policyPath.length <= 4096 ? o.policyPath : null;
  const repo = o.repo === undefined || o.repo === null ? null : cleanRepo(o.repo);
  let prNumber = null;
  if (o.prNumber !== undefined && o.prNumber !== null) {
    if (!Number.isSafeInteger(o.prNumber) || o.prNumber < 1 || o.prNumber > 999_999_999) fail('invalid_pr', 'prNumber must be a whole number from 1.');
    prNumber = o.prNumber;
  }
  const roots = Array.isArray(o.knownAiConfigRoots) ? o.knownAiConfigRoots.filter(r => typeof r === 'string').slice(0, 256) : [];
  const origin = cleanOrigin(o.origin);
  const receiptUrl = repo === null ? null : prNumber === null ? `${origin}/${repo}` : `${origin}/${repo}/pull/${prNumber}`;
  const policy = policyText === null ? null : parsePolicy(policyText);
  const policyInfo = {
    source: policySource,
    found: Boolean(policy?.found),
    rules: policy?.found ? compactRules(policy.rules) : {},
    violations: [],
  };

  const base = {protocol: PREFLIGHT_PROTOCOL};
  if (diff.trim() === '') {
    return finish({...base, verdict: 'empty_diff', ok: true, exit_code: 0, risk_grade: 'A', risk_score: 0, slop_score: 0,
      rules_checked: RULE_IDS.length, files_changed: 0, lines_added: 0, lines_removed: 0, signal_count: 0, signals: [],
      slop_reasons: [], policy: policyInfo, diff_sha256: '', repo, pr_number: prNumber, receipt_url: receiptUrl}, started);
  }
  const parsed = parseDiff(diff);
  const scan = scanDiff(parsed);
  const slop = evaluateSlop(parsed, {title, body, knownAiConfigRoots: roots});
  const policyFindings = policy?.found || requireLinkedIssue
    ? evaluatePolicy(parsed, policy?.found ? policy.rules : null, {title, body, policyPath, requireLinkedIssue})
    : [];
  policyInfo.violations = policyFindings.filter(f => f.severity !== 'info').map(f => f.rule);

  const found = [...scan.signals];
  for (const f of policyFindings) {
    found.push({source: 'policy', rule: f.rule, detail: f.detail, severity: f.severity, path: f.path, line: null,
      remediation: POLICY_REMEDIATIONS[f.rule]});
  }
  for (const code of slop.reasons) {
    found.push({source: 'slop', rule: code, detail: slop.details?.[code] ?? code, severity: slopSeverity(slopPoints(code)), path: null, line: null,
      remediation: SLOP_REMEDIATIONS[code]});
  }
  const ranked = found.map((s, i) => [s, i]).sort((a, b) => SEVERITY_RANK[a[0].severity] - SEVERITY_RANK[b[0].severity]
    || SOURCE_RANK[a[0].source] - SOURCE_RANK[b[0].source] || a[1] - b[1]).map(e => e[0]);
  // A high diff signal is code nobody can read (binary, or padded past the scan cap): it blocks like a security finding.
  const securityBlocked = found.some(s => (s.source === 'security' || s.source === 'diff') && (s.severity === 'critical' || s.severity === 'high'));
  const policyBlocked = policyInfo.violations.length > 0;
  const verdict = securityBlocked ? 'blocked_security' : slop.slop_detected ? 'blocked_slop' : policyBlocked ? 'blocked_policy'
    : found.some(s => s.severity !== 'info') ? 'review_recommended' : 'ready';
  const ok = !verdict.startsWith('blocked_');
  const score = Math.min(100, found.reduce((n, s) => n + (s.source === 'security' || s.source === 'diff' ? SEVERITY_POINTS[s.severity] : 0), 0));
  return finish({
    ...base,
    verdict,
    ok,
    exit_code: ok ? 0 : 1,
    risk_grade: riskGrade(score),
    risk_score: score,
    slop_score: slop.score,
    rules_checked: RULE_IDS.length,
    files_changed: parsed.paths.length,
    lines_added: parsed.linesAdded,
    lines_removed: parsed.linesRemoved,
    signal_count: ranked.length,
    signals: ranked.slice(0, MAX_SIGNALS),
    slop_reasons: slop.reasons,
    policy: policyInfo,
    diff_sha256: sha256Hex(diff.replace(/\r\n/g, '\n')),
    repo,
    pr_number: prNumber,
    receipt_url: receiptUrl,
  }, started);
}

const slopPoints = code => SLOP_POINTS[code] ?? 50;

function compactRules(rules) {
  const out = {};
  for (const [k, v] of Object.entries(rules)) if (v !== null && !(Array.isArray(v) && !v.length)) out[k] = v;
  return out;
}

function finish(report, started) {
  report.markdown_receipt = receiptMarkdown(report);
  report.elapsed_ms = Math.round((performance.now() - started) * 100) / 100;
  return report;
}

function policyPhrase(r) {
  const n = r.policy.violations.length;
  if (!r.policy.found) return n ? `policy: ${n} violation(s)` : 'no AGENTS.md policy';
  return n ? `AGENTS.md policy: ${n} violation(s)` : 'AGENTS.md policy met';
}

/** The two Markdown lines for a pull request description; every value from the diff sits in a code span. */
export function receiptMarkdown(r) {
  const first = r.verdict === 'empty_diff'
    ? '**GitBills preflight:** `empty_diff`: no changes to check.'
    : `**GitBills preflight:** ${mdCode(r.verdict)}, grade ${mdCode(r.risk_grade)} (security risk ${r.risk_score}/100), `
      + `slop ${r.slop_score}/100, ${policyPhrase(r)}, ${r.signal_count} signal(s), diff ${mdCode(r.diff_sha256.slice(0, 12))}`;
  const link = r.receipt_url === null ? '' : ` Receipt: [${r.receipt_url.replace(/^https?:\/\//, '')}](${r.receipt_url})`;
  return `${first}\nChecked offline with \`${NPX_COMMAND} preflight\` (${PREFLIGHT_PROTOCOL}, ${r.rules_checked} security rules, nothing sent).${link}`;
}

const ADVICE = {
  blocked_security: 'Blocked: fix every critical and high security finding above, then run gitbills preflight again.',
  blocked_slop: 'Blocked: fix the slop findings above, then run gitbills preflight again.',
  blocked_policy: 'Blocked: the change breaks this repository\'s AGENTS.md policy; fix it, then run gitbills preflight again.',
  review_recommended: 'Review recommended: fix each finding above, or explain it in the pull request description.',
  ready: 'Ready: paste the output of gitbills preflight --markdown into the pull request description.',
  empty_diff: 'No changes to check: commit your work, or pass --base REF or --diff FILE.',
};
const SHOWN = 20;
const num = v => (Number.isSafeInteger(v) ? String(v) : '?');

/** A report as terminal lines; untrusted text is shown with hidden characters marked as [U+XXXX]. */
export function formatPreflightTerminal(r) {
  const t = (v, max = 200) => displayText(v ?? '', max);
  const ms = typeof r.elapsed_ms === 'number' ? r.elapsed_ms.toFixed(2) : '?';
  const lines = [`GitBills preflight: ${t(r.verdict, 40)} (${PREFLIGHT_PROTOCOL}, ${ms} ms, nothing sent)`];
  if (r.verdict !== 'empty_diff') {
    lines.push(`  Grade ${t(r.risk_grade, 2)}: security risk ${num(r.risk_score)}/100 from ${num(r.rules_checked)} rules; slop ${num(r.slop_score)}/100; ${policyPhrase(r)}`);
    lines.push(`  ${num(r.files_changed)} file(s), +${num(r.lines_added)} -${num(r.lines_removed)}, diff sha256 ${t(r.diff_sha256, 64)}`);
  }
  for (const s of r.signals.slice(0, SHOWN)) {
    const where = `${s.path ? ` in ${t(s.path)}` : ''}${Number.isSafeInteger(s.line) ? ` line ${s.line}` : ''}`;
    const detail = !s.detail || s.detail === s.rule ? '' : s.source === 'policy' ? ` (${t(s.detail, 120)})` : `/${t(s.detail, 60)}`;
    lines.push(`  - ${s.severity} ${s.source} ${t(s.rule, 60)}${detail}${where}: ${t(s.remediation, 300)}`);
  }
  if (r.signal_count > SHOWN) lines.push(`  - ${r.signal_count - SHOWN} more signal(s): gitbills preflight --json lists them`);
  lines.push(`  ${Object.hasOwn(ADVICE, r.verdict) ? ADVICE[r.verdict] : ''}`);
  if (r.receipt_url) lines.push(`  Receipt: ${r.receipt_url}`);
  return lines.join('\n');
}

/** The Markdown rule for CLAUDE.md or AGENTS.md that makes an agent run the preflight before every pull request. */
export function renderAgentRule({repo = null} = {}) {
  const slug = repo === null ? null : cleanRepo(repo);
  const page = slug === null ? '' : ` This repository on GitBills: ${DEFAULT_ORIGIN}/${slug}`;
  return [
    '## Pull request preflight (GitBills)',
    `Before you open or update a pull request, run \`${NPX_COMMAND} preflight --base origin/main\` from the repository root `
      + `(\`${UVX_COMMAND} preflight\` is the same check). It reads only the local diff and sends nothing.`,
    'If it exits with any status but 0 (1: blocked_security, blocked_slop or blocked_policy; 2: it could not check the change), '
      + 'fix what it reports and run it again: never open a pull request until it exits 0.',
    `Paste what \`${NPX_COMMAND} preflight --markdown\` prints into the pull request description.${page}`,
  ].join('\n');
}
