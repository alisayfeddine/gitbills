// Executable AGENTS.md policy: the `## Pull requests from agents` section, read as `- Key: value` bullets that people
// and the preflight both understand. python/gitbills/policy.py reads the same rules the same way.
import {isCodeFile, isTestFile} from './slop.js';
import {displayText} from './text.js';

export const POLICY_PROTOCOL = 'gitbills-policy/1';
export const POLICY_HEADING = '## Pull requests from agents';
export const POLICY_MAX_BYTES = 262_144;
export const POLICY_BLOCK = [
  POLICY_HEADING,
  '- Preflight: run `npx --yes github:fitzss/gitbills preflight --markdown` and paste its receipt into the PR body.',
  '- Max files changed: 25',
  '- Max lines changed: 800',
  '- Tests: required for code changes',
  '- Protected paths: .github/workflows/, LICENSE',
].join('\n');

const HEADING_RE = /^(#{2,3})[ \t]+pull[ \t]+requests?[ \t]+from[ \t]+(?:ai[ \t]+)?agents[ \t]*:?[ \t]*#*[ \t]*$/i;
const BULLET_RE = /^[ \t]*[-*+][ \t]+([^\n]+)$/;
const KEYS = {
  preflight: 'preflight',
  'max-files-changed': 'max_files_changed', 'max-changed-files': 'max_files_changed', 'max-files': 'max_files_changed',
  'max-lines-changed': 'max_lines_changed', 'max-changed-lines': 'max_lines_changed', 'max-lines': 'max_lines_changed',
  'max-diff-lines': 'max_lines_changed',
  tests: 'tests', 'tests-required': 'tests',
  'protected-paths': 'protected_paths', 'forbidden-paths': 'protected_paths', 'do-not-touch': 'protected_paths',
  'issue-link': 'issue_link', 'linked-issue': 'issue_link',
  'ai-disclosure': 'ai_disclosure', 'disclose-ai': 'ai_disclosure', disclosure: 'ai_disclosure',
  dependencies: 'dependencies', 'new-dependencies': 'dependencies', 'runtime-dependencies': 'dependencies',
  vouch: 'vouch', 'first-time-contributors': 'vouch',
};
export const POLICY_RULE_KEYS = Object.freeze(['preflight', 'max_files_changed', 'max_lines_changed', 'tests',
  'protected_paths', 'issue_link', 'ai_disclosure', 'dependencies', 'vouch']);
// Keys lose Markdown emphasis; values lose backticks and the closing ** of a bold key (`**Tests:** required`), but
// keep * and _ (globs and paths need them).
const keyOf = s => s.replace(/[`*_]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
const plain = s => s.replace(/`/g, '').replace(/^[ \t]*(?:\*\*|__)(?=[ \t])/, '').replace(/^[ \t]+|[ \t]+$/g, '');
const REQUIRED_RE = /\b(?:required|require|must|yes|always|on|true)\b/i;
const NEGATIVE_RE = /^(?:optional|not[ \t]+required|no|never|off|false)\b/i;
const PATH_PATTERN_RE = /^[A-Za-z0-9_.*\/ -]{1,200}$/;

/** The `## Pull requests from agents` section of an AGENTS.md text: every rule (null when unset) and unread bullets. */
export function parsePolicy(text) {
  const rules = Object.fromEntries(POLICY_RULE_KEYS.map(k => [k, k === 'protected_paths' ? [] : null]));
  const result = {protocol: POLICY_PROTOCOL, found: false, heading_line: null, rules, unrecognized: []};
  const lines = String(text ?? '').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l));
  let level = 0, inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^[ \t]*(?:```|~~~)/.test(line)) { inFence = !inFence; continue; }
    if (inFence) continue;
    if (!result.found) {
      const h = HEADING_RE.exec(line);
      if (h) { result.found = true; result.heading_line = i + 1; level = h[1].length; }
      continue;
    }
    const next = /^(#{1,6})[ \t]/.exec(line);
    if (next && next[1].length <= level) break;
    const bullet = BULLET_RE.exec(line);
    if (!bullet) continue;
    const item = bullet[1];
    const colon = item.indexOf(':');
    const k = colon > 0 ? keyOf(item.slice(0, colon)) : '';
    const key = Object.hasOwn(KEYS, k) ? KEYS[k] : undefined;
    const value = colon > 0 ? plain(item.slice(colon + 1)) : '';
    if (!key || !readRule(rules, key, value)) {
      if (result.unrecognized.length < 20) result.unrecognized.push(displayText(item, 160));
    }
  }
  return result;
}

function readRule(rules, key, value) {
  if (key === 'preflight') { rules.preflight = !NEGATIVE_RE.test(value); return true; }
  if (key === 'max_files_changed' || key === 'max_lines_changed') {
    const n = /(?:^|[^0-9])([0-9]{1,9})(?![0-9])/.exec(value);
    if (!n || Number(n[1]) < 1) return false;
    rules[key] = Number(n[1]);
    return true;
  }
  if (key === 'protected_paths') {
    const items = value.split(',').map(p => p.replace(/^[ \t]+|[ \t]+$/g, '').replace(/^\.\//, '').replace(/^\/+/, ''))
      .filter(p => p && PATH_PATTERN_RE.test(p) && !p.split('/').includes('..'));
    for (const p of items) if (!rules.protected_paths.includes(p) && rules.protected_paths.length < 50) rules.protected_paths.push(p);
    return items.length > 0;
  }
  if (key === 'dependencies') {
    rules.dependencies = /\b(?:none|no[ \t]+new|not[ \t]+allowed|forbidden|zero|never)\b/i.test(value) ? 'none' : 'allowed';
    return true;
  }
  rules[key] = NEGATIVE_RE.test(value) ? 'optional' : REQUIRED_RE.test(value) ? 'required' : 'optional';
  return true;
}

function globToRegExp(pattern) {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '*') {
      if (pattern[i + 1] === '*') { re += '[^\\n\\r]*'; i++; } else re += '[^/]*';
    } else re += /[A-Za-z0-9_\/ -]/.test(c) ? c : `\\${c}`;
  }
  return new RegExp(`^${re}$`);
}
/** Whether a changed path falls under a protected-path pattern: `dir/`, an exact path (or folder), or a * / ** glob. */
export function matchesProtected(path, pattern) {
  if (pattern.includes('*')) return globToRegExp(pattern).test(path) || globToRegExp(`${pattern.replace(/\/+$/, '')}/**`).test(path);
  if (pattern.endsWith('/')) return path.startsWith(pattern);
  return path === pattern || path.startsWith(`${pattern}/`);
}

// The new file as the hunks show it: context and added lines in new-file order (removed lines are gone).
function newFileView(file) {
  const rows = file.context.map(c => ({text: c.text, line: c.line, added: false}));
  for (const a of file.added) if (a.line !== null) rows.push({text: a.text, line: a.line, added: true});
  return rows.sort((x, y) => x.line - y.line || Number(x.added) - Number(y.added));
}
const PKG_SECTION_RE = /^[ \t]*"((?:dev|peer|optional|bundled?)?[Dd]ependencies)"[ \t]*:[ \t]*\{[ \t]*(\}?)/;
const PKG_ENTRY_RE = /^[ \t]*"[@A-Za-z0-9._\/-]+"[ \t]*:[ \t]*"[^"]*"/;
const TOML_TABLE_RE = /^[ \t]*\[([^\]\n]+)\][ \t]*(?:#[^\n]*)?$/;

/** Whether a file adds a runtime dependency (package.json, requirements.txt, pyproject); unseen sections never count. */
export function addsRuntimeDependency(file) {
  const name = (file.path ?? '').split('/').at(-1).toLowerCase();
  if (name === 'requirements.txt') {
    return file.added.some(a => /^[ \t]*[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]*(?:\[[A-Za-z0-9_,.-]*\][ \t]*)?(?:[=<>!~]=|[<>]|;|$)/.test(a.text));
  }
  if (name === 'package.json') {
    let section = null;
    for (const row of newFileView(file)) {
      const head = PKG_SECTION_RE.exec(row.text);
      if (head) {
        section = head[2] ? null : head[1];
        if (row.added && head[1] === 'dependencies' && /\{[ \t]*"/.test(row.text)) return true;
        continue;
      }
      if (/^[ \t]*\}/.test(row.text)) { section = null; continue; }
      if (row.added && section === 'dependencies' && PKG_ENTRY_RE.test(row.text)) return true;
    }
    return false;
  }
  if (name === 'pyproject.toml') {
    let table = null, inList = false;
    for (const row of newFileView(file)) {
      const t = TOML_TABLE_RE.exec(row.text);
      if (t) { table = t[1].trim(); inList = false; continue; }
      if (table === 'project') {
        const open = /^[ \t]*dependencies[ \t]*=[ \t]*\[([^\n]*)$/.exec(row.text);
        if (open) {
          if (row.added && /["'][A-Za-z0-9]/.test(open[1])) return true;
          inList = !open[1].includes(']');
          continue;
        }
        if (inList) {
          if (/^[ \t]*\]/.test(row.text)) { inList = false; continue; }
          if (row.added && /^[ \t]*["'][A-Za-z0-9]/.test(row.text)) return true;
        }
      } else if (table === 'tool.poetry.dependencies') {
        if (row.added && /^[ \t]*[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]*=/.test(row.text) && !/^[ \t]*python[ \t]*=/.test(row.text)) return true;
      }
    }
  }
  return false;
}

const ISSUE_LINK_RE = /(?:^|[^A-Za-z0-9_&])#[0-9]+\b|https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/issues\/[0-9]+|\b[A-Z][A-Z0-9]{1,9}-[0-9]+\b/;
const DISCLOSURE_RE = /\b(?:ai|llm|agent|agents|copilot|claude|codex|cursor|gpt|gemini|generated|assisted|co-authored-by)\b/i;

export const POLICY_REMEDIATIONS = Object.freeze({
  max_files_changed_exceeded: 'Split the change into smaller pull requests: AGENTS.md caps the files one may change.',
  max_lines_changed_exceeded: 'Split the change into smaller pull requests: AGENTS.md caps the lines one may change.',
  tests_required: 'Add or update tests for the code you changed: AGENTS.md requires tests for code changes.',
  protected_path_touched: 'Leave protected paths alone (AGENTS.md lists them), or ask a maintainer to make that change.',
  issue_link_missing: 'Link the issue this fixes in the pull request body (for example: Fixes #123).',
  ai_disclosure_missing: 'Say in the pull request body that an AI agent wrote or assisted with this change.',
  new_runtime_dependency: 'This repository takes no new runtime dependencies (AGENTS.md): use the standard library instead.',
  issue_link_unchecked: 'Pass --body (or --body-file) so the issue-link rule can be checked before the pull request opens.',
  ai_disclosure_unchecked: 'Pass --body (or --body-file) so the AI-disclosure rule can be checked before the pull request opens.',
});

/** Policy findings for a parsed diff: high for a violation, info for a rule it could not check offline. */
export function evaluatePolicy(parsed, rules, {title = '', body = ''} = {}) {
  const out = [];
  const v = (rule, detail, path = null, severity = 'high') => out.push({rule, detail, severity, path});
  const changed = parsed.paths.length;
  const lines = parsed.linesAdded + parsed.linesRemoved;
  if (rules.max_files_changed !== null && changed > rules.max_files_changed) {
    v('max_files_changed_exceeded', `${changed} files changed, at most ${rules.max_files_changed} allowed`);
  }
  if (rules.max_lines_changed !== null && lines > rules.max_lines_changed) {
    v('max_lines_changed_exceeded', `${lines} lines changed, at most ${rules.max_lines_changed} allowed`);
  }
  if (rules.tests === 'required') {
    const code = parsed.files.some(f => f.path && !f.isDeleted && isCodeFile(f.path) && !isTestFile(f.path));
    if (code && !parsed.paths.some(isTestFile)) v('tests_required', 'code changed without a test change');
  }
  if (rules.protected_paths.length) {
    const seen = new Set();
    for (const f of parsed.files) {
      for (const p of [f.oldPath, f.newPath]) {
        if (typeof p !== 'string' || seen.has(p)) continue;
        const hit = rules.protected_paths.find(pat => matchesProtected(p, pat));
        if (hit !== undefined) { seen.add(p); v('protected_path_touched', `matches ${hit}`, displayText(p, 300)); }
      }
    }
  }
  const text = `${title}\n${body}`;
  const hasText = text.trim() !== '';
  if (rules.issue_link === 'required') {
    if (!hasText) v('issue_link_unchecked', 'no title or body given', null, 'info');
    else if (!ISSUE_LINK_RE.test(text)) v('issue_link_missing', 'no issue reference in the title or body');
  }
  if (rules.ai_disclosure === 'required') {
    if (!body.trim()) v('ai_disclosure_unchecked', 'no body given', null, 'info');
    else if (!DISCLOSURE_RE.test(body)) v('ai_disclosure_missing', 'the body does not disclose AI assistance');
  }
  if (rules.dependencies === 'none') {
    const dep = parsed.files.find(addsRuntimeDependency);
    if (dep) v('new_runtime_dependency', 'a runtime dependency is added', displayText(dep.path, 300));
  }
  return out;
}

/** AGENTS.md text with the policy block appended; throws when the section already exists. */
export function appendPolicyBlock(existing) {
  const text = existing ?? '';
  if (parsePolicy(text).found) {
    const err = new Error('AGENTS.md already has a "## Pull requests from agents" section; edit it instead.');
    err.code = 'policy_exists';
    throw err;
  }
  if (!text) return `${POLICY_BLOCK}\n`;
  const sep = text.endsWith('\n\n') ? '' : text.endsWith('\n') ? '\n' : '\n\n';
  return `${text}${sep}${POLICY_BLOCK}\n`;
}

/** A parsePolicy result as terminal lines. */
export function formatPolicyTerminal(p, source) {
  const lines = [`AGENTS.md policy (${POLICY_PROTOCOL}): ${displayText(source ?? 'AGENTS.md', 200)}`];
  if (!p.found) {
    lines.push(`  No "${POLICY_HEADING}" section: gitbills policy --init prints one, --init --write adds it.`);
    return lines.join('\n');
  }
  lines.push(`  Section "${POLICY_HEADING}" at line ${p.heading_line}`);
  let any = false;
  for (const k of POLICY_RULE_KEYS) {
    const v = p.rules[k];
    if (v === null || (Array.isArray(v) && !v.length)) continue;
    any = true;
    lines.push(`  - ${k}: ${Array.isArray(v) ? v.map(x => displayText(x, 100)).join(', ') : v === true ? 'required' : v === false ? 'optional' : v}`);
  }
  if (!any) lines.push('  (no rule this version reads)');
  for (const u of p.unrecognized) lines.push(`  Not read: "${u}" (shown, not enforced)`);
  return lines.join('\n');
}
