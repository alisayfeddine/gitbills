// Executable AGENTS.md policy: the `key: value` lines of its policy section (docs/agents-md.md).
// python/gitbills/policy.py reads the same rules the same way.
import {isCodeFile, isTestFile} from './slop.js';
import {displayText} from './text.js';
import {NPX_COMMAND} from './version.js';

export const POLICY_PROTOCOL = 'gitbills-policy/1';
export const POLICY_HEADING = '## Pull requests from agents';
export const POLICY_MAX_BYTES = 262_144;
// The files a change must not rewrite under the policy they set: the policy itself and the trust lists.
export const POLICY_FILES = Object.freeze(['AGENTS.md', '.github/AGENTS.md', 'VOUCHED.td', '.github/VOUCHED.td']);
export const POLICY_BLOCK = [
  POLICY_HEADING,
  `- Preflight: run \`${NPX_COMMAND} preflight --markdown\` and paste its receipt into the PR body.`,
  '- Max files changed: 25',
  '- Max lines changed: 800',
  '- Tests: required for code changes',
  '- Protected paths: .github/workflows/, LICENSE',
].join('\n');

const HEADING_RE = /^(#{2,3})[ \t]+(?:pull[ \t]+requests?[ \t]+from[ \t]+(?:ai[ \t]+)?agents|(?:ai[ \t]+)?agent[ \t]+pull[ \t]+requests?|gitbills(?:[ \t]+policy)?)[ \t]*(?::[ \t]*)?(?:#+[ \t]*)?$/i;
const BULLET_RE = /^[ \t]*[-*+][ \t]+([^\n]+)$/;
// A plain `key: value` line (4 spaces in is code).
const DIRECTIVE_RE = /^ {0,3}[A-Za-z*`_][A-Za-z0-9_ `*'-]{0,60}:/;
const KEYS = {
  preflight: 'preflight',
  'max-files-changed': 'max_files_changed', 'max-changed-files': 'max_files_changed', 'max-files': 'max_files_changed',
  'max-lines-changed': 'max_lines_changed', 'max-changed-lines': 'max_lines_changed', 'max-lines': 'max_lines_changed',
  'max-diff-lines': 'max_lines_changed',
  tests: 'tests', 'tests-required': 'tests', 'require-tests': 'tests', 'require-tests-for-code': 'tests',
  'protected-paths': 'protected_paths', 'forbidden-paths': 'protected_paths', 'do-not-touch': 'protected_paths',
  'issue-link': 'issue_link', 'linked-issue': 'issue_link', 'require-linked-issue': 'issue_link',
  'ai-disclosure': 'ai_disclosure', 'disclose-ai': 'ai_disclosure', disclosure: 'ai_disclosure', 'require-disclosure': 'ai_disclosure',
  dependencies: 'dependencies', 'new-dependencies': 'dependencies', 'runtime-dependencies': 'dependencies',
  vouch: 'vouch', 'first-time-contributors': 'vouch',
  agents: 'agents', 'agent-prs': 'agents', 'ai-prs': 'agents',
  'max-open-prs-per-author': 'max_open_prs_per_author', 'max-open-prs': 'max_open_prs_per_author',
  'commercial-vendor-prs': 'commercial_vendor_prs', 'vendor-prs': 'commercial_vendor_prs', 'scout-vouches': 'scout_vouches',
};
export const POLICY_RULE_KEYS = Object.freeze(['preflight', 'max_files_changed', 'max_lines_changed', 'tests',
  'protected_paths', 'issue_link', 'ai_disclosure', 'dependencies', 'vouch', 'agents', 'max_open_prs_per_author',
  'commercial_vendor_prs', 'scout_vouches']);
// value: other words for it.
const choices = spec => Object.fromEntries(Object.entries(spec).flatMap(([v, w]) => [v, ...w.split(' ')].map(x => [x, v])));
const CHOICES = {
  agents: choices({allowed: 'open allow welcome yes true', allowed_with_preflight: 'preflight with_preflight require_preflight',
    vouched_only: 'vouched require_vouch vouch_required', maintainers_only: 'none closed no false disallow forbidden'}),
  commercial_vendor_prs: choices({allow: 'allowed', require_vouch: 'vouch_required', require_bond: 'bond_required', reject: 'rejected'}),
  scout_vouches: choices({allow: 'allowed', maintainers_only: 'disabled'}),
};
const UNLIMITED_RE = /^(?:null|none|unlimited|~)$/i;
// Linear: a plain /[ \t]+$/ is quadratic on a long run of spaces.
const trimWs = s => s.replace(/^[ \t]+|(?<![ \t])[ \t]+$/g, '');
// Keys lose Markdown emphasis and read _ as -; values lose backticks and the closing ** of a bold key
// (`**Tests:** required`), but keep * and _ (globs and paths need them).
const keyOf = s => s.replace(/[`*]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
const plain = s => trimWs(s.replace(/`/g, '').replace(/^[ \t]*(?:\*\*|__)(?=[ \t])/, ''));
const REQUIRED_RE = /\b(?:required|require|must|yes|always|on|true)\b/i;
const NEGATIVE_RE = /^(?:optional|not[ \t]+required|no|never|off|false)\b/i;
const PATH_PATTERN_RE = /^[A-Za-z0-9_.*\/ -]{1,200}$/;

// A choice as written (lowercase, before any (note) or # comment), else null.
function choiceOf(table, value) {
  let v = value.length > 200 ? '' : value.toLowerCase().replace(/[`*"']/g, '');
  const cut = v.search(/[ \t]#|\(/);
  v = trimWs(cut < 0 ? v : v.slice(0, cut)).replace(/\.$/, '').replace(/[ \t-]+/g, '_').replace(/^_+|_+$/g, '');
  return Object.hasOwn(table, v) ? table[v] : null;
}

/** The policy section of an AGENTS.md text: every rule (null when unset) and unread lines. */
export function parsePolicy(text) {
  const rules = Object.fromEntries(POLICY_RULE_KEYS.map(k => [k, k === 'protected_paths' ? [] : null]));
  const result = {protocol: POLICY_PROTOCOL, found: false, heading_line: null, rules, unrecognized: []};
  const raw = String(text ?? '').replace(/^\uFEFF+/, '');
  const lines = raw.split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l));
  let level = 0, inFence = false, inComment = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (inComment) { inComment = !line.includes('-->'); continue; }
    if (/^[ \t]*(?:```|~~~)/.test(line)) { inFence = !inFence; continue; }
    if (inFence) continue;
    if (/^ {0,3}<!--/.test(line)) { inComment = !line.includes('-->', line.indexOf('<!--') + 4); continue; }  // commented out
    if (!result.found) {
      const h = HEADING_RE.exec(line);
      if (h) { result.found = true; result.heading_line = i + 1; level = h[1].length; }
      continue;
    }
    const next = /^(#{1,6})[ \t]/.exec(line);
    if (next && next[1].length <= level) break;
    const bullet = BULLET_RE.exec(line);
    const item = bullet ? bullet[1] : DIRECTIVE_RE.test(line) ? line.replace(/^ +/, '') : null;
    if (item === null) continue;
    const colon = item.indexOf(':');
    if (!bullet && item.startsWith('//', colon + 1)) continue;  // a link (https://...), not a rule
    const k = colon > 0 ? keyOf(item.slice(0, colon)) : '';
    const key = Object.hasOwn(KEYS, k) ? KEYS[k] : undefined;
    const value = colon > 0 ? plain(item.slice(colon + 1)) : '';
    if (!key || !readRule(rules, key, value)) {
      if (result.unrecognized.length < 20) result.unrecognized.push(displayText(item, 160));
    }
  }
  // What agents implies, unless the section says otherwise.
  if (rules.agents === 'allowed_with_preflight' && rules.preflight === null) rules.preflight = true;
  if (rules.agents === 'vouched_only' && rules.vouch === null) rules.vouch = 'required';
  return result;
}

function readRule(rules, key, value) {
  if (key === 'preflight') { rules.preflight = !NEGATIVE_RE.test(value); return true; }
  if (key.startsWith('max_')) {
    const n = /(?:^|[^0-9])([0-9]{1,9})(?![0-9])/.exec(value);
    if (!n && UNLIMITED_RE.test(value)) { rules[key] = null; return true; }
    if (!n || Number(n[1]) < 1) return false;
    rules[key] = Number(n[1]);
    return true;
  }
  if (Object.hasOwn(CHOICES, key)) {
    const c = choiceOf(CHOICES[key], value);
    if (c !== null) rules[key] = c;
    return c !== null;
  }
  if (key === 'protected_paths') {
    const items = value.split(',').map(p => trimWs(p).replace(/^\.\//, '').replace(/^\/+/, ''))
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
/** A matcher for one protected-path pattern: `dir/`, an exact path (or folder), or a * / ** glob. */
function protectedMatcher(pattern) {
  if (pattern.includes('*')) {
    const a = globToRegExp(pattern), b = globToRegExp(`${pattern.replace(/\/+$/, '')}/**`);
    return path => a.test(path) || b.test(path);
  }
  if (pattern.endsWith('/')) return path => path.startsWith(pattern);
  return path => path === pattern || path.startsWith(`${pattern}/`);
}
/** Whether a changed path falls under a protected-path pattern: `dir/`, an exact path (or folder), or a * / ** glob. */
export const matchesProtected = (path, pattern) => protectedMatcher(pattern)(path);

// The new file as the hunks show it: context and added lines in new-file order (removed lines are gone).
function newFileView(file) {
  const rows = file.context.map(c => ({text: c.text, line: c.line, added: false}));
  for (const a of file.added) if (a.line !== null) rows.push({text: a.text, line: a.line, added: true});
  return rows.sort((x, y) => x.line - y.line || Number(x.added) - Number(y.added));
}
const PKG_SECTION_RE = /^[ \t]*"((?:dev|peer|optional|bundled?)?[Dd]ependencies|overrides|resolutions)"[ \t]*:[ \t]*\{/;
const PKG_RUNTIME = new Set(['dependencies', 'peerDependencies', 'optionalDependencies', 'overrides', 'resolutions']);
const TOML_TABLE_RE = /^[ \t]*\[([^\]\n]+)\][ \t]*(?:#[^\n]*)?$/;
const REQ_FILE_RE = /(?:^|\/)requirements(?:[^/]*\.txt|\/[^/]+\.txt)$/i;
// A requirement, an editable, VCS, URL or path install, an included file, or another package index.
const REQ_LINE_RE = /^[ \t]*(?:[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]*(?:\[[A-Za-z0-9_,. -]*\][ \t]*)?(?:[=<>!~]=|[<>@;]|$)|-[eirf](?:[ \t]|$)|--(?:editable|requirement|index-url|extra-index-url|find-links|trusted-host)\b|(?:git|hg|svn|bzr)\+|(?:https?|file):\/\/|\.{0,2}\/)/;
const QUOTED_NAME_RE = /["'][A-Za-z0-9]/;
const depth = (s, open, close) => { let d = 0; for (const c of s) d += open.includes(c) ? 1 : close.includes(c) ? -1 : 0; return d; };

/** Whether a file adds a runtime dependency (manifests, requirements*.txt, a lockfile entry off the registry). */
export function addsRuntimeDependency(file) {
  const full = file.path ?? '';
  const name = full.split('/').at(-1).toLowerCase();
  const rows = () => newFileView(file);
  if (REQ_FILE_RE.test(full)) return file.added.some(a => REQ_LINE_RE.test(a.text));
  if (name === 'package.json') {
    let section = null, open = 0;
    for (const row of rows()) {
      if (section === null) {
        const head = PKG_SECTION_RE.exec(row.text);
        if (!head) continue;
        const rest = row.text.slice(head[0].length);
        if (row.added && PKG_RUNTIME.has(head[1]) && rest.includes('"')) return true;
        open = 1 + depth(rest, '{', '}');
        section = open > 0 ? head[1] : null;
        continue;
      }
      if (row.added && PKG_RUNTIME.has(section) && /^[ \t]*"/.test(row.text)) return true;
      open += depth(row.text, '{', '}');
      if (open <= 0) section = null;
    }
    return false;
  }
  if (name === 'pyproject.toml') {
    let table = null, inList = false;
    for (const row of rows()) {
      const t = TOML_TABLE_RE.exec(row.text);
      if (t) { table = t[1].trim(); inList = false; continue; }
      if (table === 'project') {
        const head = /^[ \t]*dependencies[ \t]*=[ \t]*\[([^\n]*)$/.exec(row.text);
        if (head) {
          if (row.added && QUOTED_NAME_RE.test(head[1])) return true;
          inList = !head[1].includes(']');
          continue;
        }
        if (inList) {
          if (/^[ \t]*\]/.test(row.text)) { inList = false; continue; }
          if (row.added && /^[ \t]*["'][A-Za-z0-9]/.test(row.text)) return true;
        }
      } else if (table === 'project.optional-dependencies') {
        if (row.added && QUOTED_NAME_RE.test(row.text)) return true;
      } else if (table === 'tool.poetry.dependencies') {
        if (row.added && /^[ \t]*[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]*=/.test(row.text) && !/^[ \t]*python[ \t]*=/.test(row.text)) return true;
      }
    }
    return false;
  }
  if (name === 'setup.cfg') {
    let section = null, inList = false;
    for (const row of rows()) {
      const s = /^[ \t]*\[([^\]\n]+)\][ \t]*$/.exec(row.text);
      if (s) { section = s[1].trim().toLowerCase(); inList = false; continue; }
      if (section !== 'options' && section !== 'options.extras_require') continue;
      const kv = /^([A-Za-z0-9_.-]+)[ \t]*[=:][ \t]*([^\n]*)$/.exec(row.text);
      if (kv) {
        inList = section === 'options.extras_require' || kv[1].toLowerCase() === 'install_requires';
        if (inList && row.added && /[A-Za-z0-9]/.test(kv[2])) return true;
      } else if (inList && row.added && /^[ \t]+[^ \t#;]/.test(row.text)) return true;
    }
    return false;
  }
  if (name === 'setup.py') {
    let open = 0;
    for (const row of rows()) {
      if (open <= 0) {
        const m = /\b(?:install_requires|extras_require)[ \t]*=/.exec(row.text);
        if (!m) continue;
        const rest = row.text.slice(m.index + m[0].length);
        if (row.added && QUOTED_NAME_RE.test(rest)) return true;
        open = depth(rest, '[{(', ']})');
        continue;
      }
      if (row.added && QUOTED_NAME_RE.test(row.text)) return true;
      open += depth(row.text, '[{(', ']})');
    }
    return false;
  }
  if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') {
    return file.added.some(a => { const m = /"resolved"[ \t]*:[ \t]*"([^"]*)"/.exec(a.text); return m !== null && !m[1].startsWith('https://registry.npmjs.org/'); });
  }
  if (name === 'yarn.lock') {
    return file.added.some(a => { const m = /^[ \t]+resolved:?[ \t]+"?([^" \t]+)/.exec(a.text); return m !== null && !/^https:\/\/registry\.(?:yarnpkg\.com|npmjs\.org)\//.test(m[1]); });
  }
  return false;
}

const ISSUE_LINK_RE = /(?:^|[^A-Za-z0-9_&])#[0-9]+\b|https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/issues\/[0-9]+|\b[A-Z][A-Z0-9]{1,9}-[0-9]+\b/;
const LINKED_ISSUE_RE = /(?:^|[^A-Za-z0-9_&])#[0-9]+\b|https?:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/issues\/[0-9]+\b/i;
const DISCLOSURE_RE = /\b(?:ai|llm|agent|agents|copilot|claude|codex|cursor|gpt|gemini|generated|assisted|co-authored-by)\b/i;

export const hasLinkedIssue = text => LINKED_ISSUE_RE.test(String(text ?? ''));

export const POLICY_REMEDIATIONS = Object.freeze({
  agents_maintainers_only: 'AGENTS.md takes agent pull requests only from maintainers: ask one to make this change, or to vouch for its commit.',
  max_files_changed_exceeded: 'Split the change into smaller pull requests: AGENTS.md caps the files one may change.',
  max_lines_changed_exceeded: 'Split the change into smaller pull requests: AGENTS.md caps the lines one may change.',
  tests_required: 'Add or update tests for the code you changed: AGENTS.md requires tests for code changes.',
  protected_path_touched: 'Leave protected paths alone (AGENTS.md lists them), or ask a maintainer to make that change.',
  issue_link_missing: 'Link the issue this fixes in the pull request body (for example: Fixes #123).',
  missing_linked_issue: 'Link the issue this fixes in the pull request title or body (for example: Fixes #123 or a GitHub /issues/N URL).',
  ai_disclosure_missing: 'Say in the pull request body that an AI agent wrote or assisted with this change.',
  new_runtime_dependency: 'This repository takes no new runtime dependencies (AGENTS.md): use the standard library instead.',
  issue_link_unchecked: 'Pass --body (or --body-file) so the issue-link rule can be checked before the pull request opens.',
  ai_disclosure_unchecked: 'Pass --body (or --body-file) so the AI-disclosure rule can be checked before the pull request opens.',
  policy_file_modified: 'Change AGENTS.md and VOUCHED.td in a pull request of their own that a maintainer reviews: a change never rewrites its own rules.',
});

/** Policy findings for a parsed diff: high for a violation, info for a rule it could not check offline. */
export function evaluatePolicy(parsed, rules, {title = '', body = '', policyPath = null, requireLinkedIssue = false} = {}) {
  const out = [];
  const v = (rule, detail, path = null, severity = 'high') => out.push({rule, detail, severity, path});
  const r = rules ?? {};
  const changed = parsed.paths.length;
  const lines = parsed.linesAdded + parsed.linesRemoved;
  // Offline nobody knows who opens it; the Action exempts maintainers.
  if (r.agents === 'maintainers_only') v('agents_maintainers_only', 'AGENTS.md restricts agent pull requests to repository maintainers');
  if (r.max_files_changed !== null && r.max_files_changed !== undefined && changed > r.max_files_changed) {
    v('max_files_changed_exceeded', `${changed} files changed, at most ${r.max_files_changed} allowed`);
  }
  if (r.max_lines_changed !== null && r.max_lines_changed !== undefined && lines > r.max_lines_changed) {
    v('max_lines_changed_exceeded', `${lines} lines changed, at most ${r.max_lines_changed} allowed`);
  }
  if (r.tests === 'required') {
    const code = parsed.files.some(f => f.path && !f.isDeleted && isCodeFile(f.path) && !isTestFile(f.path));
    if (code && !parsed.paths.some(isTestFile)) v('tests_required', 'code changed without a test change');
  }
  if (Array.isArray(r.protected_paths) && r.protected_paths.length) {
    const seen = new Set();
    const matchers = r.protected_paths.map(pat => [pat, protectedMatcher(pat)]);
    for (const f of parsed.files) {
      for (const p of [f.oldPath, f.newPath]) {
        if (typeof p !== 'string' || seen.has(p)) continue;
        const hit = matchers.find(([, match]) => match(p));
        if (hit !== undefined) { seen.add(p); v('protected_path_touched', `matches ${hit[0]}`, displayText(p, 300)); }
      }
    }
  }
  if (rules !== null && rules !== undefined) {
    const watched = new Set(POLICY_FILES);
    if (typeof policyPath === 'string' && policyPath) watched.add(policyPath);
    const touched = new Set();
    for (const f of parsed.files) {
      for (const p of [f.oldPath, f.newPath]) {
        if (typeof p === 'string' && watched.has(p) && !touched.has(p)) { touched.add(p); v('policy_file_modified', 'a policy or trust file changes', displayText(p, 300)); }
      }
    }
  }
  const text = `${title}\n${body}`;
  const hasText = text.trim() !== '';
  if (requireLinkedIssue || r.require_linked_issue === true || r['require-linked-issue'] === true) {
    if (!hasLinkedIssue(text)) v('missing_linked_issue', 'no linked issue reference (#N or GitHub /issues/N) in the title or body');
  } else if (r.issue_link === 'required') {
    if (!hasText) v('issue_link_unchecked', 'no title or body given', null, 'info');
    else if (!ISSUE_LINK_RE.test(text)) v('issue_link_missing', 'no issue reference in the title or body');
  }
  if (r.ai_disclosure === 'required') {
    if (!body.trim()) v('ai_disclosure_unchecked', 'no body given', null, 'info');
    else if (!DISCLOSURE_RE.test(body)) v('ai_disclosure_missing', 'the body does not disclose AI assistance');
  }
  if (r.dependencies === 'none') {
    const dep = parsed.files.find(addsRuntimeDependency);
    if (dep) v('new_runtime_dependency', 'a runtime dependency is added', displayText(dep.path, 300));
  }
  return out;
}

/** AGENTS.md text with the policy block appended; throws when the section already exists. */
export function appendPolicyBlock(existing) {
  const text = existing ?? '';
  if (parsePolicy(text).found) {
    const err = new Error('AGENTS.md already has a policy section; edit it instead.');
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
  lines.push(`  Section at line ${p.heading_line}`);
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
