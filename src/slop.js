// Anti-slop heuristics: each reason carries points, 50 or more is slop. python/gitbills/slop.py is its twin.

export const SLOP_THRESHOLD = 50;
export const SLOP_POINTS = Object.freeze({
  empty_or_unparseable_diff: 80,
  homoglyph_or_invisible_path_obfuscation: 80,
  ai_scratch_or_solution_artifact: 75,
  autonomous_spam_agent_signature: 65,
  bounty_payout_spam: 65,
  escaped_newline_bot_template: 65,
  leaked_llm_refusal_or_placeholder: 85,
  leaked_llm_tool_call_stub: 85,
  gitignore_ai_tool_spam: 75,
  config_only_claiming_code_fix: 70,
  unexplained_config_ignore_driveby: 60,
  docs_only_claiming_code_fix: 65,
  cosmetic_or_comment_only_bugfix_claim: 60,
  trivial_comment_typo_farming: 55,
  lockfile_or_generated_only_bloat: 65,
  test_skip_or_only_introduced: 70,
  test_assertion_deletion: 70,
  tautology_only_test_assertions: 70,
  hallucinated_codebase_claim: 65,
  generic_llm_pr_boilerplate: 35,
  pipeline_control_char_artifact: 35,
  catastrophic_file_truncation: 75,
});
export const SLOP_REMEDIATIONS = Object.freeze({
  empty_or_unparseable_diff: 'Check a real unified diff (git diff output): no file change could be read from this one.',
  homoglyph_or_invisible_path_obfuscation: 'Rename the file in plain ASCII: lookalike letters or invisible characters in a path hide what it is.',
  ai_scratch_or_solution_artifact: 'Leave AI scratch and agent files (CLAUDE.md, .cursor/, .aider*, solution.md, stray .patch files) out of the commit.',
  autonomous_spam_agent_signature: 'Remove the autonomous-agent signature from the title and body; say what changed and why.',
  bounty_payout_spam: 'Remove payout, payment-address and bounty-claim lines from the title and body.',
  escaped_newline_bot_template: 'Rewrite the body as plain Markdown: it reads as a bot template with escaped newlines.',
  leaked_llm_refusal_or_placeholder: 'Delete the leaked model refusal or placeholder text, and finish the change.',
  leaked_llm_tool_call_stub: 'Delete files that hold only an unexecuted tool call (read_file, write_file, run_terminal_cmd).',
  gitignore_ai_tool_spam: 'Keep AI-tool ignore lines out of a fix: use .git/info/exclude, or send a chore pull request of its own.',
  config_only_claiming_code_fix: 'Only config or ignore files change here: drop the fix claim, or include the code change.',
  unexplained_config_ignore_driveby: 'Explain the config or ignore change in the pull request body, or leave it out.',
  docs_only_claiming_code_fix: 'Docs alone fix no code issue: include the code and test change, or title the pull request as docs.',
  cosmetic_or_comment_only_bugfix_claim: 'Comments, renames and whitespace fix no bug: make the real code change, with a test.',
  trivial_comment_typo_farming: 'Fold small comment or typo edits into a meaningful change instead of a pull request of their own.',
  lockfile_or_generated_only_bloat: 'Lockfile or generated changes alone fix no issue: include the source change, or title it chore(deps).',
  test_skip_or_only_introduced: 'Remove the added skip or only marker, and fix the test instead of silencing it.',
  test_assertion_deletion: 'Restore the deleted assertions: weakening a test is no fix.',
  tautology_only_test_assertions: 'Replace always-true assertions (assert True, 1 == 1) with checks of real behavior.',
  hallucinated_codebase_claim: 'Check that every new path and claim matches this codebase; remove invented files and CVSS scores.',
  generic_llm_pr_boilerplate: 'Replace the generic AI pull request text with what changed, why, and how it was tested.',
  pipeline_control_char_artifact: 'Remove raw ASCII control characters (such as 0x07 BEL / ^G from shell backtick mangling) from the title, body and diff.',
  catastrophic_file_truncation: 'Restore the accidentally truncated source file from the base branch and apply only a minimal scoped diff.',
});

// Invisible format characters dropped and common Cyrillic/Greek lookalikes folded to Latin before matching.
const CONTROL_CHAR_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
const REFACTOR_REMOVAL_TITLE_RE = /(?:^|[^A-Za-z0-9_])(?:remov(?:e[ds]?|ing|al)|delet(?:e[ds]?|ing|ion)|drop(?:ped|ping|s)?|deprecat(?:e[ds]?|ing|ion)|refactor(?:ed|ing|s)?|extract(?:ed|ing|s)?|split(?:ting|s)?|prun(?:e[ds]?|ing)|dead[ \t]+code|clean[ \t]*up)(?![A-Za-z0-9_])/i;
const INVISIBLE_RE = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
const CONFUSABLES = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0445': 'x', '\u0443': 'y',
  '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u04bb': 'h', '\u0501': 'd', '\u0410': 'A', '\u0412': 'B',
  '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C',
  '\u0422': 'T', '\u0425': 'X', '\u0406': 'I', '\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e',
  '\u03ba': 'k', '\u03bd': 'v', '\u017f': 's', '\u212a': 'K',
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join('')}]`, 'g');
const CONFUSABLE_TEST_RE = new RegExp(`[${Object.keys(CONFUSABLES).join('')}]`);
const TRIM = new Set(['\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\ufeff']);
export function asciiTrim(value) {
  const s = String(value ?? '');
  let a = 0, b = s.length;
  while (a < b && TRIM.has(s[a])) a++;
  while (b > a && TRIM.has(s[b - 1])) b--;
  return s.slice(a, b);
}
export const fold = value => String(value ?? '').slice(0, 65_536).replace(INVISIBLE_RE, '').normalize('NFKC').replace(CONFUSABLE_RE, c => CONFUSABLES[c]);
const low = p => fold(p).toLowerCase();

const SPAM_SIGNATURE_RE = /autonomous[ \t]+fix[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+ai[ \t]+agent|submitted[ \t]+by[ \t]+[a-z0-9_ -]+ai[ \t]+agent[ \t]*[\u2014-][ \t]*autonomous[ \t]+bounty[ \t]+solver|deliverable[ \t]+submitted[ \t]+via[ \t]+task[ \t]+pipeline|generated[ \t]+automatically[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+bounty[ \t]+bot/i;
const PAYOUT_RE = /<!--[ \t]*(?:issuehunt|algora|gitcoin|polar|opire|boss)-payout[ \t]*:|#bounty[ \t]*\([ \t]*(?:algora|polar|issuehunt|gitcoin|opire)(?![A-Za-z0-9_])|(?:(?:eth|usdt|usdc|btc|sol)(?:[ \t]+(?:payment|address|wallet))?|payout[ \t]+wallet(?:[ \t]*\([^)\n]{0,40}\))?)[ \t]*:[ \t]*`?0x[0-9a-f]{40}|\/claim[ \t]+#[0-9]+[\s\S]{0,160}0x[0-9a-f]{40}|paypal[ \t]*:[ \t]*[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
const ESCAPED_BOT_RE = /^##[ \t]+[A-Za-z]+\\n[^\n]{10,}\\n(?:Fixes|Closes|Resolves)[ \t]+#/;
const BOILERPLATE_RE = /updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address[ \t]+the[ \t]+reported[ \t]+issue|verified[ \t]+the[ \t]+change[ \t]+resolves[ \t]+the[ \t]+described[ \t]+problem[^\n]{0,120}no[ \t]+breaking[ \t]+changes[ \t]+introduced/i;
const REFUSAL_RE = /as[ \t]+an[ \t]+ai[ \t]+language[ \t]+model[, \t]+i[ \t]+cannot|i'm[ \t]+sorry,[ \t]+i[ \t]+can't[ \t]+assist[ \t]+with|your_private_key_here|\[insert[ \t]+(?:your[ \t]+)?(?:code|implementation)[ \t]+here\]/i;
const TOOL_CALL_RE = /^[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*['"][^'"]+['"][ \t]*\)[ \t]*$/;
const CLOSES_RE = /(?:^|[^A-Za-z0-9_])(?:fix(?:es|ed)?|clos(?:es|ed)|resolv(?:es|ed))[ \t]+#[0-9]+(?![0-9A-Za-z_])/i;
const CODE_CLAIM_TITLE_RE = /^[ \t]*(?:(?:fix|feat|refactor|security)(?:\([a-z0-9_./-]+\))?[ \t]*:|fix(?:es|ed)?[ \t]+(?:[a-z]|#[0-9]+))|bounty[ \t]*(?:bill|#|\()|security[ \t]+patch/i;
const DOC_SCOPED_TITLE_RE = /^[ \t]*(?:docs?|fix\([ \t]*(?:docs?|readme|changelog|typo|spelling)[ \t]*\))[ \t]*:/i;
const DOC_INTENT_TITLE_RE = /(?:^|[^A-Za-z0-9_])(?:docs?|documentation|readme|changelog|broken[ \t]+link)(?![A-Za-z0-9_])/i;
const HYGIENE_TITLE_RE = /^[ \t]*(?:chore|ci|build|style)(?:\([a-z0-9_.-]+\))?[ \t]*:/i;
const ADVISORY_RE = /(?:^|[^A-Za-z0-9_])(?:yanked|advisories|cargo[ \t]+deny|ghsa-[a-z0-9]{4}|cve-[0-9]{4}-[0-9]+|rustsec-[0-9]{4})/i;
const DEPS_TITLE_RE = /^[ \t]*(?:(?:fix|chore|build|ci|deps)\((?:deps|deps-dev|dev-deps|dependencies|lockfile|cargo|npm|pnpm|uv|pip)\)[ \t]*:|(?:update|bump|upgrade|pin|refresh)[ \t][^\n]{0,80}(?:[ \t]to[ \t]+v?[0-9]|lock[ \t]*file|dependenc)|lock[ \t]*file[ \t]+maintenance)|\[security\]/i;
const PY_PROSE_RE = /^[A-Za-z_][A-Za-z0-9_,'".:` -]*:[ \t]+[A-Za-z]+[ \t]+[a-z]+[ \t]+[a-z]+|^[A-Za-z,'".:` -]{12,}$/;
const FAKE_CVSS_RE = /(?:^|[^A-Za-z0-9_])CVSS[ \t]*3\.[01](?![0-9A-Za-z_])/i;
const SKIP_RE = /^[ \t]*(?:(?:it|test|describe)[ \t]*\.[ \t]*(?:skip|only)[ \t]*\(|(?:xit|xtest|xdescribe)[ \t]*\(|@[ \t]*(?:unittest[ \t]*\.[ \t]*skip(?:If|Unless)?|pytest[ \t]*\.[ \t]*mark[ \t]*\.[ \t]*skip(?:if)?)(?![A-Za-z0-9_]))/;
const CONDITIONAL_SKIP_RE = /(?:skipif|skipIf|skipUnless)[ \t]*\((?![ \t]*(?:True|1)[ \t]*[,)])/;
const ASSERT_RE = /(?:^|[^A-Za-z0-9_])(?:assert(?:\.[A-Za-z]+|Equal|NotEqual|True|False|Raises|In|NotIn|IsNone|IsNotNone|Greater|GreaterEqual|Less|LessEqual)?|expect[ \t]*\(|assert_eq!|assert!)/;
const TAUTOLOGY_RE = /^[ \t]*(?:assert[ \t]+(?:True|1[ \t]*==[ \t]*1|['"]ok['"][ \t]*==[ \t]*['"]ok['"])[ \t]*$|self\.assertTrue\([ \t]*True[ \t]*\)[ \t]*$|self\.assertEqual\([ \t]*(?:1,[ \t]*1|['"]ok['"],[ \t]*['"]ok['"]|True,[ \t]*True)[ \t]*\)[ \t]*$|(?:assert\.(?:equal|strictEqual)\([ \t]*(?:1,[ \t]*1|true,[ \t]*true)[ \t]*\)|expect\([ \t]*(?:true|1)[ \t]*\)\.toBe\([ \t]*(?:true|1)[ \t]*\))[ \t]*;?[ \t]*$)/;
const TEST_DEF_RE = /^[ \t]*(?:(?:async[ \t]+)?def[ \t]+test|(?:it|test|describe)[ \t]*(?:\.[A-Za-z]+)?[ \t]*\(|fn[ \t]+test_|#\[(?:tokio::)?test|func[ \t]+Test)/;
const NOOP_RE = /^(?:pass|;|return[ \t]*;?|export[ \t]+const[ \t]+_[A-Za-z0-9_]*[ \t]*=[ \t]*[0-9'"]+;[ \t]*|_[A-Za-z0-9_]*[ \t]*=[ \t]*[0-9'"]+)$/;
const KNOWN_ROOTS = ['src/', 'lib/', 'libs/', 'crates/', 'packages/', 'pkg/', 'internal/', 'cmd/', 'app/', 'apps/', 'test/',
  'tests/', '__tests__/', 'spec/', 'scripts/', 'docs/', 'examples/', '.github/', 'benchmarks/', 'tools/', 'include/', 'bin/',
  'python/', 'js/', 'readme.md', 'changelog.md', 'contributing.md', 'security.md', 'license', 'pyproject.toml',
  'package.json', 'cargo.toml', 'go.mod', 'makefile', 'dockerfile', '.gitignore', 'action.yml'];
const KEYWORDS = new Set(['if', 'else', 'for', 'while', 'return', 'function', 'const', 'let', 'var', 'export', 'import',
  'from', 'async', 'await', 'throw', 'new', 'try', 'catch', 'finally', 'class', 'def', 'None', 'True', 'False', 'true',
  'false', 'null', 'undefined', 'in', 'not', 'and', 'or', 'is', 'raise', 'with', 'as', 'typeof']);

const leaf = p => p.split('/').at(-1);
function isObfuscatedPath(raw) {
  const s = String(raw ?? '');
  if (/[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/.test(s)) return true;
  return s.split('/').some(seg => (/[A-Za-z]/.test(seg) && CONFUSABLE_TEST_RE.test(seg)) || /[\uff01-\uff5e]/.test(seg));
}
export function isDocFile(p) {
  const l = low(p);
  if ((l.startsWith('docs/') || l.startsWith('doc/')) && /\.(?:md|mdx|rst|txt)$/.test(l)) return true;
  return /^(?:readme|changelog|contributing|history|code_of_conduct|security|authors|license)(?:[._-][a-z0-9_-]+)?(?:\.(?:md|mdx|rst|txt))?$/.test(leaf(l));
}
export function isTestFile(p) {
  const parts = low(p).split('/');
  if (parts.some(s => ['test', 'tests', '__tests__', 'spec', 'specs'].includes(s))) return true;
  return /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(parts.at(-1));
}
function isLockFile(p) {
  const l = low(p);
  if (['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'cargo.lock', 'uv.lock', 'composer.lock', 'go.sum'].includes(leaf(l))) return true;
  return l.startsWith('dist/') || l.startsWith('build/') || l.endsWith('.min.js') || l.endsWith('.min.css');
}
export function isAiArtifact(p) {
  const l = low(p);
  const parts = l.split('/');
  const name = parts.at(-1);
  if (parts.some(s => s.startsWith('.aider') || s.startsWith('.cursor') || s.startsWith('.windsurf') || s === '.claude')) return true;
  if (['claude.md', 'fix_summary.md', 'solution.md', 'solution.txt', '.ds_store'].includes(name)) return true;
  if (/^(?:[a-z0-9_-]*_solution_[0-9a-z_.-]*|task-[0-9a-z_-]*-deliverable\.md|[a-z0-9_-]+-deliverable\.md)$/.test(name)) return true;
  const patchDirs = ['patches', '.patches', 'patch', 'compat', 'third_party', 'thirdparty', 'vendor', 'ports', 'debian', 'rpm'];
  return (name.endsWith('.patch') || name.endsWith('.diff')) && !isTestFile(l) && !l.includes('fixture')
    && !parts.slice(0, -1).some(s => patchDirs.includes(s));
}
const isConfigOnly = p => ['.gitignore', '.editorconfig', '.prettierrc', '.prettierrc.json', '.prettierignore', '.gitattributes'].includes(leaf(low(p)));
export function isCodeFile(p) {
  const l = low(p);
  return !l.endsWith('.d.ts') && /\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|zig|java|kt|scala|swift|c|cc|cpp|h|hpp|rb|php|cs|lua|ex|exs)$/.test(l);
}

function stripComments(lines, py) {
  const out = [];
  let block = false, triple = null;
  for (const raw of lines) {
    const t = asciiTrim(raw);
    if (!t) continue;
    if (py) {
      if (triple) { if (t.includes(triple)) triple = null; continue; }
      if (t.startsWith('"""') || t.startsWith("'''")) {
        const d = t.slice(0, 3);
        if (!t.slice(3).includes(d)) triple = d;
        continue;
      }
      if (t.startsWith('#')) continue;
      out.push(t);
    } else {
      if (block) { if (t.includes('*/')) block = false; continue; }
      if (t.startsWith('/*')) { if (!t.includes('*/')) block = true; continue; }
      if (t.startsWith('//')) continue;
      if (t === '*' || t.startsWith('*/') || (t.startsWith('* ') && !t.includes('=') && !t.includes(';'))) continue;
      out.push(t);
    }
  }
  return out;
}

const STR_PRE_RE = /^(?:[A-Za-z]|[rRbBfF]{2})$/, ID_CH_RE = /[A-Za-z0-9_]/, UPPER_RE = /^[A-Z][A-Z0-9_]+$/;
function closeQuote(ln, i, q, dead) {
  if (dead.has(q)) return -1;
  for (let j = i + 1; j < ln.length; j++) {
    if (ln[j] === '\\') j++;
    else if (ln[j] === q) return j;
  }
  dead.add(q);
  return -1;
}
function opensSingle(ln, i) {
  if (i > 0 && ID_CH_RE.test(ln[i - 1])) {
    let p = i - 1;
    while (p > 0 && ID_CH_RE.test(ln[p - 1])) p--;
    if (!STR_PRE_RE.test(ln.slice(p, i))) return false;
  }
  if (i > 0 && (ln[i - 1] === '&' || ln[i - 1] === '<') && /[A-Za-z_]/.test(ln[i + 1] ?? '')) {
    let k = i + 2;
    while (k < ln.length && ID_CH_RE.test(ln[k])) k++;
    if (ln[k] !== "'") return false;
  }
  return true;
}
function skelCode(ln, start, end) {
  if (start >= end) return '';
  const seg = ln.slice(start, end), re = /[A-Za-z_][A-Za-z0-9_]*/g;
  let out = '', last = 0, m;
  while ((m = re.exec(seg)) !== null) {
    const tok = m[0], s = m.index, e = s + tok.length, gs = start + s;
    out += seg.slice(last, s);
    let k = start + e;
    while (k < ln.length && (ln[k] === ' ' || ln[k] === '\t')) k++;
    const keep = KEYWORDS.has(tok) || (gs > 0 && ln[gs - 1] === '.') || ln[k] === '(' || (tok.length >= 2 && UPPER_RE.test(tok));
    out += keep ? tok : '$id';
    last = e;
  }
  return (out + seg.slice(last)).replace(/[ \t]+/g, ' ');
}
// Identifiers become $id unless keywords, calls, properties, CONSTANTS or quoted string literals.
function skeleton(lines) {
  return lines.map(ln => {
    const dead = new Set(), stack = [], lastBt = ln.includes('`') ? ln.lastIndexOf('`') : -1;
    let out = '', mark = 0, i = 0;
    while (i < ln.length) {
      const top = stack.at(-1), ch = ln[i];
      if (top === 'tpl') {
        if (ch === '\\') i += 2;
        else if (ch === '`') { stack.pop(); out += ln.slice(mark, ++i); mark = i; }
        else if (ch === '$' && ln[i + 1] === '{') { out += ln.slice(mark, i + 2); stack.push(1); mark = i += 2; }
        else i++;
      } else {
        const end = (ch === '"' || (ch === "'" && opensSingle(ln, i))) ? closeQuote(ln, i, ch, dead) : -1;
        if (end > i) { out += skelCode(ln, mark, i) + ln.slice(i, end + 1); mark = i = end + 1; }
        else if (ch === '`' && i < lastBt) { out += skelCode(ln, mark, i); stack.push('tpl'); mark = i++; }
        else if (typeof top === 'number' && ch === '{') { stack[stack.length - 1]++; i++; }
        else if (typeof top === 'number' && ch === '}' && --stack[stack.length - 1] === 0) {
          stack.pop(); out += skelCode(ln, mark, i); mark = i++;
        } else i++;
      }
    }
    return out + (stack.at(-1) === 'tpl' ? ln.slice(mark) : skelCode(ln, mark, ln.length));
  }).join('\n');
}

const removedText = f => f.removed;
const addedText = f => f.added.map(a => a.text);
function commentOnly(f, docstrings) {
  const py = low(f.path ?? '').endsWith('.py');
  const a = stripComments(addedText(f), py), r = stripComments(removedText(f), py);
  if (!a.length && !r.length) return true;
  if (py && docstrings) {
    const all = [...a, ...r];
    const syntax = all.some(ln => /[=()[\]{};]|^(?:def|class|return|import|from|if|elif|else|for|while|with|try|except|raise|assert)(?![A-Za-z0-9_])/.test(ln));
    if (!syntax && all.length && all.every(ln => PY_PROSE_RE.test(ln))) return true;
  }
  return false;
}
function substantive(f, noise, docstrings) {
  if (commentOnly(f, docstrings)) return false;
  const py = low(f.path ?? '').endsWith('.py');
  const a = stripComments(addedText(f), py), r = stripComments(removedText(f), py);
  if (a.length === r.length && skeleton(a) === skeleton(r)) return false;
  if (noise && !r.length && a.length <= 2 && a.every(ln => NOOP_RE.test(ln))) return false;
  return true;
}

function formatControlCode(code) {
  if (code === 0x07) return '0x07(BEL/^G)';
  if (code === 0x00) return '0x00(NUL)';
  if (code === 0x1b) return '0x1b(ESC)';
  if (code === 0x7f) return '0x7f(DEL)';
  return `0x${code.toString(16).padStart(2, '0')}`;
}

function collectControlCodes(str, outSet) {
  let hit = false;
  CONTROL_CHAR_RE.lastIndex = 0;
  let m;
  while ((m = CONTROL_CHAR_RE.exec(str)) !== null) {
    hit = true;
    outSet.add(m[0].charCodeAt(0));
  }
  return hit;
}

export function detectControlCharArtifacts(parsed, {title = '', body = ''} = {}) {
  const rawTitle = String(title ?? '').slice(0, 4096);
  const rawBody = String(body ?? '').slice(0, 32_768);
  const codes = new Set();
  const locations = [];
  if (collectControlCodes(rawTitle, codes)) locations.push('title');
  if (collectControlCodes(rawBody, codes)) locations.push('body');
  let diffHit = false;
  for (const f of (parsed?.files ?? [])) {
    if (f.isBinary) continue;
    for (const a of (f.added ?? [])) {
      if (collectControlCodes(String(a.text ?? ''), codes)) diffHit = true;
    }
  }
  if (diffHit) locations.push('diff');
  if (!locations.length) return {found: false, locations: [], codes: [], detail: null};
  const sorted = [...codes].sort((a, b) => a - b).map(formatControlCode);
  return {found: true, locations, codes: sorted, detail: `${locations.join('+')}:${sorted.slice(0, 4).join(',')}`};
}

/**
 * Score a parsed diff (parseDiff) with its title and body: {score, threshold, slop_detected, reasons}.
 * knownAiConfigRoots names AI-config files and folders the base branch already tracks (their upkeep is no slop).
 */
export function evaluateSlop(parsed, {title = '', body = '', knownAiConfigRoots = []} = {}) {
  const t = fold(String(title).slice(0, 4096)), b = fold(String(body).slice(0, 32_768)), meta = `${t}\n${b}`;
  const files = parsed.files;
  const reasons = new Map();
  const add = code => reasons.set(code, SLOP_POINTS[code]);
  const ctrlArtifact = detectControlCharArtifacts(parsed, {title, body});
  if (ctrlArtifact.found) add('pipeline_control_char_artifact');
  const touchesTests = parsed.paths.some(isTestFile);
  if (!parsed.paths.length) add('empty_or_unparseable_diff');
  if (parsed.paths.some(isObfuscatedPath)) add('homoglyph_or_invisible_path_obfuscation');

  const roots = knownAiConfigRoots.map(r => low(r));
  const underRoot = p => roots.some(r => (r.endsWith('/') ? p.startsWith(r) : p === r));
  if (files.some(f => {
    if (!f.newPath || f.isDeleted || !isAiArtifact(f.newPath)) return false;
    const introduced = f.isNew || (f.renamedFrom !== null && !isAiArtifact(f.renamedFrom));
    return introduced && !underRoot(low(f.newPath));
  })) add('ai_scratch_or_solution_artifact');
  if (SPAM_SIGNATURE_RE.test(meta)) add('autonomous_spam_agent_signature');
  if (PAYOUT_RE.test(meta)) add('bounty_payout_spam');
  if (ESCAPED_BOT_RE.test(b)) add('escaped_newline_bot_template');
  const allAdded = files.flatMap(f => f.added.map(a => fold(a.text))).join('\n');
  if (REFUSAL_RE.test(allAdded) || REFUSAL_RE.test(b)) add('leaked_llm_refusal_or_placeholder');
  if (files.some(f => f.isNew && f.added.length >= 1 && f.added.length <= 3
    && f.added.every(a => !asciiTrim(a.text) || TOOL_CALL_RE.test(fold(a.text))))) add('leaked_llm_tool_call_stub');

  let stripped = '';
  for (let i = 0; i < b.length;) {
    const s = b.indexOf('<!--', i);
    if (s < 0) { stripped += b.slice(i); break; }
    stripped += `${b.slice(i, s)} `;
    const e = b.indexOf('-->', s + 4);
    if (e < 0) break;
    i = e + 3;
  }
  const metaNoComments = `${t}\n${stripped}`;
  const claimsFix = CLOSES_RE.test(metaNoComments) || CODE_CLAIM_TITLE_RE.test(t);
  const hygiene = HYGIENE_TITLE_RE.test(t);
  const docsOk = DOC_SCOPED_TITLE_RE.test(t) || (DOC_INTENT_TITLE_RE.test(t) && !/bounty/i.test(meta));
  const pathOf = f => f.path ?? '';
  const isMove = f => f.renamedFrom !== null && !f.added.length && !f.removed.length;
  const configFiles = files.filter(f => isConfigOnly(pathOf(f)));
  const docFiles = files.filter(f => isDocFile(pathOf(f)));
  const lockFiles = files.filter(f => isLockFile(pathOf(f)));
  const testFiles = files.filter(f => isTestFile(pathOf(f)));
  const moves = files.filter(f => isMove(f) && !isAiArtifact(f.newPath ?? ''));
  const codeFiles = files.filter(f => isCodeFile(pathOf(f)) && !isTestFile(pathOf(f)) && !isLockFile(pathOf(f)) && !isMove(f));
  const otherFiles = files.filter(f => {
    const p = pathOf(f);
    return !isConfigOnly(p) && !isDocFile(p) && !isLockFile(p) && !isTestFile(p) && !isCodeFile(p) && !isAiArtifact(p);
  });
  const docstrings = /(?:^|[^A-Za-z0-9_])docstrings?(?![A-Za-z0-9_])/i.test(meta);
  const noise = configFiles.length > 0 || docFiles.length > 0 || lockFiles.length > 0;
  const realCode = codeFiles.filter(f => substantive(f, noise, docstrings));
  const allComments = codeFiles.length > 0 && codeFiles.every(f => commentOnly(f, docstrings));
  const realWork = realCode.length > 0 || testFiles.length > 0 || otherFiles.length > 0 || moves.length > 0;

  const addsAiIgnore = configFiles.some(f => f.added.some(a => /^[ \t]*\.(?:aider|cursor|windsurf|claude)/.test(fold(a.text))));
  if (addsAiIgnore && claimsFix && !hygiene) add('gitignore_ai_tool_spam');
  else if (!realWork && configFiles.length && !docFiles.length && !lockFiles.length && !codeFiles.length) {
    if (claimsFix && !hygiene) add('config_only_claiming_code_fix');
    else if (asciiTrim(b) === '' && !hygiene) add('unexplained_config_ignore_driveby');
  } else if (!realWork && configFiles.length && (docFiles.length || lockFiles.length) && claimsFix && !docsOk && !hygiene) {
    add('config_only_claiming_code_fix');
  }
  if (!realWork && docFiles.length && !codeFiles.length) {
    const hardClaim = /bounty[ \t]*(?:bill|#)|security[ \t]+patch|updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address/i.test(meta);
    const codeClaim = hardClaim || (/^[ \t]*fix(?:(?:\([a-z0-9_.-]+\))?|[ \t]+#[0-9]+)[ \t]*:/i.test(t) && CLOSES_RE.test(metaNoComments) && !docsOk);
    if (hardClaim || (!docsOk && codeClaim)) add('docs_only_claiming_code_fix');
  }
  if (codeFiles.length && !realCode.length && !touchesTests && !otherFiles.length) {
    if (claimsFix && !hygiene) add('cosmetic_or_comment_only_bugfix_claim');
    else if (allComments && !docFiles.length && !configFiles.length && parsed.linesAdded <= 6) add('trivial_comment_typo_farming');
  }
  const depsMaintenance = DEPS_TITLE_RE.test(t) || ADVISORY_RE.test(meta);
  if (claimsFix && !hygiene && !depsMaintenance && !realWork && lockFiles.length && !codeFiles.length
    && ((!docFiles.length && !configFiles.length) || !docsOk)) add('lockfile_or_generated_only_bloat');

  const addedAll = files.flatMap(addedText), removedAll = files.flatMap(removedText);
  const unconditionalSkip = ln => SKIP_RE.test(ln) && !CONDITIONAL_SKIP_RE.test(ln);
  if (addedAll.some(unconditionalSkip) && !removedAll.some(unconditionalSkip)) add('test_skip_or_only_introduced');
  if (testFiles.length && !realCode.length && !otherFiles.length) {
    const plus = testFiles.flatMap(addedText).filter(ln => ASSERT_RE.test(ln));
    const minus = testFiles.flatMap(removedText).filter(ln => ASSERT_RE.test(ln));
    const droppedTests = testFiles.some(f => f.isDeleted || f.removed.some(ln => TEST_DEF_RE.test(ln)));
    if (minus.length && !plus.length && !droppedTests) add('test_assertion_deletion');
    else if (plus.length && plus.every(ln => TAUTOLOGY_RE.test(ln))) add('tautology_only_test_assertions');
  }
  // Top-level folders and files this diff shows already exist; every path is folded once (linear in the diff).
  const known = new Set(KNOWN_ROOTS);
  for (const f of files) {
    if (!f.isNew && f.oldPath) {
      const l = low(f.oldPath), slash = l.indexOf('/');
      if (slash > 0) known.add(l.slice(0, slash + 1));
    }
  }
  const newOutside = files.some(f => {
    if (!f.isNew || !f.newPath) return false;
    const l = low(f.newPath), slash = l.indexOf('/');
    return !known.has(l) && !(slash > 0 && known.has(l.slice(0, slash + 1)));
  });
  if (newOutside && (FAKE_CVSS_RE.test(meta) || BOILERPLATE_RE.test(meta))) add('hallucinated_codebase_claim');
  if (BOILERPLATE_RE.test(meta)) add('generic_llm_pr_boilerplate');
  if (!REFACTOR_REMOVAL_TITLE_RE.test(t)) {
    const truncatedCode = codeFiles.some(f => {
      if (f.isNew || f.isDeleted || f.renamedFrom !== null) return false;
      const rem = f.removed.length;
      const addedLen = f.added.length;
      if (rem < 200 || addedLen > Math.max(15, Math.floor(rem * 0.05))) return false;
      const movedElsewhere = codeFiles.reduce((acc, o) => (o === f ? acc : acc + o.added.length), 0);
      return movedElsewhere < Math.floor(rem * 0.5);
    });
    if (truncatedCode) add('catastrophic_file_truncation');
  }

  const codes = [...reasons.keys()].sort();
  const score = Math.min(100, codes.reduce((n, c) => n + reasons.get(c), 0));
  return {
    score,
    threshold: SLOP_THRESHOLD,
    slop_detected: score >= SLOP_THRESHOLD,
    reasons: codes,
    ...(ctrlArtifact.found ? {details: {pipeline_control_char_artifact: ctrlArtifact.detail}} : {}),
  };
}
