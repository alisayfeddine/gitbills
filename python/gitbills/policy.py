"""Executable AGENTS.md policy (src/policy.js): the policy section, read as `- Key: value` bullets or plain
`key: value` lines, in this tool's words or gitbills.com's (docs/agents-md.md)."""
from __future__ import annotations

import re

from .slop import is_code_file, is_test_file
from .text import display_text, js_len, js_trim
from .version import NPX_COMMAND

POLICY_PROTOCOL = 'gitbills-policy/1'
POLICY_HEADING = '## Pull requests from agents'
POLICY_MAX_BYTES = 262_144
# The files a change must not rewrite under the policy they set: the policy itself and the trust lists.
POLICY_FILES = ('AGENTS.md', '.github/AGENTS.md', 'VOUCHED.td', '.github/VOUCHED.td')
POLICY_BLOCK = '\n'.join([
    POLICY_HEADING,
    '- Preflight: run `%s preflight --markdown` and paste its receipt into the PR body.' % NPX_COMMAND,
    '- Max files changed: 25',
    '- Max lines changed: 800',
    '- Tests: required for code changes',
    '- Protected paths: .github/workflows/, LICENSE',
])
POLICY_RULE_KEYS = ('preflight', 'max_files_changed', 'max_lines_changed', 'tests', 'protected_paths', 'issue_link',
                    'ai_disclosure', 'dependencies', 'vouch', 'agents', 'max_open_prs_per_author', 'commercial_vendor_prs',
                    'scout_vouches')

_A = re.ASCII
_I = re.IGNORECASE | re.ASCII
_HEADING_RE = re.compile(r'^(#{2,3})[ \t]+(?:pull[ \t]+requests?[ \t]+from[ \t]+(?:ai[ \t]+)?agents|'
                         r'(?:ai[ \t]+)?agent[ \t]+pull[ \t]+requests?|gitbills(?:[ \t]+policy)?)[ \t]*(?::[ \t]*)?(?:#+[ \t]*)?$', _I)
_BULLET_RE = re.compile(r'^[ \t]*[-*+][ \t]+([^\n]+)$', _A)
# A plain `key: value` line (4 spaces in is code).
_DIRECTIVE_RE = re.compile(r"^ {0,3}[A-Za-z*`_][A-Za-z0-9_ `*'-]{0,60}:", _A)
_FENCE_RE = re.compile(r'^[ \t]*(?:```|~~~)', _A)
_COMMENT_RE = re.compile(r'^ {0,3}<!--', _A)
_NEXT_HEADING_RE = re.compile(r'^(#{1,6})[ \t]', _A)
_KEYS = {
    'preflight': 'preflight',
    'max-files-changed': 'max_files_changed', 'max-changed-files': 'max_files_changed', 'max-files': 'max_files_changed',
    'max-lines-changed': 'max_lines_changed', 'max-changed-lines': 'max_lines_changed', 'max-lines': 'max_lines_changed',
    'max-diff-lines': 'max_lines_changed',
    'tests': 'tests', 'tests-required': 'tests', 'require-tests': 'tests', 'require-tests-for-code': 'tests',
    'protected-paths': 'protected_paths', 'forbidden-paths': 'protected_paths', 'do-not-touch': 'protected_paths',
    'issue-link': 'issue_link', 'linked-issue': 'issue_link', 'require-linked-issue': 'issue_link',
    'ai-disclosure': 'ai_disclosure', 'disclose-ai': 'ai_disclosure', 'disclosure': 'ai_disclosure',
    'require-disclosure': 'ai_disclosure',
    'dependencies': 'dependencies', 'new-dependencies': 'dependencies', 'runtime-dependencies': 'dependencies',
    'vouch': 'vouch', 'first-time-contributors': 'vouch',
    'agents': 'agents', 'agent-prs': 'agents', 'ai-prs': 'agents',
    'max-open-prs-per-author': 'max_open_prs_per_author', 'max-open-prs': 'max_open_prs_per_author',
    'commercial-vendor-prs': 'commercial_vendor_prs', 'vendor-prs': 'commercial_vendor_prs', 'scout-vouches': 'scout_vouches',
}


def _choices(spec):
    """value: other words for it."""
    return {w: v for v, words in spec.items() for w in [v] + words.split(' ')}


_CHOICES = {
    'agents': _choices({'allowed': 'open allow welcome yes true',
                        'allowed_with_preflight': 'preflight with_preflight require_preflight',
                        'vouched_only': 'vouched require_vouch vouch_required',
                        'maintainers_only': 'none closed no false disallow forbidden'}),
    'commercial_vendor_prs': _choices({'allow': 'allowed', 'require_vouch': 'vouch_required', 'require_bond': 'bond_required',
                                       'reject': 'rejected'}),
    'scout_vouches': _choices({'allow': 'allowed', 'maintainers_only': 'disabled'}),
}
_UNLIMITED_RE = re.compile(r'^(?:null|none|unlimited|~)$', _I)
_REQUIRED_RE = re.compile(r'\b(?:required|require|must|yes|always|on|true)\b', _I)
_NEGATIVE_RE = re.compile(r'^(?:optional|not[ \t]+required|no|never|off|false)\b', _I)
_PATH_PATTERN_RE = re.compile(r'^[A-Za-z0-9_.*/ -]{1,200}$', _A)
_NUMBER_RE = re.compile(r'(?:^|[^0-9])([0-9]{1,9})(?![0-9])', _A)
_NONE_DEPS_RE = re.compile(r'\b(?:none|no[ \t]+new|not[ \t]+allowed|forbidden|zero|never)\b', _I)
_BOLD_CLOSE_RE = re.compile(r'^[ \t]*(?:\*\*|__)(?=[ \t])', _A)
_CHOICE_CUT_RE = re.compile(r'[ \t]#|\(', _A)


def _key_of(s):
    """Keys lose Markdown emphasis and read _ as -."""
    s = re.sub(r'[`*]', '', s).lower()
    return re.sub(r'^-+|-+$', '', re.sub(r'[^a-z0-9]+', '-', s, flags=_A))


def _plain(s):
    """Values lose backticks and the closing ** of a bold key, but keep * and _ (globs and paths need them)."""
    return _BOLD_CLOSE_RE.sub('', s.replace('`', ''), count=1).strip(' \t')


def _choice_of(table, value):
    """A choice as written (lowercase, before any (note) or # comment), else None."""
    v = '' if js_len(value) > 200 else re.sub(r'[`*"\']', '', value.lower())
    cut = _CHOICE_CUT_RE.search(v)
    v = (v if cut is None else v[:cut.start()]).strip(' \t')
    v = re.sub(r'^_+|_+$', '', re.sub(r'[ \t-]+', '_', v[:-1] if v.endswith('.') else v))
    return table.get(v)


def parse_policy(text) -> dict:
    """Read the policy section of an AGENTS.md text: protocol, found, heading_line, rules, unrecognized."""
    rules = {k: ([] if k == 'protected_paths' else None) for k in POLICY_RULE_KEYS}
    result = {'protocol': POLICY_PROTOCOL, 'found': False, 'heading_line': None, 'rules': rules, 'unrecognized': []}
    raw = ('' if text is None else str(text)).lstrip('\ufeff')
    lines = [ln[:-1] if ln.endswith('\r') else ln for ln in raw.split('\n')]
    level = 0
    in_fence = False
    in_comment = False
    for i, line in enumerate(lines):
        if in_comment:
            in_comment = '-->' not in line
            continue
        if _FENCE_RE.search(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if _COMMENT_RE.search(line):  # commented out
            in_comment = line.find('-->', line.find('<!--') + 4) < 0
            continue
        if not result['found']:
            h = _HEADING_RE.search(line)
            if h:
                result['found'], result['heading_line'], level = True, i + 1, len(h.group(1))
            continue
        nxt = _NEXT_HEADING_RE.search(line)
        if nxt and len(nxt.group(1)) <= level:
            break
        bullet = _BULLET_RE.search(line)
        item = bullet.group(1) if bullet else line.lstrip(' ') if _DIRECTIVE_RE.search(line) else None
        if item is None:
            continue
        colon = item.find(':')
        if not bullet and item.startswith('//', colon + 1):
            continue  # a link (https://...), not a rule
        key = _KEYS.get(_key_of(item[:colon])) if colon > 0 else None
        value = _plain(item[colon + 1:]) if colon > 0 else ''
        if not key or not _read_rule(rules, key, value):
            if len(result['unrecognized']) < 20:
                result['unrecognized'].append(display_text(item, 160))
    # What agents implies, unless the section says otherwise.
    if rules['agents'] == 'allowed_with_preflight' and rules['preflight'] is None:
        rules['preflight'] = True
    if rules['agents'] == 'vouched_only' and rules['vouch'] is None:
        rules['vouch'] = 'required'
    return result


def _read_rule(rules, key, value):
    if key == 'preflight':
        rules['preflight'] = not _NEGATIVE_RE.search(value)
        return True
    if key.startswith('max_'):
        n = _NUMBER_RE.search(value)
        if not n and _UNLIMITED_RE.search(value):
            rules[key] = None
            return True
        if not n or int(n.group(1)) < 1:
            return False
        rules[key] = int(n.group(1))
        return True
    if key in _CHOICES:
        c = _choice_of(_CHOICES[key], value)
        if c is not None:
            rules[key] = c
        return c is not None
    if key == 'protected_paths':
        items = [re.sub(r'^/+', '', re.sub(r'^\./', '', p.strip(' \t'), count=1), count=1) for p in value.split(',')]
        items = [p for p in items if p and _PATH_PATTERN_RE.search(p) and '..' not in p.split('/')]
        for p in items:
            if p not in rules['protected_paths'] and len(rules['protected_paths']) < 50:
                rules['protected_paths'].append(p)
        return bool(items)
    if key == 'dependencies':
        rules['dependencies'] = 'none' if _NONE_DEPS_RE.search(value) else 'allowed'
        return True
    rules[key] = 'optional' if _NEGATIVE_RE.search(value) else 'required' if _REQUIRED_RE.search(value) else 'optional'
    return True


def _glob_to_re(pattern):
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == '*':
            if i + 1 < len(pattern) and pattern[i + 1] == '*':
                out.append('[^\\n\\r]*')
                i += 1
            else:
                out.append('[^/]*')
        else:
            out.append(c if re.match(r'[A-Za-z0-9_/ -]', c, _A) else '\\' + c)
        i += 1
    return re.compile(r'^%s\Z' % ''.join(out))


def _protected_matcher(pattern):
    """A matcher for one protected-path pattern: `dir/`, an exact path (or folder), or a * / ** glob."""
    if '*' in pattern:
        a, b = _glob_to_re(pattern), _glob_to_re(re.sub(r'/+$', '', pattern) + '/**')
        return lambda path: bool(a.search(path) or b.search(path))
    if pattern.endswith('/'):
        return lambda path: path.startswith(pattern)
    return lambda path: path == pattern or path.startswith(pattern + '/')


def matches_protected(path: str, pattern: str) -> bool:
    """Whether a changed path falls under a protected-path pattern: `dir/`, an exact path (or folder), or a glob."""
    return _protected_matcher(pattern)(path)


def _new_file_view(f):
    rows = [{'text': c['text'], 'line': c['line'], 'added': False} for c in f['context']]
    rows += [{'text': a['text'], 'line': a['line'], 'added': True} for a in f['added'] if a['line'] is not None]
    return sorted(rows, key=lambda r: (r['line'], 1 if r['added'] else 0))


_PKG_SECTION_RE = re.compile(r'^[ \t]*"((?:dev|peer|optional|bundled?)?[Dd]ependencies|overrides|resolutions)"[ \t]*:[ \t]*\{', _A)
_PKG_RUNTIME = {'dependencies', 'peerDependencies', 'optionalDependencies', 'overrides', 'resolutions'}
_TOML_TABLE_RE = re.compile(r'^[ \t]*\[([^\]\n]+)\][ \t]*(?:#[^\n]*)?$', _A)
_PY_DEPS_OPEN_RE = re.compile(r'^[ \t]*dependencies[ \t]*=[ \t]*\[([^\n]*)$', _A)
_REQ_FILE_RE = re.compile(r'(?:^|/)requirements(?:[^/]*\.txt|/[^/]+\.txt)\Z', re.I | _A)
# A requirement, an editable, VCS, URL or path install, an included file, or another package index.
_REQ_LINE_RE = re.compile(r'^[ \t]*(?:[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]*(?:\[[A-Za-z0-9_,. -]*\][ \t]*)?(?:[=<>!~]=|[<>@;]|$)|-[eirf](?:[ \t]|$)|--(?:editable|requirement|index-url|extra-index-url|find-links|trusted-host)\b|(?:git|hg|svn|bzr)\+|(?:https?|file)://|\.{0,2}/)', _A)
_QUOTED_NAME_RE = re.compile(r'''["'][A-Za-z0-9]''', _A)
_CFG_SECTION_RE = re.compile(r'^[ \t]*\[([^\]\n]+)\][ \t]*$', _A)
_CFG_KV_RE = re.compile(r'^([A-Za-z0-9_.-]+)[ \t]*[=:][ \t]*([^\n]*)$', _A)
_SETUP_REQ_RE = re.compile(r'\b(?:install_requires|extras_require)[ \t]*=', _A)
_NPM_RESOLVED_RE = re.compile(r'"resolved"[ \t]*:[ \t]*"([^"]*)"', _A)
_YARN_RESOLVED_RE = re.compile(r'''^[ \t]+resolved:?[ \t]+"?([^" \t]+)''', _A)
_YARN_REGISTRY_RE = re.compile(r'^https://registry\.(?:yarnpkg\.com|npmjs\.org)/', _A)


def _depth(s, opening, closing):
    return sum(1 if c in opening else -1 if c in closing else 0 for c in s)


def adds_runtime_dependency(f) -> bool:
    """Whether a changed file adds a runtime dependency: package.json (runtime sections, overrides, resolutions),
    requirements*.txt, pyproject.toml, setup.cfg, setup.py, or a lockfile entry resolved outside the registry."""
    full = f['path'] or ''
    name = full.split('/')[-1].lower()
    if _REQ_FILE_RE.search(full):
        return any(_REQ_LINE_RE.search(a['text']) for a in f['added'])
    if name == 'package.json':
        section, depth = None, 0
        for row in _new_file_view(f):
            if section is None:
                head = _PKG_SECTION_RE.search(row['text'])
                if not head:
                    continue
                rest = row['text'][head.end():]
                if row['added'] and head.group(1) in _PKG_RUNTIME and '"' in rest:
                    return True
                depth = 1 + _depth(rest, '{', '}')
                section = head.group(1) if depth > 0 else None
                continue
            if row['added'] and section in _PKG_RUNTIME and re.match(r'^[ \t]*"', row['text']):
                return True
            depth += _depth(row['text'], '{', '}')
            if depth <= 0:
                section = None
        return False
    if name == 'pyproject.toml':
        table, in_list = None, False
        for row in _new_file_view(f):
            t = _TOML_TABLE_RE.search(row['text'])
            if t:
                table, in_list = js_trim(t.group(1)), False
                continue
            if table == 'project':
                opened = _PY_DEPS_OPEN_RE.search(row['text'])
                if opened:
                    if row['added'] and _QUOTED_NAME_RE.search(opened.group(1)):
                        return True
                    in_list = ']' not in opened.group(1)
                    continue
                if in_list:
                    if re.match(r'^[ \t]*\]', row['text']):
                        in_list = False
                        continue
                    if row['added'] and re.match(r'''^[ \t]*["'][A-Za-z0-9]''', row['text']):
                        return True
            elif table == 'project.optional-dependencies':
                if row['added'] and _QUOTED_NAME_RE.search(row['text']):
                    return True
            elif table == 'tool.poetry.dependencies':
                if (row['added'] and re.match(r'^[ \t]*[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]*=', row['text'])
                        and not re.match(r'^[ \t]*python[ \t]*=', row['text'])):
                    return True
        return False
    if name == 'setup.cfg':
        section, in_list = None, False
        for row in _new_file_view(f):
            s = _CFG_SECTION_RE.search(row['text'])
            if s:
                section, in_list = js_trim(s.group(1)).lower(), False
                continue
            if section not in ('options', 'options.extras_require'):
                continue
            kv = _CFG_KV_RE.search(row['text'])
            if kv:
                in_list = section == 'options.extras_require' or kv.group(1).lower() == 'install_requires'
                if in_list and row['added'] and re.search(r'[A-Za-z0-9]', kv.group(2)):
                    return True
            elif in_list and row['added'] and re.match(r'^[ \t]+[^ \t#;]', row['text'], _A):
                return True
        return False
    if name == 'setup.py':
        depth = 0
        for row in _new_file_view(f):
            if depth <= 0:
                m = _SETUP_REQ_RE.search(row['text'])
                if not m:
                    continue
                rest = row['text'][m.end():]
                if row['added'] and _QUOTED_NAME_RE.search(rest):
                    return True
                depth = _depth(rest, '[{(', ']})')
                continue
            if row['added'] and _QUOTED_NAME_RE.search(row['text']):
                return True
            depth += _depth(row['text'], '[{(', ']})')
        return False
    if name in ('package-lock.json', 'npm-shrinkwrap.json'):
        return any((m := _NPM_RESOLVED_RE.search(a['text'])) is not None and not m.group(1).startswith('https://registry.npmjs.org/')
                   for a in f['added'])
    if name == 'yarn.lock':
        return any((m := _YARN_RESOLVED_RE.search(a['text'])) is not None and not _YARN_REGISTRY_RE.search(m.group(1))
                   for a in f['added'])
    return False


_ISSUE_LINK_RE = re.compile(r'(?:^|[^A-Za-z0-9_&])#[0-9]+\b|https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+|\b[A-Z][A-Z0-9]{1,9}-[0-9]+\b', _A)
_LINKED_ISSUE_RE = re.compile(r'(?:^|[^A-Za-z0-9_&])#[0-9]+\b|https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[0-9]+\b', _I)
_DISCLOSURE_RE = re.compile(r'\b(?:ai|llm|agent|agents|copilot|claude|codex|cursor|gpt|gemini|generated|assisted|co-authored-by)\b', _I)


def has_linked_issue(text) -> bool:
    return bool(_LINKED_ISSUE_RE.search('' if text is None else str(text)))


POLICY_REMEDIATIONS = {
    'agents_maintainers_only': 'AGENTS.md takes agent pull requests only from maintainers: ask one to make this change, or to vouch for its commit.',
    'max_files_changed_exceeded': 'Split the change into smaller pull requests: AGENTS.md caps the files one may change.',
    'max_lines_changed_exceeded': 'Split the change into smaller pull requests: AGENTS.md caps the lines one may change.',
    'tests_required': 'Add or update tests for the code you changed: AGENTS.md requires tests for code changes.',
    'protected_path_touched': 'Leave protected paths alone (AGENTS.md lists them), or ask a maintainer to make that change.',
    'issue_link_missing': 'Link the issue this fixes in the pull request body (for example: Fixes #123).',
    'missing_linked_issue': 'Link the issue this fixes in the pull request title or body (for example: Fixes #123 or a GitHub /issues/N URL).',
    'ai_disclosure_missing': 'Say in the pull request body that an AI agent wrote or assisted with this change.',
    'new_runtime_dependency': 'This repository takes no new runtime dependencies (AGENTS.md): use the standard library instead.',
    'issue_link_unchecked': 'Pass --body (or --body-file) so the issue-link rule can be checked before the pull request opens.',
    'ai_disclosure_unchecked': 'Pass --body (or --body-file) so the AI-disclosure rule can be checked before the pull request opens.',
    'policy_file_modified': 'Change AGENTS.md and VOUCHED.td in a pull request of their own that a maintainer reviews: a change never rewrites its own rules.',
}


def evaluate_policy(parsed, rules, title='', body='', policy_path=None, require_linked_issue: bool = False) -> list:
    """Check a parsed diff against policy rules: [{rule, detail, severity, path}] (high, or info when unchecked).
    policy_path names the policy file's repository path when it is not one of POLICY_FILES."""
    out = []

    def v(rule, detail, path=None, severity='high'):
        out.append({'rule': rule, 'detail': detail, 'severity': severity, 'path': path})

    r = rules if isinstance(rules, dict) else {}
    changed = len(parsed['paths'])
    lines = parsed['linesAdded'] + parsed['linesRemoved']
    # Offline nobody knows who opens it; the Action exempts maintainers.
    if r.get('agents') == 'maintainers_only':
        v('agents_maintainers_only', 'AGENTS.md restricts agent pull requests to repository maintainers')
    if r.get('max_files_changed') is not None and changed > r['max_files_changed']:
        v('max_files_changed_exceeded', '%d files changed, at most %d allowed' % (changed, r['max_files_changed']))
    if r.get('max_lines_changed') is not None and lines > r['max_lines_changed']:
        v('max_lines_changed_exceeded', '%d lines changed, at most %d allowed' % (lines, r['max_lines_changed']))
    if r.get('tests') == 'required':
        code = any(f['path'] and not f['isDeleted'] and is_code_file(f['path']) and not is_test_file(f['path'])
                   for f in parsed['files'])
        if code and not any(is_test_file(p) for p in parsed['paths']):
            v('tests_required', 'code changed without a test change')
    if r.get('protected_paths'):
        seen = set()
        matchers = [(pat, _protected_matcher(pat)) for pat in r['protected_paths']]
        for f in parsed['files']:
            for p in (f['oldPath'], f['newPath']):
                if not isinstance(p, str) or p in seen:
                    continue
                hit = next((pat for pat, match in matchers if match(p)), None)
                if hit is not None:
                    seen.add(p)
                    v('protected_path_touched', 'matches %s' % hit, display_text(p, 300))
    if rules is not None:
        watched = set(POLICY_FILES)
        if isinstance(policy_path, str) and policy_path:
            watched.add(policy_path)
        touched = set()
        for f in parsed['files']:
            for p in (f['oldPath'], f['newPath']):
                if isinstance(p, str) and p in watched and p not in touched:
                    touched.add(p)
                    v('policy_file_modified', 'a policy or trust file changes', display_text(p, 300))
    text = title + '\n' + body
    has_text = js_trim(text) != ''
    if require_linked_issue or r.get('require_linked_issue') is True or r.get('require-linked-issue') is True:
        if not has_linked_issue(text):
            v('missing_linked_issue', 'no linked issue reference (#N or GitHub /issues/N) in the title or body')
    elif r.get('issue_link') == 'required':
        if not has_text:
            v('issue_link_unchecked', 'no title or body given', None, 'info')
        elif not _ISSUE_LINK_RE.search(text):
            v('issue_link_missing', 'no issue reference in the title or body')
    if r.get('ai_disclosure') == 'required':
        if not js_trim(body):
            v('ai_disclosure_unchecked', 'no body given', None, 'info')
        elif not _DISCLOSURE_RE.search(body):
            v('ai_disclosure_missing', 'the body does not disclose AI assistance')
    if r.get('dependencies') == 'none':
        dep = next((f for f in parsed['files'] if adds_runtime_dependency(f)), None)
        if dep:
            v('new_runtime_dependency', 'a runtime dependency is added', display_text(dep['path'], 300))
    return out


def append_policy_block(existing) -> str:
    """AGENTS.md text with the policy block appended; raises ValueError when the section already exists."""
    text = existing or ''
    if parse_policy(text)['found']:
        raise ValueError('AGENTS.md already has a policy section; edit it instead.')
    if not text:
        return POLICY_BLOCK + '\n'
    sep = '' if text.endswith('\n\n') else '\n' if text.endswith('\n') else '\n\n'
    return text + sep + POLICY_BLOCK + '\n'


def format_policy_terminal(p, source) -> str:
    lines = ['AGENTS.md policy (%s): %s' % (POLICY_PROTOCOL, display_text(source if source is not None else 'AGENTS.md', 200))]
    if not p['found']:
        lines.append('  No "%s" section: gitbills policy --init prints one, --init --write adds it.' % POLICY_HEADING)
        return '\n'.join(lines)
    lines.append('  Section at line %d' % p['heading_line'])
    shown = False
    for k in POLICY_RULE_KEYS:
        v = p['rules'][k]
        if v is None or (isinstance(v, list) and not v):
            continue
        shown = True
        if isinstance(v, list):
            text = ', '.join(display_text(x, 100) for x in v)
        elif v is True:
            text = 'required'
        elif v is False:
            text = 'optional'
        else:
            text = str(v)
        lines.append('  - %s: %s' % (k, text))
    if not shown:
        lines.append('  (no rule this version reads)')
    for u in p['unrecognized']:
        lines.append('  Not read: "%s" (shown, not enforced)' % u)
    return '\n'.join(lines)
