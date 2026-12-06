"""This machine (src/local.js): git found and run defensively, files read without following links, the origin remote.

git comes from an absolute PATH entry outside the checkout (never ./git or node_modules/.bin), runs without a shell,
with core.fsmonitor off, lazy fetches off, external diff and textconv drivers off and the checkout's own filter
drivers neutralized, and `--` ends every revision list.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys

from .diff import MAX_DIFF_BYTES
from .preflight import clean_origin, evaluate_preflight
from .text import GitBillsError, decode_utf8, fail
from .vouch import clean_repo

GIT_ENV = {'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1', 'GIT_PAGER': 'cat', 'PAGER': 'cat'}
_BASE_RE = re.compile(r'^[A-Za-z0-9_@][A-Za-z0-9._/@{}~^+-]{0,254}$', re.ASCII)
_SHA_RE = re.compile(r'^[0-9a-f]{40,64}$', re.ASCII)
_AUTO_BASES = ('origin/HEAD', 'origin/main', 'origin/master', 'upstream/main', 'upstream/master')
_GIT_TIMEOUT_S = 60
_WIN = sys.platform == 'win32'
_REPARSE_TAGS = (0xA000000C, 0xA0000003)  # IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT (junction)
READ_ERRORS = {
    'missing': 'no such file',
    'symlink': 'a symbolic link or junction is not followed: pass the file itself',
    'not_regular': 'not a regular file',
    'too_large': 'the file is too large',
    'unreadable': 'the file cannot be read',
}


def _real(p):
    try:
        return os.path.realpath(p, strict=True)
    except (OSError, ValueError):
        return None


def _inside(d, root):
    a, b = (d.lower(), root.lower()) if _WIN else (d, root)
    try:
        rel = os.path.relpath(a, b)
    except ValueError:
        return False
    return rel == '.' or not (rel == '..' or rel.startswith('..' + os.sep) or os.path.isabs(rel))


def find_executable(name, env=None, untrusted_dirs=()):
    """An executable by absolute path from PATH, skipping relative entries, folders inside untrusted_dirs and any
    node_modules folder; None if none."""
    env = os.environ if env is None else env
    roots = [r for r in (_real(d) for d in untrusted_dirs) if r]
    path_var = env.get('PATH') or env.get('Path') or env.get('path') or ''
    for raw in path_var.split(os.pathsep):
        d = raw.strip('"')
        if not d or not os.path.isabs(d):
            continue
        real = _real(d)
        if not real or any(seg.lower() == 'node_modules' for seg in re.split(r'[\\/]', real)) or any(_inside(real, r) for r in roots):
            continue
        cand = os.path.join(real, name + '.exe' if _WIN else name)
        try:
            if not os.path.isfile(cand) or (not _WIN and not os.access(cand, os.X_OK)):
                continue
        except OSError:
            continue
        return cand
    return None


def run_git(git, args, cwd, env=None, max_bytes=4_194_304, pre=(), extra_env=None):
    """{'ok': True, 'bytes'} | {'ok': False, 'over'?: True}: git with no shell, stdin closed, stderr dropped."""
    full_env = dict(os.environ if env is None else env)
    full_env.update(GIT_ENV)
    full_env.update(extra_env or {})
    try:
        p = subprocess.run([git, '-c', 'core.fsmonitor=false', *pre, *args], cwd=cwd, env=full_env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=_GIT_TIMEOUT_S, shell=False, check=False)
    except (OSError, subprocess.SubprocessError):
        return {'ok': False}
    if p.returncode != 0:
        return {'ok': False}
    if len(p.stdout) > max_bytes:
        return {'ok': False, 'over': True}
    return {'ok': True, 'bytes': p.stdout}


def _filter_neutralizers(git, cwd, env):
    r = run_git(git, ['config', '--show-scope', '--null', '--name-only', '--get-regexp', r'^filter\.'], cwd, env, 65_536)
    if not r['ok']:
        return {'pre': []}
    fields = decode_utf8(r['bytes']).split('\0')
    names = set()
    for i in range(0, len(fields) - 1, 2):
        if fields[i] not in ('local', 'worktree'):
            continue
        m = re.match(r'^filter\.(.+)\.[^.]+$', fields[i + 1], re.DOTALL)
        if m:
            names.add(m.group(1))
    if any(not re.match(r'^[A-Za-z0-9._-]{1,100}$', n, re.ASCII) for n in names):
        return {'refuse': True}
    pre = []
    for n in sorted(names):
        pre += ['-c', 'filter.%s.clean=' % n, '-c', 'filter.%s.smudge=' % n, '-c', 'filter.%s.process=' % n,
                '-c', 'filter.%s.required=false' % n]
    return {'pre': pre}


def _is_link(st):
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, 'st_file_attributes', 0)
    return bool(attrs & 0x400) and getattr(st, 'st_reparse_tag', 0) in _REPARSE_TAGS


def safe_read_file(path, max_bytes):
    """Read a regular file without following a symbolic link or junction: {'bytes'} or {'error'}."""
    try:
        st = os.lstat(path)
    except OSError:
        return {'error': 'missing'}
    if _is_link(st):
        return {'error': 'symlink'}
    if not stat.S_ISREG(st.st_mode):
        return {'error': 'not_regular'}
    if st.st_size > max_bytes:
        return {'error': 'too_large'}
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return {'error': 'unreadable'}
    try:
        chunks, n = [], 0
        while n <= max_bytes:
            b = os.read(fd, min(65_536, max_bytes + 1 - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
        return {'error': 'too_large'} if n > max_bytes else {'bytes': b''.join(chunks)}
    except OSError:
        return {'error': 'unreadable'}
    finally:
        os.close(fd)


def find_repo_root(start):
    d = os.path.abspath(start)
    for _ in range(64):
        try:
            os.lstat(os.path.join(d, '.git'))
            return d
        except OSError:
            pass
        up = os.path.dirname(d)
        if up == d:
            return None
        d = up
    return None


_REMOTE_RE = re.compile(r'^(?:https://(?:[^@/]+@)?github\.com/|ssh://git@github\.com(?::22)?/|git@github\.com:|git://github\.com/)'
                        r'([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$', re.ASCII)


def detect_github_repo(root):
    """owner/repo (lowercase) of the checkout's origin remote on github.com, read from .git/config (git is not run)."""
    if not root:
        return None
    git_dir = os.path.join(root, '.git')
    dot = safe_read_file(git_dir, 4096)
    if 'bytes' in dot:
        m = re.match(r'^gitdir:[ \t]*([^\r\n]+)', decode_utf8(dot['bytes']))
        if not m:
            return None
        git_dir = os.path.normpath(os.path.join(root, m.group(1).strip()))
        common = safe_read_file(os.path.join(git_dir, 'commondir'), 4096)
        if 'bytes' in common:
            git_dir = os.path.normpath(os.path.join(git_dir, decode_utf8(common['bytes']).strip()))
    cfg = safe_read_file(os.path.join(git_dir, 'config'), 262_144)
    if 'bytes' not in cfg:
        return None
    section = None
    for raw in re.split(r'\r?\n', decode_utf8(cfg['bytes'])):
        line = raw.strip()
        head = re.match(r'^\[([^\]]+)\]$', line)
        if head:
            section = head.group(1).strip()
            continue
        if section != 'remote "origin"':
            continue
        kv = re.match(r'^url[ \t]*=[ \t]*(\S+)$', line)
        if not kv:
            continue
        m = _REMOTE_RE.match(kv.group(1))
        return ('%s/%s' % (m.group(1), m.group(2))).lower() if m else None
    return None


def read_policy_file(root, file=None):
    """The repository's AGENTS.md at its root (or file): {'text', 'source'} (text None when absent)."""
    target = file if file is not None else os.path.join(root, 'AGENTS.md')
    label = file if file is not None else 'AGENTS.md'
    r = safe_read_file(target, 262_144)
    if r.get('error') == 'missing' and file is None:
        return {'text': None, 'source': None}
    if 'error' in r:
        return {'text': None, 'source': label, 'error': r['error']}
    return {'text': decode_utf8(r['bytes']), 'source': label}


def collect_git_diff(cwd, base=None, env=None, max_bytes=MAX_DIFF_BYTES):
    """The diff a preflight reads from this checkout (see src/local.js collectGitDiff)."""
    env = os.environ if env is None else env
    root = find_repo_root(cwd) or cwd
    git = find_executable('git', env, (cwd, root, os.getcwd()))
    if not git:
        return {'error': 'git was not found on PATH (outside this checkout): pass --diff FILE, or - for standard input'}
    neut = _filter_neutralizers(git, cwd, env)
    if neut.get('refuse'):
        return {'error': "this checkout's git config names a filter driver that cannot be switched off: pass --diff FILE"}
    pre = neut['pre']

    def rev(ref):
        r = run_git(git, ['rev-parse', '--verify', '--quiet', '--end-of-options', ref + '^{commit}'], cwd, env, 4096, pre)
        sha = decode_utf8(r['bytes']).strip() if r['ok'] else ''
        return sha if _SHA_RE.match(sha) else None

    if base is not None:
        if not _BASE_RE.match(base) or '..' in base:
            return {'error': '--base must name one git revision, such as origin/main (not an option or a range)', 'code': 2}
        sha = rev(base)
        if not sha:
            return {'error': '--base %s is not a commit in this checkout (fetch it first)' % base, 'code': 2}
        frm, rng, label = sha, [sha + '...HEAD'], base + '...HEAD'
    else:
        head = rev('HEAD')
        if not head:
            return {'error': 'this checkout has no commit yet: commit first, or pass --diff FILE'}
        mb = name = None
        for cand in _AUTO_BASES:
            sha = rev(cand)
            if not sha:
                continue
            r = run_git(git, ['merge-base', sha, head], cwd, env, 4096, pre)
            m = decode_utf8(r['bytes']).strip() if r['ok'] else ''
            if _SHA_RE.match(m):
                mb, name = m, cand
                break
        frm = mb or head
        rng = [frm]
        label = '%s merge base...working tree' % name if mb else 'HEAD...working tree'
    r = run_git(git, ['--no-pager', 'diff', '--no-ext-diff', '--no-textconv', '--no-color', '--ignore-submodules=dirty',
                      '--src-prefix=a/', '--dst-prefix=b/', *rng, '--'], cwd, env, max_bytes, pre, {'GIT_ATTR_SOURCE': frm})
    if r.get('over'):
        return {'error': 'the diff (%s) is over %d bytes: check it in smaller parts with --diff' % (label, max_bytes), 'code': 2}
    if not r['ok']:
        return {'error': 'git diff %s failed: run this inside the checkout, or pass --diff FILE' % label}
    roots = _ai_config_roots(git, frm, cwd, env, pre)
    note = None
    if base is None:
        u = run_git(git, ['ls-files', '-z', '--others', '--exclude-standard', '--full-name', '--', ':/'], cwd, env, 1_048_576, pre)
        names = [n for n in decode_utf8(u['bytes']).split('\0') if n] if u['ok'] else []
        if names:
            note = '%d untracked file(s) are not in the diff: git add the ones the pull request needs' % len(names)
    return {'diff': decode_utf8(r['bytes']), 'label': label, 'roots': roots, 'note': note}


def _ai_config_roots(git, ref, cwd, env, pre):
    r = run_git(git, ['ls-tree', '-z', '--full-tree', ref], cwd, env, 4_194_304, pre)
    if not r['ok']:
        return []
    roots = []
    for entry in decode_utf8(r['bytes']).split('\0'):
        tab = entry.find('\t')
        if tab < 0:
            continue
        parts = entry[:tab].split(' ')
        kind = parts[1] if len(parts) > 1 else ''
        name = entry[tab + 1:]
        if not re.match(r'^[A-Za-z0-9._-]{1,100}$', name, re.ASCII):
            continue
        low = name.lower()
        ai = low == '.claude' or low.startswith('.cursor') or low.startswith('.windsurf') or low.startswith('.aider')
        if kind == 'tree' and ai:
            roots.append(name + '/')
        elif kind == 'blob' and (ai or low == 'claude.md'):
            roots.append(name)
    return sorted(roots)[:32]


def preflight_checkout(cwd=None, base=None, title='', body='', repo=None, pr_number=None, policy_file=None,
                       no_policy=False, env=None) -> dict:
    """Preflight this checkout in one call (see src/local.js preflightCheckout)."""
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    root = find_repo_root(cwd) or cwd
    r = collect_git_diff(cwd, base, env)
    if 'error' in r:
        fail('git_failed', r['error'])
    policy = source = None
    if not no_policy:
        p = read_policy_file(root, policy_file)
        if 'error' in p:
            fail('policy_unreadable', '%s: %s' % (p['source'], READ_ERRORS[p['error']]))
        policy, source = p['text'], p['source']
    slug = None if repo is None else clean_repo(repo)
    if slug is None:
        try:
            d = detect_github_repo(root)
            slug = clean_repo(d) if d else None
        except GitBillsError:
            slug = None
    return evaluate_preflight(r['diff'], title, body, slug, pr_number, policy, source, r['roots'],
                              clean_origin(env.get('GITBILLS_ORIGIN')), True)


def read_stdin_bounded(max_bytes):
    data = sys.stdin.buffer.read(max_bytes + 1)
    return {'over': True} if len(data) > max_bytes else {'bytes': data}
