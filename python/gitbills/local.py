"""This machine (src/local.js): git found and run defensively, files read without following links, the origin remote.

git comes from an absolute PATH entry outside the checkout (never ./git or node_modules/.bin), runs in the checkout's
top folder without a shell, with core.fsmonitor and hooks off, no transport and no lazy fetch, external diff and textconv
drivers off, submodules as one line, the checkout's own filter drivers neutralized, and `--` after every revision list.
Its output is read up to a byte cap (the process is killed past it) within one total timeout.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import threading

from .diff import MAX_DIFF_BYTES
from .policy import POLICY_MAX_BYTES
from .preflight import clean_origin, evaluate_preflight
from .text import GitBillsError, decode_utf8, fail
from .vouch import clean_repo

# No prompts, no locks, no lazy fetch, and no transport at all (GIT_ALLOW_PROTOCOL=none also holds where an older git
# ignores GIT_NO_LAZY_FETCH, and over any protocol.*.allow the checkout's config sets).
GIT_ENV = {'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': 'none',
           'GIT_PAGER': 'cat', 'PAGER': 'cat'}
# Before every command: no fsmonitor, no hooks, no index refresh, and submodules as one line each (see src/local.js).
GIT_PRE = ('-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=%s' % ('//./NUL' if sys.platform == 'win32' else '/dev/null'), '-c', 'diff.autoRefreshIndex=false',
           '-c', 'diff.submodule=short')
_BASE_RE = re.compile(r'^[A-Za-z0-9_@][A-Za-z0-9._/@{}~^+-]{0,254}\Z', re.ASCII)
_SHA_RE = re.compile(r'^[0-9a-f]{40,64}\Z', re.ASCII)
# The pull request's base, upstream first: after `gh repo fork --clone`, origin is the fork and upstream the base.
AUTO_BASES = ('upstream/HEAD', 'upstream/main', 'upstream/master', 'origin/HEAD', 'origin/main', 'origin/master')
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


def find_executable(name, env=None, untrusted_dirs=(), exts=None):
    """An executable (name plus one of `exts`, by default .exe on Windows and nothing elsewhere) by absolute path from
    PATH, skipping relative entries, folders inside untrusted_dirs and any node_modules folder; None if none."""
    env = os.environ if env is None else env
    exts = ('.exe' if _WIN else '',) if exts is None else exts
    roots = [r for r in (_real(d) for d in untrusted_dirs) if r]
    path_var = env.get('PATH') or env.get('Path') or env.get('path') or ''
    for raw in path_var.split(os.pathsep):
        d = raw.strip('"')
        if not d or not os.path.isabs(d):
            continue
        real = _real(d)
        if not real or any(seg.lower() == 'node_modules' for seg in re.split(r'[\\/]', real)) or any(_inside(real, r) for r in roots):
            continue
        for ext in exts:
            cand = os.path.join(real, name + ext)
            try:
                if os.path.isfile(cand) and (_WIN or os.access(cand, os.X_OK)):
                    return cand
            except OSError:
                pass
    return None


def run_git(git, args, cwd, env=None, max_bytes=4_194_304, pre=(), extra_env=None):
    """{'ok': True, 'bytes'} | {'ok': False, 'over'?: True}: git with no shell, stdin closed, stderr dropped. stdout is
    read in chunks and the process is killed past max_bytes or the 60-second timeout."""
    full_env = dict(os.environ if env is None else env)
    full_env.update(GIT_ENV)
    full_env.update(extra_env or {})
    try:
        p = subprocess.Popen([git, *GIT_PRE, *pre, *args], cwd=cwd, env=full_env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'ok': False}
    timer = threading.Timer(_GIT_TIMEOUT_S, p.kill)
    timer.daemon = True
    timer.start()
    chunks, n, over = [], 0, False
    try:
        while True:
            b = p.stdout.read1(65_536)
            if not b:
                break
            n += len(b)
            if n > max_bytes:
                over = True
                p.kill()
                break
            chunks.append(b)
        p.wait()
    except OSError:
        p.kill()
        p.wait()
        return {'ok': False}
    finally:
        timer.cancel()
        p.stdout.close()
    if over:
        return {'ok': False, 'over': True}
    if p.returncode != 0:
        return {'ok': False}
    return {'ok': True, 'bytes': b''.join(chunks)}


def _filter_neutralizers(git, cwd, env):
    r = run_git(git, ['config', '--show-scope', '--null', '--name-only', '--get-regexp', r'^filter\.'], cwd, env, 65_536)
    if not r['ok']:
        return {'pre': []}
    fields = decode_utf8(r['bytes']).split('\0')
    names = set()
    for i in range(0, len(fields) - 1, 2):
        if fields[i] not in ('local', 'worktree'):
            continue
        m = re.match(r'^filter\.(.+)\.[^.]+\Z', fields[i + 1], re.DOTALL)
        if m:
            names.add(m.group(1))
    if any(not re.match(r'^[A-Za-z0-9._-]{1,100}\Z', n, re.ASCII) for n in names):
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


def _link_below(within, file):
    """Whether a folder between `within` and `file` is a link or junction (folders above `within` are the caller's)."""
    top = os.path.abspath(within)
    try:
        rel = os.path.relpath(os.path.dirname(os.path.abspath(file)), top)
    except ValueError:
        return False
    if rel in ('.', '..') or rel.startswith('..' + os.sep) or os.path.isabs(rel):
        return False
    d = top
    for seg in rel.split(os.sep):
        d = os.path.join(d, seg)
        try:
            if _is_link(os.lstat(d)):
                return True
        except OSError:
            return True
    return False


def safe_read_file(path, max_bytes, within=None):
    """Read a regular file without following a symbolic link or junction: {'bytes'} or {'error'}. The file opened must
    be the one looked at (same device and inode), and with `within`, no folder between it and the file may be a link."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return {'error': 'missing'}
    if _is_link(st):
        return {'error': 'symlink'}
    if not stat.S_ISREG(st.st_mode):
        return {'error': 'not_regular'}
    if st.st_size > max_bytes:
        return {'error': 'too_large'}
    if within is not None and _link_below(within, path):
        return {'error': 'symlink'}
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return {'error': 'unreadable'}
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode) or now.st_dev != st.st_dev or now.st_ino != st.st_ino:
            return {'error': 'symlink'}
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
                        r'([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?\Z', re.ASCII)
_NOT_LOCAL_RE = re.compile(r'^[\\/]{2}|[?*\x00]', re.ASCII)


def _local_target(p):
    """A gitdir: or commondir target that stays on this machine: never a UNC, device or other two-slash path."""
    return not _NOT_LOCAL_RE.search(p) and not (_WIN and ':' in re.sub(r'^[A-Za-z]:', '', p, count=1))


def detect_github_repo(root):
    """owner/repo (lowercase) of the checkout's origin remote on github.com, read from .git/config (git is not run)."""
    if not root:
        return None
    git_dir = os.path.join(root, '.git')
    dot = safe_read_file(git_dir, 4096)
    if 'bytes' in dot:
        m = re.match(r'^gitdir:[ \t]*([^\r\n]+)', decode_utf8(dot['bytes']))
        if not m or not _local_target(m.group(1).strip()):
            return None
        git_dir = os.path.normpath(os.path.join(root, m.group(1).strip()))
        common = safe_read_file(os.path.join(git_dir, 'commondir'), 4096)
        if 'bytes' in common:
            c = decode_utf8(common['bytes']).strip()
            if not _local_target(c):
                return None
            git_dir = os.path.normpath(os.path.join(git_dir, c))
        if not _local_target(git_dir):
            return None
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
    """A policy file from the working tree: the root AGENTS.md, or `file`: {'text', 'source'} (text None when absent)."""
    target = file if file is not None else os.path.join(root, 'AGENTS.md')
    label = file if file is not None else 'AGENTS.md'
    r = safe_read_file(target, POLICY_MAX_BYTES, root if _inside(os.path.abspath(target), os.path.abspath(root)) else None)
    if r.get('error') == 'missing' and file is None:
        return {'text': None, 'source': None}
    if 'error' in r:
        return {'text': None, 'source': label, 'error': r['error']}
    return {'text': decode_utf8(r['bytes']), 'source': label}


def repo_path(root, file):
    """The repository path (a/b, forward slashes) of a file inside `root`; None outside it."""
    if not root or not _inside(os.path.abspath(file), os.path.abspath(root)):
        return None
    rel = os.path.relpath(os.path.abspath(file), os.path.abspath(root)).replace(os.sep, '/')
    return None if rel == '.' else rel


def _read_tree_file(git, cwd, env, pre, rev, file, max_bytes, label):
    """A regular file as commit `rev` holds it (never a link or a submodule)."""
    ls = run_git(git, ['ls-tree', '-z', '--full-tree', rev, '--', file], cwd, env, 65_536, pre)
    if not ls['ok']:
        return {'error': 'unreadable', 'source': label}
    entry = decode_utf8(ls['bytes']).split('\0')[0]
    if not entry:
        return {'text': None, 'source': None}
    parts = entry.split('\t')[0].split(' ')
    mode, kind, sha = (parts + ['', '', ''])[:3]
    if mode == '120000':
        return {'error': 'symlink', 'source': label}
    if kind != 'blob' or not _SHA_RE.match(sha):
        return {'error': 'not_regular', 'source': label}
    size = run_git(git, ['cat-file', '-s', sha], cwd, env, 64, pre)
    text = decode_utf8(size['bytes']).strip() if size['ok'] else ''
    if not re.match(r'^[0-9]{1,15}\Z', text, re.ASCII):
        return {'error': 'unreadable', 'source': label}
    if int(text) > max_bytes:
        return {'error': 'too_large', 'source': label}
    blob = run_git(git, ['cat-file', 'blob', sha], cwd, env, max_bytes, pre)
    if not blob['ok']:
        return {'error': 'too_large' if blob.get('over') else 'unreadable', 'source': label}
    return {'text': decode_utf8(blob['bytes']), 'source': label}


def collect_git_diff(cwd, base=None, env=None, max_bytes=MAX_DIFF_BYTES, policy=False, head=None):
    """The diff a pull request from this checkout would carry (see src/local.js collectGitDiff)."""
    env = os.environ if env is None else env
    root = find_repo_root(cwd) or cwd
    git = find_executable('git', env, (cwd, root, os.getcwd()))
    if not git:
        return {'error': 'git was not found on PATH (outside this checkout): pass --diff FILE, or - for standard input'}
    neut = _filter_neutralizers(git, root, env)
    if neut.get('refuse'):
        return {'error': "this checkout's git config names a filter driver that cannot be switched off: pass --diff FILE"}
    pre = neut['pre']

    def rev(ref):
        r = run_git(git, ['rev-parse', '--verify', '--quiet', '--end-of-options', ref + '^{commit}'], root, env, 4096, pre)
        sha = decode_utf8(r['bytes']).strip() if r['ok'] else ''
        return sha if _SHA_RE.match(sha) else None

    bases = AUTO_BASES if base is None else list(base) if isinstance(base, (list, tuple)) else [base]
    if not bases or any(not isinstance(b, str) or not _BASE_RE.match(b) or '..' in b for b in bases):
        return {'error': '--base must name one git revision, such as origin/main (not an option or a range)', 'code': 2}
    if head is not None and (not isinstance(head, str) or not _BASE_RE.match(head) or '..' in head):
        return {'error': '--head must name one git revision (not an option or a range)', 'code': 2}
    head_sha = rev('HEAD') if head is None else rev(head)
    if not head_sha:
        return ({'error': 'this checkout has no commit yet: commit first, or pass --diff FILE', 'code': 2}
                if head is None else {'error': '--head %s is not a commit in this checkout (fetch it first)' % head, 'code': 2})
    base_sha = name = None
    for cand in bases:
        base_sha = rev(cand)
        if base_sha:
            name = cand
            break
    if not base_sha:
        return {'error': 'could not tell the pull request base (no upstream or origin default branch): pass --base REF'
                if base is None else '--base %s is not a commit in this checkout (fetch it first)' % ' or '.join(bases), 'code': 2}
    m = run_git(git, ['merge-base', base_sha, head_sha], root, env, 4096, pre)
    mb = decode_utf8(m['bytes']).strip() if m['ok'] else ''
    if not _SHA_RE.match(mb):
        return {'error': 'HEAD and %s share no commit: pass --base REF (a shallow clone needs git fetch --unshallow)' % name, 'code': 2}
    if mb == head_sha:
        return {'error': '%s already holds HEAD, so it cannot be the pull request base: commit on a branch, or pass --base REF' % name,
                'code': 2}
    label = '%s merge base...working tree' % name if base is None and head is None else '%s...%s' % (name, head or 'HEAD')
    rng = [mb] if base is None and head is None else [mb, head_sha]
    r = run_git(git, ['--no-pager', 'diff', '--no-ext-diff', '--no-textconv', '--no-color', '--no-relative', '--submodule=short',
                      '--ignore-submodules=dirty', '--src-prefix=a/', '--dst-prefix=b/', *rng, '--'], root, env, max_bytes, pre,
                {'GIT_ATTR_SOURCE': mb})
    if r.get('over'):
        return {'error': 'the diff (%s) is over %d bytes: check it in smaller parts with --diff' % (label, max_bytes), 'code': 2}
    if not r['ok']:
        return {'error': 'git diff %s failed: run this inside the checkout, or pass --diff FILE' % label}
    roots = _ai_config_roots(git, mb, root, env, pre)
    note = None
    if base is None and head is None:
        u = run_git(git, ['ls-files', '-z', '--others', '--exclude-standard', '--full-name', '--', ':/'], root, env, 1_048_576, pre)
        names = [n for n in decode_utf8(u['bytes']).split('\0') if n] if u['ok'] else []
        if names:
            note = '%d untracked file(s) are not in the diff: git add the ones the pull request needs' % len(names)
    out = {'diff': decode_utf8(r['bytes']), 'label': label, 'roots': roots, 'note': note,
           'base': {'name': name, 'sha': base_sha, 'merge_base': mb}}
    if policy:
        out['policy'] = _read_tree_file(git, root, env, pre, base_sha, 'AGENTS.md', POLICY_MAX_BYTES, '%s:AGENTS.md' % name)
    return out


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
        if not re.match(r'^[A-Za-z0-9._-]{1,100}\Z', name, re.ASCII):
            continue
        low = name.lower()
        ai = low == '.claude' or low.startswith('.cursor') or low.startswith('.windsurf') or low.startswith('.aider')
        if kind == 'tree' and ai:
            roots.append(name + '/')
        elif kind == 'blob' and (ai or low == 'claude.md'):
            roots.append(name)
    return sorted(roots)[:32]


def preflight_checkout(cwd=None, base=None, title='', body='', repo=None, pr_number=None, policy_file=None,
                       no_policy=False, env=None, head=None, require_linked_issue=False) -> dict:
    """Preflight this checkout in one call (see src/local.js preflightCheckout); base may be a list of candidates."""
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    root = find_repo_root(cwd) or cwd
    r = collect_git_diff(cwd, base, env, MAX_DIFF_BYTES, not no_policy and policy_file is None, head=head)
    if 'error' in r:
        fail('git_failed', r['error'])
    policy = source = path = None
    if not no_policy:
        p = r['policy'] if policy_file is None else read_policy_file(root, policy_file)
        if 'error' in p:
            fail('policy_unreadable', '%s: %s' % (p['source'], READ_ERRORS[p['error']]))
        policy, source = p['text'], p['source']
        path = 'AGENTS.md' if policy_file is None else repo_path(root, policy_file)
    slug = None if repo is None else clean_repo(repo)
    if slug is None:
        try:
            d = detect_github_repo(root)
            slug = clean_repo(d) if d else None
        except GitBillsError:
            slug = None
    return evaluate_preflight(r['diff'], title, body, slug, pr_number, policy, source, r['roots'],
                              clean_origin(env.get('GITBILLS_ORIGIN')), True, path,
                              require_linked_issue=bool(require_linked_issue))


def read_stdin_bounded(max_bytes):
    data = sys.stdin.buffer.read(max_bytes + 1)
    return {'over': True} if len(data) > max_bytes else {'bytes': data}
