"""Git hook installer, uninstaller and status (src/hook.js)."""
from __future__ import annotations

import errno
import os
import re
import stat
import subprocess
import sys

from .local import GIT_ENV, _is_link, _local_target, find_executable, find_repo_root, safe_read_file
from .text import decode_utf8, display_text, fail
from .version import NPX_COMMAND, UVX_COMMAND

HOOK_PROTOCOL = 'gitbills-hook/1'
HOOK_MARKER = '# gitbills-managed-hook/1'
HOOK_TYPES = ('pre-push', 'pre-commit')
_MARKER_RE = re.compile(r'(?:^|\r?\n)# gitbills-managed-hook/1(?:\r?\n|\Z)', re.ASCII)
_HOOK_GIT_PRE = ('-c', 'core.fsmonitor=false', '-c', 'diff.autoRefreshIndex=false')
_WIN = sys.platform == 'win32'


def _clean_hook_type(hook):
    if hook is None:
        return 'pre-push'
    if isinstance(hook, str) and hook in HOOK_TYPES:
        return hook
    fail('invalid_options', '--hook must be pre-push or pre-commit')


def render_hook_script(hook: str = 'pre-push') -> str:
    """The POSIX shell hook script (# gitbills-managed-hook/1) for pre-push or pre-commit."""
    kind = _clean_hook_type(hook)
    binary = 'gitbills'
    bypass = 'git commit --no-verify' if kind == 'pre-commit' else 'git push --no-verify'
    return '\n'.join([
        '#!/bin/sh',
        HOOK_MARKER,
        'if command -v %s >/dev/null 2>&1; then' % binary,
        '  out=$(%s preflight </dev/null 2>&1)' % binary,
        '  rc=$?',
        'elif command -v uvx >/dev/null 2>&1; then',
        '  out=$(%s preflight </dev/null 2>&1)' % UVX_COMMAND,
        '  rc=$?',
        'elif command -v npx >/dev/null 2>&1; then',
        '  out=$(%s preflight </dev/null 2>&1)' % NPX_COMMAND,
        '  rc=$?',
        'else',
        '  exit 0',
        'fi',
        'if [ "$rc" -eq 0 ]; then',
        '  printf \'%s\\n\' "$out"',
        '  exit 0',
        'fi',
        'if [ "$rc" -eq 1 ]; then',
        '  printf \'%s\\n\' "$out" >&2',
        '  echo "gitbills hook: blocked by preflight (bypass: %s)" >&2' % bypass,
        '  exit 1',
        'fi',
        'exit 0',
        '',
    ])


def _refuse_if_link(path, label):
    try:
        st = os.lstat(path)
    except OSError as e:
        if e.errno == errno.ENOENT:
            return None
        fail('git_failed', '%s cannot be inspected' % label)
    if _is_link(st):
        fail('git_failed', '%s is a symbolic link or junction (refused)' % label)
    return st


def _check_no_link_between(top, target, label):
    if not top:
        return
    a, b = (top.lower(), target.lower()) if _WIN else (top, target)
    try:
        rel_check = os.path.relpath(b, a)
    except ValueError:
        return
    if not rel_check or rel_check in ('.', '..') or rel_check.startswith('..' + os.sep) or os.path.isabs(rel_check):
        return
    cur = top
    for seg in os.path.relpath(target, top).split(os.sep):
        if not seg or seg == '.':
            continue
        cur = os.path.join(cur, seg)
        _refuse_if_link(cur, label)


def resolve_hooks_dir(cwd=None, env=None) -> dict:
    """Resolve the git hooks directory via `git rev-parse --git-path hooks` without running hooks, refusing symlinks/junctions."""
    raw_cwd = os.getcwd() if cwd is None else cwd
    work_dir = os.path.abspath(raw_cwd)
    if not os.path.isdir(work_dir):
        fail('invalid_options', '%s is not a folder' % display_text(str(raw_cwd), 200))
    env = os.environ if env is None else env
    root = find_repo_root(work_dir)
    if root:
        _refuse_if_link(os.path.join(root, '.git'), '.git')
    git = find_executable('git', env, (work_dir, root or work_dir, os.getcwd()))
    if not git:
        fail('git_failed', 'git was not found on PATH (outside this checkout)')
    full_env = dict(env)
    full_env.update(GIT_ENV)
    try:
        p = subprocess.run([git, *_HOOK_GIT_PRE, 'rev-parse', '--git-dir', '--git-common-dir', '--git-path', 'hooks'],
                           cwd=work_dir, env=full_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=30, shell=False, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        fail('git_failed', 'not a git repository (or git rev-parse failed)')
    if p.returncode != 0 or len(p.stdout) > 65_536:
        fail('git_failed', 'not a git repository (or git rev-parse failed)')
    raw = decode_utf8(p.stdout).replace('\r\n', '\n')
    if raw.endswith('\n'):
        raw = raw[:-1]
    lines = raw.split('\n') if raw else []
    if len(lines) != 3 or any(not _local_target(line.strip()) for line in lines):
        fail('git_failed', 'could not resolve local git hooks directory')
    git_dir = os.path.abspath(os.path.join(work_dir, lines[0].strip()))
    common_dir = os.path.abspath(os.path.join(work_dir, lines[1].strip()))
    hooks_dir = os.path.abspath(os.path.join(work_dir, lines[2].strip()))
    if not _local_target(git_dir) or not _local_target(common_dir) or not _local_target(hooks_dir):
        fail('git_failed', 'refusing non-local git hooks directory')
    _refuse_if_link(git_dir, 'git directory')
    _refuse_if_link(common_dir, 'git common directory')
    _check_no_link_between(root, hooks_dir, 'git hooks directory')
    _check_no_link_between(common_dir, hooks_dir, 'git hooks directory')
    parent_st = _refuse_if_link(os.path.dirname(hooks_dir), 'git hooks parent directory')
    if parent_st is not None and not stat.S_ISDIR(parent_st.st_mode):
        fail('git_failed', 'git hooks parent path is not a directory')
    hooks_st = _refuse_if_link(hooks_dir, 'git hooks directory')
    if hooks_st is not None and not stat.S_ISDIR(hooks_st.st_mode):
        fail('git_failed', 'git hooks path is not a directory')
    return {'hooks_dir': hooks_dir, 'exists': hooks_st is not None}


def _inspect_hook_file(hooks_dir, hook):
    hook_path = os.path.join(hooks_dir, hook)
    st = _refuse_if_link(hook_path, '%s hook' % hook)
    if st is None:
        return hook_path, 'not_installed'
    if not stat.S_ISREG(st.st_mode):
        fail('git_failed', '%s hook path is not a regular file' % hook)
    r = safe_read_file(hook_path, 65_536)
    if r.get('error') == 'too_large':
        return hook_path, 'unmanaged_hook'
    if 'error' in r:
        fail('git_failed', '%s hook cannot be read safely' % hook)
    text = decode_utf8(r['bytes'])
    return hook_path, ('installed' if _MARKER_RE.search(text) else 'unmanaged_hook')


def hook_status(cwd=None, hook: str = 'pre-push', env=None) -> dict:
    kind = _clean_hook_type(hook)
    info = resolve_hooks_dir(cwd, env)
    if not info['exists']:
        return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': os.path.join(info['hooks_dir'], kind), 'status': 'not_installed'}
    hook_path, state = _inspect_hook_file(info['hooks_dir'], kind)
    return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': state}


def install_hook(cwd=None, hook: str = 'pre-push', force: bool = False, env=None) -> dict:
    kind = _clean_hook_type(hook)
    info = resolve_hooks_dir(cwd, env)
    hooks_dir = info['hooks_dir']
    if not info['exists']:
        parent_st = _refuse_if_link(os.path.dirname(hooks_dir), 'git hooks parent directory')
        if parent_st is None or not stat.S_ISDIR(parent_st.st_mode):
            fail('git_failed', 'git hooks parent directory does not exist')
        os.mkdir(hooks_dir, 0o755)
    dir_st = _refuse_if_link(hooks_dir, 'git hooks directory')
    if dir_st is None or not stat.S_ISDIR(dir_st.st_mode):
        fail('git_failed', 'git hooks path is not a directory')
    hook_path, state = _inspect_hook_file(hooks_dir, kind)
    if state == 'unmanaged_hook' and not force:
        return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': 'unmanaged_hook'}
    script = render_hook_script(kind).encode('utf-8')
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(hook_path, flags, 0o755)
    except OSError:
        fail('git_failed', 'could not write %s hook' % kind)
    try:
        now = os.fstat(fd)
        if not stat.S_ISREG(now.st_mode):
            fail('git_failed', '%s hook path is not a regular file' % kind)
        os.write(fd, script)
    finally:
        os.close(fd)
    try:
        os.chmod(hook_path, 0o755)
    except OSError:
        pass
    return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': 'installed'}


def uninstall_hook(cwd=None, hook: str = 'pre-push', env=None) -> dict:
    kind = _clean_hook_type(hook)
    info = resolve_hooks_dir(cwd, env)
    hooks_dir = info['hooks_dir']
    hook_path = os.path.join(hooks_dir, kind)
    if not info['exists']:
        return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': 'not_installed'}
    _, state = _inspect_hook_file(hooks_dir, kind)
    if state == 'not_installed':
        return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': 'not_installed'}
    if state == 'unmanaged_hook':
        return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': 'unmanaged_hook'}
    st = _refuse_if_link(hook_path, '%s hook' % kind)
    if st is None or not stat.S_ISREG(st.st_mode):
        fail('git_failed', '%s hook path is not a regular file' % kind)
    os.unlink(hook_path)
    return {'protocol': HOOK_PROTOCOL, 'hook': kind, 'path': hook_path, 'status': 'removed'}


def format_hook_terminal(report: dict, action: str = 'status') -> str:
    p = display_text(report['path'], 300)
    if report['status'] == 'unmanaged_hook':
        if action == 'install':
            return 'gitbills hook: unmanaged %s hook already exists at %s (pass --force to replace it)' % (report['hook'], p)
        if action == 'uninstall':
            return 'gitbills hook: unmanaged %s hook at %s was not removed' % (report['hook'], p)
        return 'gitbills hook: %s is unmanaged_hook (%s)' % (report['hook'], p)
    return 'gitbills hook: %s is %s (%s)' % (report['hook'], report['status'], p)
