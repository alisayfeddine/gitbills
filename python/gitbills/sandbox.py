"""Zero-network Linux/WSL bubblewrap (bwrap --unshare-net) kernel sandbox runner (src/sandbox.js)."""
from __future__ import annotations

import os
import re
import subprocess
import sys

from .local import find_executable
from .text import display_text, fail, has_lone_surrogate, js_len, js_trim

SANDBOX_MODES = ('none', 'bwrap')
SANDBOX_CLI_MODES = ('none', 'bwrap', 'auto')

_SECRET_ENV_RE = re.compile(
    r'(?:TOKEN|SECRET(?:_KEY)?|ACCESS_KEY|PRIVATE_KEY|API_?KEY|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?)\Z',
    re.I | re.ASCII,
)
_ENV_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,127}\Z', re.ASCII)
_FORBIDDEN_RO_BINDS = frozenset({'/', '/etc', '/home', '/root', '/mnt', '/proc', '/sys', '/dev', '/var'})
_PROBE_CACHE: dict[str, bool] = {}


def _clean_str(s, maximum: int = 4096) -> bool:
    return isinstance(s, str) and 1 <= js_len(s) <= maximum and '\0' not in s and not has_lone_surrogate(s)


def _is_exec_file(path: str) -> bool:
    try:
        return os.path.isfile(path) and (sys.platform == 'win32' or os.access(path, os.X_OK))
    except OSError:
        return False


def find_bwrap_executable(env=None):
    if sys.platform != 'linux':
        return None
    e = os.environ if env is None else env
    has_explicit_path = isinstance(e, dict) and ('PATH' in e or 'Path' in e or 'path' in e)
    found = find_executable('bwrap', e, (), ('',))
    if found:
        return found
    if (env is None or not has_explicit_path) and _is_exec_file('/usr/bin/bwrap'):
        return '/usr/bin/bwrap'
    return None


def _host_system_mounts() -> list[str]:
    has_host_usr = False
    try:
        has_host_usr = os.path.isdir('/usr') and not os.path.islink('/usr')
    except OSError:
        has_host_usr = False
    if not has_host_usr:
        return ['--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib']
    args: list[str] = []
    for sys_path in ('/usr', '/bin', '/lib', '/lib64', '/sbin', '/opt', '/nix'):
        try:
            if os.path.islink(sys_path):
                target = os.readlink(sys_path)
                if _clean_str(target, 1024):
                    args.extend(['--symlink', target, sys_path])
            elif os.path.isdir(sys_path):
                args.extend(['--ro-bind', sys_path, sys_path])
        except OSError:
            pass
    for etc_path in ('/etc/alternatives', '/etc/ld.so.cache'):
        try:
            if os.path.exists(etc_path):
                args.extend(['--ro-bind', etc_path, etc_path])
        except OSError:
            pass
    return args


def has_bwrap_sandbox(env=None) -> bool:
    if sys.platform != 'linux':
        return False
    bwrap = find_bwrap_executable(env)
    if not bwrap:
        return False
    if bwrap in _PROBE_CACHE:
        return _PROBE_CACHE[bwrap]
    true_bin = '/usr/bin/true' if _is_exec_file('/usr/bin/true') else ('/bin/true' if _is_exec_file('/bin/true') else None)
    if not true_bin:
        _PROBE_CACHE[bwrap] = False
        return False
    try:
        res = subprocess.run(
            [bwrap, '--unshare-net', *_host_system_mounts(), '--proc', '/proc', '--dev', '/dev', '--', true_bin],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            shell=False,
            check=False,
        )
        ok = res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        ok = False
    _PROBE_CACHE[bwrap] = ok
    return ok


def validate_ro_binds(ro_binds=()) -> list[str]:
    if ro_binds is None:
        return []
    if not isinstance(ro_binds, (list, tuple)) or len(ro_binds) > 32:
        fail('invalid_field', 'roBinds must be an array of at most 32 directory paths.')
    seen: set[str] = set()
    out: list[str] = []
    for raw in ro_binds:
        if not _clean_str(raw, 4096) or js_trim(raw) == '':
            fail('invalid_field', 'each --ro-bind path must be a non-empty directory path.')
        abs_dir = os.path.abspath(raw)
        norm_posix = abs_dir.replace('\\', '/').rstrip('/') or '/'
        if norm_posix in _FORBIDDEN_RO_BINDS:
            fail('invalid_field', 'refusing broad system path %s in --ro-bind.' % display_text(raw, 80))
        if not os.path.isdir(abs_dir):
            fail('invalid_field', '--ro-bind %s is not an existing directory.' % display_text(raw, 120))
        if abs_dir not in seen:
            seen.add(abs_dir)
            out.append(abs_dir)
    return out


def resolve_sandbox_mode(sandbox='none', env=None) -> str:
    mode = 'none' if sandbox is None else sandbox
    if mode not in SANDBOX_CLI_MODES:
        fail('invalid_field', 'sandbox must be one of %s.' % ', '.join(SANDBOX_CLI_MODES))
    if mode == 'none':
        return 'none'
    if mode == 'auto':
        return 'bwrap' if has_bwrap_sandbox(env) else 'none'
    if not has_bwrap_sandbox(env):
        fail('sandbox_unavailable', 'bwrap --unshare-net kernel sandbox is not available on this host.')
    return 'bwrap'


def wrap_bwrap_command(argv, options=None, *, worktree_dir=None, chdir=None, ro_binds=(), extra_path_dirs=(),
                       env_vars=None, bwrap_path=None, env=None) -> list[str]:
    if isinstance(options, dict):
        worktree_dir = options.get('worktree_dir', options.get('worktreeDir', worktree_dir))
        chdir = options.get('chdir', chdir)
        ro_binds = options.get('ro_binds', options.get('roBinds', ro_binds))
        extra_path_dirs = options.get('extra_path_dirs', options.get('extraPathDirs', extra_path_dirs))
        env_vars = options.get('env_vars', options.get('envVars', env_vars))
        bwrap_path = options.get('bwrap_path', options.get('bwrapPath', bwrap_path))
        env = options.get('env', env)
    if not isinstance(argv, (list, tuple)) or not 1 <= len(argv) <= 64 or not all(_clean_str(a, 8192) for a in argv):
        fail('invalid_field', 'argv must be a non-empty array of strings.')
    if not _clean_str(worktree_dir, 4096) or not os.path.isdir(worktree_dir):
        fail('invalid_field', 'worktreeDir must be an existing directory.')
    abs_worktree = os.path.abspath(worktree_dir)
    if chdir is not None:
        if not _clean_str(chdir, 4096):
            fail('invalid_field', 'chdir must be a valid directory path.')
        abs_chdir = os.path.abspath(chdir)
    else:
        abs_chdir = abs_worktree
    if bwrap_path is not None:
        if not _clean_str(bwrap_path, 4096):
            fail('invalid_field', 'bwrapPath must be a non-empty path string.')
        exe = bwrap_path
    else:
        exe = find_bwrap_executable(env)
    if not exe:
        fail('sandbox_unavailable', 'bwrap executable was not found on PATH.')

    clean_ro = validate_ro_binds(ro_binds)
    if extra_path_dirs is None:
        extra_path_dirs = ()
    if (not isinstance(extra_path_dirs, (list, tuple))
            or len(extra_path_dirs) > 64
            or not all(_clean_str(d, 4096) and ':' not in d for d in extra_path_dirs)):
        fail('invalid_field', 'extraPathDirs must be an array of clean directory paths.')
    ev = {} if env_vars is None else env_vars
    if not isinstance(ev, dict):
        fail('invalid_field', 'envVars must be an object.')

    path_list: list[str] = []
    seen_path: set[str] = set()
    for p in [*extra_path_dirs, '/usr/local/bin', '/usr/bin', '/bin']:
        if p and p not in seen_path:
            seen_path.add(p)
            path_list.append(p)

    out: list[str] = [
        exe,
        '--unshare-net',
        '--unshare-pid',
        '--unshare-ipc',
        '--die-with-parent',
        *_host_system_mounts(),
        '--proc', '/proc',
        '--dev', '/dev',
        '--tmpfs', '/tmp',
        '--tmpfs', '/home',
    ]
    for d in clean_ro:
        out.extend(['--ro-bind', d, d])
    out.extend([
        '--bind', abs_worktree, abs_worktree,
        '--chdir', abs_chdir,
        '--clearenv',
        '--setenv', 'HOME', '/tmp',
        '--setenv', 'TMPDIR', '/tmp',
        '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
        '--setenv', 'NO_COLOR', '1',
        '--setenv', 'PATH', ':'.join(path_list),
    ])
    reserved = {'HOME', 'TMPDIR', 'PYTHONDONTWRITEBYTECODE', 'NO_COLOR', 'PATH'}
    for k in sorted(ev):
        val = ev[k]
        if val is None:
            continue
        if (not isinstance(k, str)
                or not _ENV_NAME_RE.match(k)
                or k in reserved
                or _SECRET_ENV_RE.search(k)
                or k.upper().startswith('GIT_')):
            fail('invalid_field', 'envVars key %s is not allowed inside bwrap.' % display_text(str(k), 40))
        str_val = str(val)
        if '\0' in str_val or has_lone_surrogate(str_val) or js_len(str_val) > 4096:
            fail('invalid_field', 'envVars value for %s is invalid.' % display_text(k, 40))
        out.extend(['--setenv', k, str_val])
    out.append('--')
    out.extend(list(argv))
    return out


findBwrapExecutable = find_bwrap_executable
hasBwrapSandbox = has_bwrap_sandbox
resolveSandboxMode = resolve_sandbox_mode
validateRoBinds = validate_ro_binds
wrapBwrapCommand = wrap_bwrap_command

__all__ = [
    'SANDBOX_CLI_MODES', 'SANDBOX_MODES',
    'findBwrapExecutable', 'find_bwrap_executable',
    'hasBwrapSandbox', 'has_bwrap_sandbox',
    'resolveSandboxMode', 'resolve_sandbox_mode',
    'validateRoBinds', 'validate_ro_binds',
    'wrapBwrapCommand', 'wrap_bwrap_command',
]
