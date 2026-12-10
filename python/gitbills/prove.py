"""gitbills prove (src/prove.js): fail before, pass after, in a temporary detached worktree.

The change is what HEAD commits since its merge base with the pull request's base (`base`, else upstream's, origin's
or the local main branch). Its changed paths split into test files (the ones named, else any path in a test, tests,
__tests__, spec, specs or mdtest folder, or named like a.test.js, a_test.go or test_a.py) and implementation files.

Stage A, fail-before: a detached worktree of the merge base under the system's temporary folder, with only the test
files as HEAD has them (deleted ones removed), runs the command; it must fail. Stage B, pass-after: the same worktree
reset to the base and HEAD merged into it without a commit (or reset to HEAD when the base is the merge base) runs it
again; it must pass. git itself writes every file, with literal pathspecs and hooks off, so a link or a submodule is
never followed by hand; the worktree is removed and pruned whatever happens, and the checkout is never touched.

The command is argv, run without a shell from an absolute PATH entry (a Windows .bat or .cmd shim goes through
cmd.exe /d /s /v:off /c with every argument quoted, and an argument cmd.exe would still expand is refused); the CLI's
--test runs one shell command. Variables named like credentials (ending, in any case, in TOKEN, SECRET, SECRET_KEY,
ACCESS_KEY, PRIVATE_KEY, API_KEY or APIKEY, PASSWORD, PASSWD, PASSPHRASE or CREDENTIALS, as gh-bills scrubs them)
never reach the command, and their values are redacted from its output; no GIT_* variable reaches git or the
command, which gets CI=1, GIT_TERMINAL_PROMPT=0 and NO_COLOR=1. Each run has a timeout (1 to 600 seconds) that kills
its process group (on Windows its process tree); on POSIX what is left of the group is killed once the command
exits. The last 64 KiB of its stdout and stderr (two pipes, read in arrival order) become an excerpt of at most 600
characters: no ANSI codes or controls, PEM private keys and the scanner's secret patterns as [REDACTED], other
non-ASCII as [U+XXXX].
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

from .local import AUTO_BASES, detect_github_repo, find_executable, find_repo_root, preflight_checkout, run_git
from .sandbox import resolve_sandbox_mode, validate_ro_binds, wrap_bwrap_command
from .scan import RULES
from .text import decode_utf8, display_text, fail, has_lone_surrogate, js_len, js_trim, md_code
from .version import UVX_COMMAND
from .vouch import clean_repo

PROOF_PROTOCOL = 'gitbills-proof/1'
_WIN = sys.platform == 'win32'
_A = re.ASCII
_TEST_DIR_RE = re.compile(r'(?:^|/)(?:tests?|__tests__|specs?|mdtest|testdata|benches)/', re.I | _A)
_TEST_NAME_RE = re.compile(r'[._-](?:tests?|specs?)\.[A-Za-z0-9]+\Z|^test_[^/]+\.[A-Za-z0-9]+\Z', re.I | _A)
_SECRET_RES = [re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)', _A)] + [
    re.compile(r['pattern'].replace('(?:^|[^', '(?<![', 1), _A | (re.I if 'i' in r['flags'] else 0))
    for r in RULES if r['rule'] == 'secret_leak']
_ANSI_RE = re.compile(r'\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])')
_SECRET_KEY_RE = re.compile(r'(?:TOKEN|SECRET(?:_KEY)?|ACCESS_KEY|PRIVATE_KEY|API_?KEY|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?)\Z', re.I | _A)
_BASE_RE = re.compile(r'^[A-Za-z0-9_@][A-Za-z0-9._/@{}~^+-]{0,254}\Z', _A)
_SHA_RE = re.compile(r'^[0-9a-f]{40,64}\Z', _A)
_CAP = 65_536


def classify_proof_files(paths, test_files=None):
    """{'test_files', 'impl_files'}: the named test files, else files in a test folder or named like a test."""
    def is_test(p):
        if test_files:
            return p in test_files
        return bool(_TEST_DIR_RE.search(p) or _TEST_NAME_RE.search(p.split('/')[-1]))
    return {'test_files': [p for p in paths if is_test(p)], 'impl_files': [p for p in paths if not is_test(p)]}


def _redact(text, values):
    """Each of `values` (8 characters or more, longest first), whole PEM private keys and every secret the scanner
    knows (the character before a match kept) as [REDACTED]."""
    for v in sorted((v for v in values if js_len(v) > 7), key=js_len, reverse=True):
        text = text.replace(v, '[REDACTED]')
    for r in _SECRET_RES:
        text = r.sub('[REDACTED]', text)
    return text


def _plain(s):
    """Plain ASCII: whitespace controls as spaces, other controls dropped, the rest of non-ASCII as [U+XXXX]."""
    s = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', re.sub(r'[\t-\r]', ' ', s))
    return re.sub(r'[^ -~]', lambda m: '[U+%04X]' % ord(m.group()), s).strip(' ')


def _sys32(env, exe):
    return os.path.join(env.get('SystemRoot') or env.get('SYSTEMROOT') or 'C:\\Windows', 'System32', exe)


def _kill(p, env):
    """The process group (on Windows the process tree) of `p`, killed; nothing when it is gone."""
    try:
        if _WIN:
            subprocess.run([_sys32(env, 'taskkill.exe'), '/T', '/F', '/PID', str(p.pid)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except OSError:
        pass


def _run_stage(launch, cwd, env, timeout, secrets):
    """One run: {'exit_code', 'timed_out', 'duration_ms', 'excerpt'}. stdout and stderr are two pipes, as in Node (so the
    command sees the same thing under both), read by two threads into one buffer in arrival order that keeps the last
    64 KiB; a pipe still held open at the timeout counts as a timeout, as in Node."""
    t0 = time.monotonic()
    buf = bytearray()
    lock = threading.Lock()
    timed_out = False
    p = None
    try:
        p = subprocess.Popen(launch[0], executable=launch[1], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=not _WIN, shell=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    if p is not None:
        def pump(fd):
            while True:
                try:
                    b = os.read(fd, 65_536)
                except OSError:
                    return
                if not b:
                    return
                with lock:
                    buf.extend(b)
                    del buf[:-_CAP]

        threads = [threading.Thread(target=pump, args=(s.fileno(),), daemon=True) for s in (p.stdout, p.stderr)]
        for th in threads:
            th.start()

        def drained(seconds):
            end = time.monotonic() + seconds
            for th in threads:
                th.join(max(0.0, end - time.monotonic()))
            return not any(th.is_alive() for th in threads)

        try:
            try:
                p.wait(timeout)
                if not _WIN:
                    _kill(p, env)
                timed_out = not drained(t0 + timeout - time.monotonic())
            except subprocess.TimeoutExpired:
                timed_out = True
            if timed_out:
                _kill(p, env)
                p.wait()
                drained(1)
        except KeyboardInterrupt:
            _kill(p, env)
            p.wait()
            fail('interrupted', 'Interrupted: the test command was stopped.')
        if not any(th.is_alive() for th in threads):
            p.stdout.close()
            p.stderr.close()
        rc = p.returncode
        code = rc if rc >= 0 else 128 - rc
    else:
        code = 127
    text = '\n'.join(x for x in (_plain(line) for line in re.split(r'\r\n|\r|\n', _redact(_ANSI_RE.sub('', decode_utf8(bytes(buf))),
                                                                                          secrets))) if x)
    return {'exit_code': None if timed_out else code, 'timed_out': timed_out, 'duration_ms': round((time.monotonic() - t0) * 1000),
            'excerpt': '...' + text[-597:] if len(text) > 600 else text}


def _rm_tree(path):
    """Remove a folder; read-only files are made writable, and a locked folder (Windows) is retried a few times."""
    def writable(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    kw = {'onexc': writable} if sys.version_info >= (3, 12) else {'onerror': writable}
    for i in range(4):
        if not os.path.lexists(path):
            return
        shutil.rmtree(path, **kw)
        time.sleep(0.1 * i)


def prove_checkout(cwd=None, base=None, command=None, shell_command=None, test_files=None, timeout=120, repo=None, env=None,
                   head=None, always_run_pass_after=False, sandbox='none', ro_binds=()) -> dict:
    """Prove the change committed from the merge base with `base` to `head` (default HEAD): gitbills-proof/1 (see src/prove.js)."""
    cwd = cwd or os.getcwd()
    env = os.environ if env is None else env
    head_option = head

    def bad(message):
        fail('invalid_field', message)

    def ok(s, n):
        return isinstance(s, str) and js_trim(s) != '' and js_len(s) <= n and '\0' not in s and not has_lone_surrogate(s)

    if shell_command is None:
        if not (isinstance(command, (list, tuple)) and 1 <= len(command) <= 32 and all(ok(a, 512) for a in command)):
            bad('command must be 1 to 32 strings of 1 to 512 characters: the program, then its arguments.')
    elif command is not None or not ok(shell_command, 8192):
        bad('command must be 1 to 32 strings of 1 to 512 characters: the program, then its arguments.')
    if not (isinstance(timeout, int) and not isinstance(timeout, bool) and 1 <= timeout <= 600):
        bad('timeout must be 1 to 600 seconds.')
    if test_files is not None and not (isinstance(test_files, (list, tuple)) and len(test_files) <= 64 and all(ok(p, 4096) for p in test_files)):
        bad('test_files must be at most 64 paths.')
    bases = [*AUTO_BASES, 'main'] if base is None else [base]
    if not all(isinstance(b, str) and _BASE_RE.match(b) and '..' not in b for b in bases):
        bad('base must name one git revision.')
    if head_option is not None and not (isinstance(head_option, str) and _BASE_RE.match(head_option) and '..' not in head_option):
        bad('head must name one git revision.')
    named = None if test_files is None else [re.sub(r'^(?:\./)+', '', p.replace('\\', '/')) for p in test_files]
    root = find_repo_root(cwd) or cwd
    slug = None if repo is None else clean_repo(repo)
    if slug is None:
        try:
            slug = clean_repo(detect_github_repo(root))
        except Exception:  # no origin on github.com: no repository
            slug = None
    clean, secrets = {}, []
    for k, v in env.items():
        if _SECRET_KEY_RE.search(k):
            secrets.append(str(v))
        elif not re.match(r'GIT_', k, re.I | _A):
            clean[k] = v
    shown = display_text(_plain(_redact(shell_command if shell_command is not None else ' '.join(command), secrets)), 500)
    clean_ro_binds = validate_ro_binds(ro_binds)
    resolved_sandbox = resolve_sandbox_mode(sandbox, clean)
    sandbox_mode = 'bwrap-no-net' if resolved_sandbox == 'bwrap' else 'worktree'

    git = find_executable('git', clean, (cwd, root, os.getcwd())) or fail('git_failed', 'git was not found on PATH (outside this checkout).')

    def g(args, pre=(), extra=None, where=None):
        return run_git(git, args, where or root, clean, 4_194_304, pre, extra)

    def sha(args):
        r = g(args)
        s = decode_utf8(r['bytes']).strip() if r['ok'] else ''
        return s if _SHA_RE.match(s) else None

    def rev(ref):
        return sha(['rev-parse', '--verify', '--quiet', '--end-of-options', ref + '^{commit}'])

    if head_option is None:
        head = rev('HEAD') or fail('git_failed', 'No commit here: run this in a git checkout.')
    else:
        head = rev(head_option) or fail('git_failed', '%s is not a commit here: fetch it.' % head_option)
    if base is None and head_option is not None:
        base_ref = None
        for b in bases:
            c = rev(b)
            if c and sha(['merge-base', c, head]) != head:
                base_ref = b
                break
        if base_ref is None:
            base_ref = ('%s~1' % head) if rev('%s~1' % head) else next((b for b in bases if rev(b)), None)
        if base_ref is None:
            fail('git_failed', 'No upstream, origin, main or parent commit: pass a base.')
    else:
        base_ref = next((b for b in bases if rev(b)), None) or fail(
            'git_failed', 'No upstream, origin or main branch: pass a base.' if base is None else '%s is not a commit here: fetch it.' % base)
    base_sha = rev(base_ref)
    mb = sha(['merge-base', base_sha, head]) or fail('git_failed', 'HEAD and %s share no commit.' % base_ref)
    d = g(['diff', '--raw', '-z', '--no-renames', mb, head, '--'])
    if not d['ok']:
        fail('git_failed', 'git diff failed.')
    deleted, f = {}, decode_utf8(d['bytes']).split('\0')
    for i in range(0, len(f) - 1, 2):
        deleted[f[i + 1]] = f[i].endswith(' D')
    for p in named or []:
        if p not in deleted:
            bad('%s is not a file this change touches.' % display_text(p, 200))
    parts = classify_proof_files(list(deleted), named)
    tests, impl = parts['test_files'], parts['impl_files']

    def md_files(a):
        return ', '.join(md_code(_plain(p), 120) for p in a[:8]) + (', `+%d more`' % (len(a) - 8) if len(a) > 8 else '')

    def max_ticks(s):
        return max((len(m.group(0)) for m in re.finditer(r'`+', s)), default=0)

    def code_span(s):
        t = '`' * (max_ticks(s) + 1)
        pad = ' ' if s.startswith('`') or s.endswith('`') else ''
        return '%s%s%s%s%s' % (t, pad, s, pad, t)

    def sec(ms):
        t = ((0 if ms is None else ms) + 50) // 100
        return '%d.%ds' % (t // 10, t % 10)

    def tail(s):
        return [x for x in s['excerpt'].split('\n') if x][-3:] if s and s.get('excerpt') else []

    def proof(verdict, pr=None, fb=None, pa=None):
        def st(s):
            return 'not run' if not s else 'timeout' if s['timed_out'] else 'exit %d' % s['exit_code']
        pf = None if pr is None else {'verdict': pr['verdict'], 'risk_grade': pr['risk_grade'], 'signal_count': pr['signal_count'],
                                      'slop_score': pr['slop_score']}
        security = '`not run`' if pf is None else '`%s` (%d signal%s)' % (pf['risk_grade'], pf['signal_count'], '' if pf['signal_count'] == 1 else 's')
        head_line = ('**GitBills Execution Proof (`%s`):** `%s` at commit `%s` on base `%s` | Fail-before `%s` -> '
                     'Pass-after `%s` | Security %s' % (PROOF_PROTOCOL, verdict.upper(), head[:12], base_sha[:12], st(fb),
                                                        st(pa), security))
        if verdict == 'proven':
            repro = '%s prove --base %s %s' % (
                UVX_COMMAND, base_ref,
                ('--test %s' % json.dumps(shown)) if shell_command is not None else ('-- %s' % shown))
            fb_tail, pa_tail = tail(fb), tail(pa)
            excerpt_lines = ([('# fail-before (%s, %s)' % (st(fb), sec(fb['duration_ms']))), *fb_tail] if fb_tail else []) + (
                [('# pass-after (%s, %s)' % (st(pa), sec(pa['duration_ms']))), *pa_tail] if pa_tail else [])
            fence = '`' * max(3, max_ticks('\n'.join(excerpt_lines)) + 1)
            details = [
                '<details><summary>Execution details &amp; reproduction (%s)</summary>' % PROOF_PROTOCOL,
                '',
                '- Test files (`%d`): %s' % (len(tests), md_files(tests)),
                '- Implementation files (`%d`): %s' % (len(impl), md_files(impl)),
                '- Reproduce: %s' % code_span(repro),
                *(['- Queue & receipt: https://gitbills.com/%s' % slug] if slug else []),
                *(['', fence + 'text', *excerpt_lines, fence] if excerpt_lines else []),
                '',
                '</details>',
            ]
            receipt = head_line + '\n' + '\n'.join(details)
        else:
            receipt = head_line
        return {'protocol': PROOF_PROTOCOL, 'verdict': verdict,
                'exit_code': 0 if verdict == 'proven' else 2 if re.match(r'empty|no_', verdict) else 1, 'base_ref': base_ref,
                'base_sha': base_sha, 'merge_base_sha': mb, 'head_sha': head, 'diff_sha256': None if pr is None else pr['diff_sha256'],
                'repo': slug, 'test_command': shown, 'test_files': tests, 'impl_files': impl, 'fail_before': fb, 'pass_after': pa,
                'preflight': pf, 'sandbox_mode': sandbox_mode,
                'markdown_receipt': receipt}

    if not deleted:
        return proof('empty_diff')
    if not tests:
        return proof('no_test_changes')
    if not impl:
        return proof('no_impl_changes')
    pr = preflight_checkout(cwd, base_sha, repo=slug, env=clean, head=None if head_option is None else head)
    if not pr['ok']:
        return proof('blocked_preflight', pr)

    tmp = tempfile.mkdtemp(prefix='gitbills-prove-')
    run_dir = os.path.normpath(os.path.join(tmp, os.path.relpath(os.path.abspath(cwd), os.path.abspath(root))))

    def wt(args, pre=()):
        return g(args, pre, {'GIT_LITERAL_PATHSPECS': '1'}, tmp)['ok']

    def must(*args):
        if not wt(list(args)):
            fail('git_failed', 'git %s failed in the temporary worktree.' % args[0])

    cmd = _sys32(clean, 'cmd.exe')

    def run(launch):
        os.makedirs(run_dir, exist_ok=True)
        return _run_stage(launch, run_dir, dict(clean, CI='1', GIT_TERMINAL_PROMPT='0', NO_COLOR='1'), timeout, secrets)

    try:
        extra_path_dirs = []
        for rb in clean_ro_binds:
            bin_sub = os.path.join(rb, 'bin')
            if os.path.isdir(bin_sub):
                extra_path_dirs.append(bin_sub)
            extra_path_dirs.append(rb)
        search_env = (dict(clean, PATH=os.pathsep.join([*extra_path_dirs, *(
            [clean.get('PATH') or clean.get('Path')] if (clean.get('PATH') or clean.get('Path')) else [])]))
                      if extra_path_dirs else clean)
        if resolved_sandbox == 'bwrap':
            if shell_command is not None:
                inner_argv = ['/bin/sh', '-c', shell_command]
            else:
                name, args = command[0], list(command[1:])
                file = (os.path.abspath(os.path.join(run_dir, name)) if re.search(r'[\\/]', name)
                        else find_executable(name, search_env, (), ('',))
                        or fail('usage', '%s was not found on PATH.' % display_text(name, 60)))
                inner_argv = [file, *args]
            wrapped = wrap_bwrap_command(
                inner_argv,
                worktree_dir=tmp,
                chdir=run_dir,
                ro_binds=clean_ro_binds,
                extra_path_dirs=extra_path_dirs,
                env_vars={'CI': '1'},
                env=clean,
            )
            launch = (wrapped, None)
        elif shell_command is not None:
            launch = ('%s /d /s /c "%s"' % (cmd, shell_command), cmd) if _WIN else (['/bin/sh', '-c', shell_command], None)
        else:
            name, args = command[0], list(command[1:])
            exts = ('.com', '.exe', '.bat', '.cmd') if _WIN and not re.search(r'\.(?:com|exe|bat|cmd)\Z', name, re.I) else ('',)
            file = (os.path.abspath(os.path.join(run_dir, name)) if re.search(r'[\\/]', name)
                    else find_executable(name, search_env, (), exts) or fail('usage', '%s was not found on PATH.' % display_text(name, 60)))
            if not _WIN or not re.search(r'\.(?:bat|cmd)\Z', file, re.I):
                launch = ([file, *args], None)
            elif any(re.search(r'["%!\r\n]', a) for a in [file, *args]):
                bad('A .bat or .cmd program cannot take ", %, ! or a line break.')
            else:
                quoted = ' '.join('"%s"' % re.sub(r'\\+\Z', lambda m: m.group() * 2, a) for a in [file, *args])
                launch = ('%s /d /s /v:off /c "%s"' % (cmd, quoted), cmd)
        if not g(['worktree', 'add', '--detach', tmp, mb])['ok']:
            fail('git_failed', 'git worktree add failed.')
        gone, kept = [p for p in tests if deleted[p]], [p for p in tests if not deleted[p]]
        if gone:
            must('rm', '-q', '-f', '--', *gone)
        if kept:
            must('checkout', head, '--', *kept)
        fb = run(launch)
        if (fb['timed_out'] or fb['exit_code'] == 0) and not always_run_pass_after:
            return proof('timeout_before' if fb['timed_out'] else 'tautological_test', pr, fb)
        must('reset', '-q', '--hard', head if mb == base_sha else base_sha)
        must('clean', '-fdq')
        if mb != base_sha and not wt(['merge', '-q', '--no-commit', '--no-ff', head],
                                     ('-c', 'user.name=gitbills', '-c', 'user.email=gitbills@localhost', '-c', 'rerere.enabled=false')):
            wt(['merge', '--abort'])
            return proof('timeout_before' if fb['timed_out'] else 'tautological_test' if fb['exit_code'] == 0 else 'merge_conflict', pr, fb)
        pa = run(launch)
        if fb['timed_out']:
            return proof('timeout_before', pr, fb, pa)
        if fb['exit_code'] == 0:
            return proof('tautological_test', pr, fb, pa)
        return proof('timeout_after' if pa['timed_out'] else 'proven' if pa['exit_code'] == 0 else 'fix_failed', pr, fb, pa)
    finally:
        g(['worktree', 'remove', '--force', tmp])
        _rm_tree(tmp)
        g(['worktree', 'prune'])


def prove_pull_request(opts=None, **kwargs) -> dict:
    merged = {}
    if isinstance(opts, dict):
        merged.update(opts)
    merged.update(kwargs)
    cwd = merged.get('cwd') or merged.get('repo_dir') or merged.get('repoDir') or os.getcwd()
    shell_cmd = merged.get('shell_command')
    if shell_cmd is None:
        shell_cmd = merged.get('shellCommand')
    if shell_cmd is None:
        shell_cmd = merged.get('test_cmd')
    if shell_cmd is None:
        shell_cmd = merged.get('testCmd')
    test_files = merged.get('test_files') if 'test_files' in merged else merged.get('testFiles')
    always_pa = bool(merged.get('always_run_pass_after') or merged.get('alwaysRunPassAfter'))
    ro_binds = merged.get('ro_binds') if 'ro_binds' in merged else (merged.get('roBinds') or ())
    return prove_checkout(
        cwd=cwd,
        base=merged.get('base'),
        command=merged.get('command'),
        shell_command=shell_cmd,
        test_files=test_files,
        timeout=120 if merged.get('timeout') is None else merged['timeout'],
        repo=merged.get('repo'),
        env=merged.get('env'),
        head=merged.get('head'),
        always_run_pass_after=always_pa,
        sandbox='none' if merged.get('sandbox') is None else merged['sandbox'],
        ro_binds=ro_binds,
    )


def format_proof_terminal(r) -> str:
    """A proof as terminal lines (src/prove.js formatProofTerminal)."""
    def listed(a):
        return (', '.join(display_text(p, 120) for p in a[:8]) + (' +%d' % (len(a) - 8) if len(a) > 8 else '')) or 'none'
    lines = [r['markdown_receipt'].split('\n', 1)[0].replace('**', '').replace('`', ''), '  Test files: ' + listed(r['test_files']),
             '  Implementation files: ' + listed(r['impl_files'])]
    for name, s in (('Fail-before', r['fail_before']), ('Pass-after', r['pass_after'])):
        if s:
            lines.append('  %s:' % name)
            lines += ['    | ' + line for line in s['excerpt'].split('\n')]
    return '\n'.join(lines)


__all__ = ['PROOF_PROTOCOL', 'classify_proof_files', 'format_proof_terminal', 'prove_checkout', 'prove_pull_request']
