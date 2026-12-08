import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import vectors  # noqa: F401  (puts python/ on sys.path)
from gitbills import HOOK_MARKER, POLICY_BLOCK, render_hook_script
from gitbills.cli import main
from gitbills.local import find_executable

SHA = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
WIN = sys.platform == 'win32'


def file_diff(path, lines):
    return '\n'.join(['diff --git a/%s b/%s' % (path, path), 'new file mode 100644', '--- /dev/null', '+++ b/%s' % path,
                      '@@ -0,0 +1,%d @@' % len(lines)] + ['+' + line for line in lines]) + '\n'


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode('utf-8')

    def read(self, n=-1):
        return self._body if n < 0 else self._body[:n]

    def getcode(self):
        return self.status

    def close(self):
        pass


class FakeOpener:
    def __init__(self, route):
        self.route, self.calls = route, []

    def open(self, req, timeout=None):
        self.calls.append((req.get_method(), req.full_url, {k.lower(): v for k, v in req.header_items()}, req.data))
        return self.route(req)


def standing_opener(route, merged=7, closed=3, recent=2):
    """GitHub's search (the three queries standing makes) in front of `route` (gitbills.com's passport, and the rest)."""
    items = [{'repository_url': 'https://api.github.com/repos/Nodejs/Node'}, {'repository_url': 'https://api.github.com/repos/nodejs/node'},
             {'repository_url': 'https://api.github.com/repos/python/cpython'}, {'repository_url': 'https://evil.example/repos/a b/c'}, {}, None, 'x']

    def answer(req):
        if '/search/issues?' not in req.full_url:
            return route(req)
        q = req.full_url
        n = merged if 'is%3Amerged' in q else closed if 'is%3Aunmerged' in q else recent
        return FakeResponse(200, {'total_count': n, 'incomplete_results': False, 'items': items if 'is%3Amerged' in q else []})
    return FakeOpener(answer)


def run(argv, cwd=None, env=None, stdin='', opener=None, run_impl=None):
    out, err = [], []
    base_env = {'PATH': os.environ.get('PATH', ''), 'SYSTEMROOT': os.environ.get('SYSTEMROOT', '')}
    base_env.update(env or {})
    code = main(argv, out=out.append, err=err.append, env=base_env, cwd=cwd or os.getcwd(),
                read_stdin=lambda n: {'bytes': stdin.encode('utf-8')}, opener=opener or FakeOpener(lambda r: FakeResponse(404, {})),
                run=run_impl or (lambda *a, **k: {'ok': False, 'stdout': ''}))
    return code, '\n'.join(out), '\n'.join(err)


def write(path, text):
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='gitbills-')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def test_help_version_unknown(self):
        self.assertEqual(run(['--version'])[1], '0.3.3')
        code, out, _ = run([])
        self.assertEqual(code, 0)
        for c in ('preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing', 'prove', 'hook'):
            self.assertIn('gitbills ' + c, out)
            self.assertEqual(run([c, '--help'])[0], 0)
        self.assertEqual(run(['frobnicate'])[0], 2)

    def test_preflight_views_and_exit_codes(self):
        write(self.path('clean.diff'), file_diff('README.md', ['Hello.']))
        write(self.path('bad.diff'), file_diff('src/x.js', ['const v = eval(input);']))
        code, out, err = run(['preflight', '--diff', 'clean.diff', '--title', 'docs: hello', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r'^GitBills preflight: ready \(gitbills-preflight/1, [0-9.]+ ms, nothing sent\)')
        code, out, _ = run(['preflight', '--diff', 'bad.diff', '--json', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)['verdict'], 'blocked_security')
        code, out, _ = run(['preflight', '--diff', 'clean.diff', '--markdown', '--repo', 'Octo/Repo', '--pr', '5', '--no-policy'], cwd=self.dir)
        self.assertEqual(len(out.split('\n')), 2)
        self.assertTrue(out.endswith('(https://gitbills.com/octo/repo/pull/5)'))
        code, out, _ = run(['preflight', '--diff', '-', '--json', '--no-policy'], stdin=file_diff('src/a.js', ['export const a = 1;']))
        self.assertEqual(json.loads(out)['files_changed'], 1)

    def test_usage_errors(self):
        for argv in (['--diff', 'a', '--base', 'main'], ['--pr', 'abc', '--diff', 'x'], ['--diff', 'missing.diff'],
                     ['--bogus'], ['--json', '--markdown'], ['--diff'], ['extra']):
            self.assertEqual(run(['preflight'] + argv, cwd=self.dir)[0], 2, argv)

    def test_root_agents_md_policy(self):
        os.mkdir(self.path('.git'))
        os.mkdir(self.path('sub'))
        write(self.path('AGENTS.md'), '# Agents\n\n## Pull requests from agents\n- Tests: required\n')
        write(self.path('d.diff'), file_diff('src/a.js', ['export const a = 1;']))
        code, out, _ = run(['preflight', '--diff', '../d.diff', '--json'], cwd=self.path('sub'))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)['policy']['violations'], ['tests_required'])
        self.assertEqual(run(['preflight', '--diff', 'd.diff', '--no-policy'], cwd=self.dir)[0], 0)

    def _link_dir(self, target, link):
        if WIN:
            import _winapi
            _winapi.CreateJunction(target, link)
        else:
            os.symlink(target, link)

    def test_links_and_junctions_are_refused(self):
        os.mkdir(self.path('.git'))
        os.mkdir(self.path('elsewhere'))
        write(self.path('real.diff'), file_diff('a.txt', ['x']))
        self._link_dir(self.path('elsewhere'), self.path('AGENTS.md'))
        self._link_dir(self.path('elsewhere'), self.path('d.diff'))
        code, _, err = run(['preflight', '--diff', 'real.diff'], cwd=self.dir)
        self.assertEqual(code, 2)
        self.assertIn('AGENTS.md: a symbolic link or junction is not followed', err)
        code, _, err = run(['preflight', '--diff', 'd.diff', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 2)
        self.assertIn('junction', err)

    def test_policy_init_write_and_read(self):
        os.mkdir(self.path('.git'))
        self.assertEqual(run(['policy', '--init'], cwd=self.dir)[1], POLICY_BLOCK)
        self.assertEqual(run(['policy'], cwd=self.dir)[0], 1)
        write(self.path('AGENTS.md'), '# Agent notes\n')
        self.assertEqual(run(['policy', '--init', '--write'], cwd=self.dir)[0], 0)
        with open(self.path('AGENTS.md'), encoding='utf-8', newline='') as f:
            self.assertEqual(f.read(), '# Agent notes\n\n' + POLICY_BLOCK + '\n')
        code, _, err = run(['policy', '--init', '--write'], cwd=self.dir)
        self.assertEqual(code, 1)
        self.assertIn('already has', err)
        code, out, _ = run(['policy', '--json'], cwd=self.dir)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['rules']['max_lines_changed'], 800)

    def test_remote_policy_falls_back_to_github(self):
        import base64

        def route(req):
            if req.full_url.startswith('https://gitbills.com/'):
                return FakeResponse(404, {})
            return FakeResponse(200, {'type': 'file', 'encoding': 'base64', 'content': base64.b64encode(POLICY_BLOCK.encode()).decode()})
        opener = FakeOpener(route)
        code, out, err = run(['policy', 'Octo/Repo'], cwd=self.dir, opener=opener)
        self.assertEqual(code, 0, err)
        self.assertIn('max_files_changed: 25', out)
        self.assertEqual([c[1] for c in opener.calls], ['https://gitbills.com/api/v1/policy/octo/repo',
                                                        'https://api.github.com/repos/octo/repo/contents/AGENTS.md'])

    def _git(self, *args, cwd=None):
        subprocess.run(['git', *args], cwd=cwd or self.dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _repo(self):
        for args in (('init', '-q', '-b', 'main'), ('config', 'user.email', 'test@example.invalid'), ('config', 'user.name', 'Test'),
                     ('config', 'commit.gpgsign', 'false'), ('config', 'core.autocrlf', 'false')):
            self._git(*args)

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_git_preflight_and_hardened_git(self):
        git = self._git
        self._repo()
        write(self.path('README.md'), '# Demo\n')
        git('add', '.')
        git('commit', '-q', '-m', 'init')
        git('checkout', '-q', '-b', 'feature')
        os.mkdir(self.path('src'))
        write(self.path('src', 'calc.py'), 'def run(s):\n    return eval(s)\n')
        git('add', '.')
        git('commit', '-q', '-m', 'calc')
        code, out, err = run(['preflight', '--base', 'main', '--json', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 1, err)
        self.assertEqual(json.loads(out)['verdict'], 'blocked_security')
        with open(self.path('README.md'), 'a', encoding='utf-8', newline='\n') as f:
            f.write('More.\n')
        code, _, err = run(['preflight', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 2)
        self.assertIn('could not tell the pull request base', err)
        git('update-ref', 'refs/remotes/origin/main', 'main')
        code, out, _ = run(['preflight', '--no-policy'], cwd=self.dir)
        self.assertIn('Diff: origin/main merge base...working tree', out)
        self.assertIn('2 file(s), +3 -0', out)
        git('update-ref', 'refs/remotes/upstream/main', 'feature')
        code, _, err = run(['preflight', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 2)
        self.assertIn('upstream/main already holds HEAD', err)
        for bad in ('-x', 'main..feature', 'nope-no-such-ref', 'feature', 'main' + chr(10)):
            self.assertEqual(run(['preflight', '--base', bad], cwd=self.dir)[0], 2, bad)
        planted = self.path('tools')
        os.mkdir(planted)
        exe = 'git.exe' if WIN else 'git'
        write(os.path.join(planted, exe), '#!/bin/sh\nexit 0\n')
        os.chmod(os.path.join(planted, exe), 0o755)
        real = find_executable('git')
        self.assertTrue(real)
        found = find_executable('git', {'PATH': os.pathsep.join([planted, '.', os.path.dirname(real)])}, (self.dir,))
        self.assertEqual(os.path.normcase(found), os.path.normcase(real))

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_policy_from_the_base_commit(self):
        git = self._git
        self._repo()
        write(self.path('AGENTS.md'), '# Agents\n\n## Pull requests from agents\n- Tests: required for code changes\n')
        git('add', '.')
        git('commit', '-q', '-m', 'init')
        git('branch', 'base-ref')
        write(self.path('AGENTS.md'), '# Agents\n')
        os.mkdir(self.path('src'))
        write(self.path('src', 'f.py'), 'def f(a):\n    return a * 2\n')
        git('add', '.')
        git('commit', '-q', '-m', 'feat: f')
        code, out, err = run(['preflight', '--base', 'base-ref', '--json'], cwd=self.dir)
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        self.assertEqual(report['policy']['source'], 'base-ref:AGENTS.md')
        self.assertEqual(report['policy']['violations'], ['tests_required', 'policy_file_modified'])

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_no_code_runs_through_submodule_recursion(self):
        git = self._git
        self._repo()
        marker = self.path('MARKER.txt').replace(os.sep, '/')
        sub = self.path('sub')
        git('init', '-q', '-b', 'main', 'sub')
        for args in (('config', 'user.email', 'a@b.c'), ('config', 'user.name', 'p')):
            git(*args, cwd=sub)
        write(os.path.join(sub, 'f.txt'), 'one\n')
        git('add', '.', cwd=sub)
        git('commit', '-q', '-m', 'one', cwd=sub)
        write(self.path('.gitmodules'), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
        git('add', '.gitmodules', 'sub')
        git('commit', '-q', '-m', 'base')
        git('branch', 'base-ref')
        write(os.path.join(sub, 'f.txt'), 'two\n')
        git('commit', '-q', '-am', 'two', cwd=sub)
        git('add', 'sub')
        git('commit', '-q', '-m', 'chore: bump sub')
        git('config', 'diff.submodule', 'diff')
        git('config', 'diff.external', "echo ran > '%s' ; true" % marker, cwd=sub)
        code, out, err = run(['preflight', '--base', 'base-ref', '--json', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 0, err)
        self.assertFalse(os.path.exists(marker), "the submodule's diff.external ran")
        self.assertTrue(any(s['detail'] == 'submodule' for s in json.loads(out)['signals']))

    def test_gitdir_is_never_followed_off_this_machine(self):
        from gitbills.local import detect_github_repo
        os.mkdir(self.path('real'))
        write(self.path('real', 'config'), '[remote "origin"]\n\turl = https://github.com/octo/repo.git\n')
        write(self.path('.git'), 'gitdir: real\n')
        self.assertEqual(detect_github_repo(self.dir), 'octo/repo')
        bs = chr(92)
        for target in ('//attacker.invalid/share/repo', bs * 2 + 'attacker.invalid' + bs + 'share', bs * 2 + '?' + bs + 'UNC' + bs + 'x'):
            write(self.path('.git'), 'gitdir: %s\n' % target)
            self.assertIsNone(detect_github_repo(self.dir), target)
        write(self.path('.git'), 'gitdir: real\n')
        write(self.path('d.diff'), file_diff('README.md', ['Hello.']))
        code, out, _ = run(['preflight', '--diff', 'd.diff', '--markdown', '--no-policy'], cwd=self.dir)
        self.assertEqual(code, 0)
        self.assertNotIn('gitbills.com/octo/repo', out, '--diff mode reads no git metadata')

    def test_vouch_print_and_post(self):
        self.assertEqual(run(['vouch', 'octo/repo#3', SHA])[1], '/gitbills vouch ' + SHA)
        self.assertEqual(run(['vouch', 'octo/repo#3', SHA[:7]])[0], 2)
        bindir = tempfile.mkdtemp(prefix='gitbills-bin-')
        self.addCleanup(shutil.rmtree, bindir, True)
        gh = os.path.join(bindir, 'gh.exe' if WIN else 'gh')
        write(gh, '#!/bin/sh\nexit 1\n')
        os.chmod(gh, 0o755)
        calls = []

        def fake(head):
            def run_impl(file, args, cwd, env, input_text=None):
                calls.append((file, args, input_text))
                return {'ok': True, 'stdout': head + '\n'} if args[0] == 'api' else {'ok': True, 'stdout': ''}
            return run_impl
        code, _, err = run(['vouch', 'octo/repo#3', SHA, '--post'], cwd=self.dir, env={'PATH': bindir}, run_impl=fake('f' * 40))
        self.assertEqual(code, 1)
        self.assertIn('not posted', err)
        self.assertEqual(len(calls), 1)
        calls.clear()
        code, out, err = run(['vouch', 'octo/repo#3', SHA, '--post', '--scout'], cwd=self.dir, env={'PATH': bindir}, run_impl=fake(SHA))
        self.assertEqual(code, 0, err)
        self.assertEqual(calls[1][1], ['pr', 'comment', '3', '--repo', 'octo/repo', '--body-file', '-'])
        self.assertEqual(calls[1][2], '/gitbills vouch %s --scout\n' % SHA)

    def test_triage_receipt_standing(self):
        triage = {'summary': {'total_scanned': 3},
                  'buckets': {'ready_for_review': [1], 'newcomers_awaiting_vouch': [2], 'attention_required': [3]},
                  'prs': [{'pr_number': 1, 'title': 'feat: a', 'author': 'alice', 'bucket': 'ready_for_review'},
                          {'pr_number': 2, 'title': 'fix: b', 'author': 'newbie', 'bucket': 'newcomers_awaiting_vouch'},
                          {'pr_number': 3, 'title': 'x', 'author': 'mallory', 'bucket': 'attention_required', 'bucket_reasons': ['security_signal']}]}

        def route(req):
            url = req.full_url
            if url.endswith('/pilot/v1/gate/triage-repo'):
                self.assertEqual(json.loads(req.data), {'repo': 'octo/repo', 'limit': 12})
                return FakeResponse(200, triage)
            if url.endswith('/repos/octo/repo/pulls/2'):
                return FakeResponse(200, {'head': {'sha': 'C' * 40}})
            if url == 'https://gitbills.com/octo/repo/pull/12?format=json':
                return FakeResponse(200, {'verdict': 'awaiting_maintainer_vouch', 'state': 'open', 'head_sha': SHA,
                                          'security': {'risk_grade': 'A', 'signal_count': 0}, 'layer1': {'score': 0}})
            if url == 'https://gitbills.com/contributors/octo-cat?format=json':
                return FakeResponse(200, {'protocol': 'gitbills-standing/1', 'login': 'octo-cat', 'known': True, 'vouch_line_capacity': 4,
                                          'open_avals_count': 1, 'available_avals': 3,
                                          'circuit_breaker': {'tripped': False, 'adverse_rate': 0.2},
                                          'stats': {'merged_prs': 2, 'distinct_repos': 1, 'scouted_merged_prs': 4, 'scouted_rejected_prs': 1,
                                                    'scouted_closed_good_faith': 1, 'scouted_expired': 0, 'adverse_rate': 0.2},
                                          'merge_receipts': [{'repo': 'a/b', 'pr_number': 1}, {'repo': 'bad repo', 'pr_number': 2}],
                                          'scout_avals': [{'repo': 'c/d', 'pr_number': 7, 'status': 'merged'}]})
            return FakeResponse(404, {})
        opener = FakeOpener(route)
        code, out, err = run(['triage', 'octo/repo'], opener=opener)
        self.assertEqual(code, 0, err)
        self.assertLess(out.index('Ready for review (1)'), out.index('Needs vouch (1)'))
        self.assertLess(out.index('Needs vouch (1)'), out.index('Attention required (1)'))
        self.assertIn('/gitbills vouch ' + 'c' * 40, out)
        code, out, _ = run(['receipt', 'https://github.com/octo/repo/pull/12'], opener=opener)
        self.assertEqual(code, 0)
        self.assertIn('/gitbills vouch ' + SHA, out)
        self.assertIn('[![GitBills receipt](https://gitbills.com/og/pr/octo/repo/12.svg)](https://gitbills.com/octo/repo/pull/12)', out)
        self.assertIn('https://github.com/octo/repo/pull/12/commits/' + SHA, out)
        code, md_out, _ = run(['receipt', 'octo/repo#12', '--markdown'], opener=opener)
        self.assertEqual(code, 0)
        self.assertEqual(md_out, '**GitBills PR Receipt (`awaiting_maintainer_vouch`):** commit `%s` | Security `A` (0 signals) | '
                                 'Tripwire `0/100` | [octo/repo#12](https://gitbills.com/octo/repo/pull/12)' % SHA[:12])
        self.assertNotIn('![', md_out)
        code, out, err = run(['standing', 'octo-cat'], opener=standing_opener(route), env={'GITHUB_TOKEN': 't0k'})
        self.assertEqual(code, 0, err)
        self.assertEqual(out.split('\n')[:3], [
            'GitBills standing: @octo-cat: proven_contributor',
            '  GitHub: 7 pull request(s) merged and 3 closed unmerged outside their own repositories (merge rate 0.7), 2 opened in 7 days',
            '  Merged into: nodejs/node (2), python/cpython (1)'])
        self.assertIn('Verified merge receipts: 2 (recent: a/b#1)', out)
        self.assertIn('Scout avals: 4 merged, 1 rejected as slop (recent: c/d#7 merged); vouch line 4', out)
        self.assertIn('Circuit breaker: clear (20% of 5 judged avals rejected as slop; trips above 22% once 3 are judged)', out)
        searches = standing_opener(route)
        code, out, _ = run(['standing', 'octo-cat', '--json'], opener=searches, env={'GITHUB_TOKEN': 't0k'})
        s = json.loads(out)
        self.assertEqual({k: v for k, v in s.items() if k != 'passport'}, {
            'protocol': 'gitbills-standing/2', 'login': 'octo-cat', 'profile_url': 'https://gitbills.com/contributors/octo-cat',
            'tier': 'proven_contributor', 'external_merged': 7, 'external_closed_unmerged': 3, 'external_merge_rate': 0.7,
            'recent_7d_prs': 2, 'burst_warning': False, 'top_repos': [{'repo': 'nodejs/node', 'merged': 2}, {'repo': 'python/cpython', 'merged': 1}],
            'incomplete_results': False})
        self.assertEqual(s['passport']['merged_prs'], 2)
        queries = [c for c in searches.calls if '/search/issues' in c[1]]  # sent from a thread pool: in any order
        recent, closed, merged = sorted(c[1] for c in queries)
        self.assertEqual(merged, 'https://api.github.com/search/issues?q=is%3Apr%20is%3Amerged%20author%3Aocto-cat%20-user%3Aocto-cat'
                                 '&per_page=50&sort=created&order=desc')
        self.assertEqual(closed, 'https://api.github.com/search/issues?q=is%3Apr%20is%3Aclosed%20is%3Aunmerged%20author%3Aocto-cat'
                                 '%20-user%3Aocto-cat&per_page=1')
        self.assertRegex(recent, r'^https://api\.github\.com/search/issues\?q=is%3Apr%20author%3Aocto-cat%20-user%3Aocto-cat%20created'
                                 r'%3A%3E%3D\d{4}-\d\d-\d\dT\d\d%3A\d\d%3A\d\d%2B00%3A00&per_page=1$')
        self.assertTrue(all(c[2].get('authorization') == 'Bearer t0k' for c in queries))
        self.assertFalse(any('authorization' in c[2] for c in searches.calls if '/contributors/' in c[1]), 'the GitHub credential goes to GitHub only')
        code, out, _ = run(['standing', 'octo-cat', '--markdown'], opener=standing_opener(route))
        self.assertEqual(out, '**GitBills standing:** `octo-cat` is `proven_contributor`: 7 pull request(s) merged and 3 closed unmerged outside '
                              'their own repositories (merge rate 0.7), 2 opened in 7 days.\nMerged into `nodejs/node` (2), `python/cpython` (1). '
                              'From public GitHub data: [Contributor Passport](https://gitbills.com/contributors/octo-cat)')
        self.assertEqual(run(['standing', 'octo-cat', '--json', '--markdown'], opener=standing_opener(route))[0], 2)
        code, out, _ = run(['standing', 'octo-cat', '--markdown'], opener=standing_opener(lambda req: FakeResponse(404, {}), 1, 9, 30))
        self.assertTrue(out.startswith('**GitBills standing:** `octo-cat` is `high_volume_low_merge` (**burst warning**): 1 pull request(s) merged'))
        code, out, _ = run(['standing', 'octo-cat'], opener=standing_opener(lambda req: FakeResponse(404, {}), 0, 0, 0))
        self.assertIn('GitBills standing: @octo-cat: newcomer\n  GitHub: 0 pull request(s) merged and 0 closed unmerged outside their own '
                      'repositories (no merge rate yet)', out)
        self.assertIn('gitbills.com passport: not available yet', out)
        code, _, err = run(['standing', 'ghost'], opener=FakeOpener(lambda req: FakeResponse(422, {'message': 'Validation Failed'})))
        self.assertEqual(code, 1)
        self.assertIn('@ghost was not found on GitHub', err)
        # The preflight receipt with the author's standing after it; the check itself sends nothing.
        write(self.path('clean.diff'), file_diff('README.md', ['Hello.']))
        args = ['preflight', '--diff', 'clean.diff', '--markdown', '--no-policy', '--repo', 'octo/repo', '--pr', '5']
        plain = run(args, cwd=self.dir)[1]
        code, out, err = run(args + ['--author', '@octo-cat'], cwd=self.dir, opener=standing_opener(route))
        self.assertEqual(code, 0, err)
        self.assertEqual(out.split('\n')[:2], plain.split('\n'))
        self.assertEqual(len(out.split('\n')), 4)
        self.assertTrue(out.split('\n')[2].startswith('**GitBills standing:** `octo-cat` is `proven_contributor`'))
        code, out, err = run(args + ['--author', 'octo-cat'], cwd=self.dir, opener=FakeOpener(lambda req: FakeResponse(403, {})))
        self.assertEqual((code, out), (0, plain))
        self.assertIn('note: no standing for @octo-cat: api.github.com refused the request (HTTP 403)', err)
        self.assertEqual(run(['preflight', '--diff', 'clean.diff', '--author', 'octo-cat'], cwd=self.dir)[0], 2)
        self.assertEqual(run(args + ['--author', 'bad_login'], cwd=self.dir)[0], 2)
        descriptor = FakeOpener(lambda req: FakeResponse(404, {}) if req.get_method() == 'POST'
                                else FakeResponse(200, {'protocol': 'gitbills-triage/1', 'buckets': [{'id': 'ready_for_review'}]}))
        code, out, err = run(['triage', 'octo/repo'], opener=descriptor)
        self.assertEqual(code, 1)
        self.assertIn('has no triage of octo/repo yet', err)
        self.assertEqual(run(['receipt', 'octo/repo#13'], opener=opener)[0], 1)
        page = FakeOpener(lambda req: FakeResponse(200, {'protocol': 'gitbills-triage/1', 'canonical_url': 'x'}))
        code, out, err = run(['standing', 'octo-cat'], opener=standing_opener(lambda req: FakeResponse(200, {'protocol': 'gitbills-triage/1'})))
        self.assertEqual(code, 0, err)
        self.assertIn('gitbills.com passport: not available yet', out, 'another kind of answer is no passport, never blanks')
        code, _, err = run(['standing', 'octo-cat'], opener=page)
        self.assertEqual(code, 1)
        self.assertIn('GitHub search answered without a total_count', err)
        self.assertEqual(run(['receipt', 'octo/repo#1'], opener=page)[0], 1)

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_hook_install_status_uninstall_and_symlink_refusal(self):
        self._repo()
        hook_file = self.path('.git', 'hooks', 'pre-push')
        if os.path.exists(hook_file):
            os.unlink(hook_file)
        code, out, err = run(['hook', 'status', '--json'], cwd=self.dir)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {'protocol': 'gitbills-hook/1', 'hook': 'pre-push', 'path': hook_file, 'status': 'not_installed'})
        self.assertEqual(run(['hook', '--json'], cwd=self.dir)[1], out)
        self.assertEqual(json.loads(run(['hook', 'uninstall', '--json'], cwd=self.dir)[1])['status'], 'not_installed')

        code, out, err = run(['hook', 'install', '--json'], cwd=self.dir)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {'protocol': 'gitbills-hook/1', 'hook': 'pre-push', 'path': hook_file, 'status': 'installed'})
        with open(hook_file, encoding='utf-8', newline='') as f:
            body = f.read()
        self.assertEqual(body, render_hook_script('pre-push'))
        self.assertIn(HOOK_MARKER, body)
        self.assertIn('uvx gitbills preflight', body)
        self.assertIn('npx --yes gitbills preflight', body)
        self.assertIn('git push --no-verify', body)

        self.assertEqual(json.loads(run(['hook', 'status', '--json'], cwd=self.dir)[1])['status'], 'installed')
        code, out, _ = run(['hook', 'uninstall', '--json'], cwd=self.dir)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['status'], 'removed')
        self.assertFalse(os.path.exists(hook_file))

        write(hook_file, '#!/bin/sh\necho custom\n')
        self.assertEqual(json.loads(run(['hook', 'status', '--json'], cwd=self.dir)[1])['status'], 'unmanaged_hook')
        code, out, _ = run(['hook', 'install', '--json'], cwd=self.dir)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)['status'], 'unmanaged_hook')
        code, _, err = run(['hook', 'uninstall'], cwd=self.dir)
        self.assertEqual(code, 1)
        self.assertIn('unmanaged pre-push hook', err)

        code, out, _ = run(['hook', 'install', '--force', '--json'], cwd=self.dir)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['status'], 'installed')

        code, out, _ = run(['hook', 'install', '--hook', 'pre-commit', '--json'], cwd=self.dir)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['hook'], 'pre-commit')

        for bad in (['bogus'], ['status', '--force'], ['uninstall', '--force'], ['install', '--hook', 'post-merge'], ['status', 'extra']):
            self.assertEqual(run(['hook'] + bad, cwd=self.dir)[0], 2, bad)
        other = tempfile.mkdtemp(prefix='gitbills-norepo-')
        self.addCleanup(shutil.rmtree, other, True)
        self.assertEqual(run(['hook', 'status'], cwd=other)[0], 2)

        hooks_dir = self.path('.git', 'hooks')
        shutil.rmtree(hooks_dir)
        self._link_dir(other, hooks_dir)
        code, _, err = run(['hook', 'install'], cwd=self.dir)
        self.assertEqual(code, 2)
        self.assertIn('symbolic link or junction', err)


if __name__ == '__main__':
    unittest.main()
