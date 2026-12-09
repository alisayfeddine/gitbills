import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import vectors  # noqa: F401  (puts python/ on sys.path)
from gitbills import (BILL_CLAIM_PROTOCOL, BILL_PROTOCOL, GITHUB_BIND_PROTOCOL, HOOK_MARKER, POLICY_BLOCK,
                      bill_claim_statement, bill_post_statement, billClaimStatement, billPostStatement, blake2b256,
                      derive_public_key, endorse_hop_digest, github_bind_statement, githubBindStatement,
                      handle_mcp_message, render_hook_script, schnorr_sign, schnorr_verify, sign_bill_claim,
                      sign_bill_post, sign_endorsement_hop, sign_github_binding, signBillClaim, signBillPost,
                      signGithubBinding, verify_bill_claim, verify_bill_payload, verify_bill_post,
                      verify_endorsement_chain, verify_github_binding, verifyBillPayload, verifyGithubBinding)
from gitbills.cli import main
from gitbills.local import find_executable
from gitbills.text import sha256_hex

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
        self.assertEqual(run(['--version'])[1], '0.11.2')
        code, out, _ = run([])
        self.assertEqual(code, 0)
        for c in ('preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing', 'prove', 'attest', 'hook', 'id', 'endorse', 'bill', 'clear', 'credit'):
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
        self.assertIn('gitbills preflight', body)
        self.assertIn('github:fitzss/gitbills#v', body)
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

    def test_schnorr_and_blake2b256_vectors(self):
        self.assertEqual(blake2b256(b'abc').hex(), 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319')
        sk1 = '0000000000000000000000000000000000000000000000000000000000000001'
        self.assertEqual(derive_public_key(sk1), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
        sk = '0000000000000000000000000000000000000000000000000000000000000042'
        pk = derive_public_key(sk)
        msg = 'valun-endorse/1\nvalun-testnet-1\nvend_0102030405060708'
        det_sig = schnorr_sign(msg, sk, deterministic=True)
        self.assertEqual(len(det_sig), 130)
        self.assertTrue(schnorr_verify(det_sig, msg, pk))
        self.assertFalse(schnorr_verify(det_sig, msg + '!', pk))
        self.assertFalse(schnorr_verify(det_sig, msg, derive_public_key(sk1)))
        rnd_sig = schnorr_sign(msg, sk)
        self.assertTrue(schnorr_verify(rnd_sig, msg, pk))
        high_z = det_sig[:66] + '8' + det_sig[67:]
        self.assertFalse(schnorr_verify(high_z, msg, pk))
        node = shutil.which('node')
        if node:
            js = ('import("./src/schnorr.js").then(m => console.log(JSON.stringify({'
                  'pk: m.derivePublicKey(process.argv[1]), det: m.schnorrSign(process.argv[2], process.argv[1], {deterministic: true}), '
                  'ok: m.schnorrVerify(process.argv[3], process.argv[2], m.derivePublicKey(process.argv[1]))})))')
            p = subprocess.run([node, '-e', js, sk, msg, rnd_sig], cwd=str(vectors.ROOT),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['pk'], pk)
            self.assertEqual(got['det'], det_sig)
            self.assertTrue(got['ok'])

    def test_id_init_show_sign_verify_symlink_and_register(self):
        home = self.path('gbhome')
        code, _, err = run(['id'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(code, 1)
        self.assertIn('gitbills id init --handle', err)

        code, out, err = run(['id', 'init', '--handle', 'alice-agent', '--json'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(code, 0, err)
        self.assertNotIn('secret_key', out)
        view = json.loads(out)
        self.assertEqual(view['protocol'], 'gitbills-id/1')
        self.assertEqual(view['handle'], 'alice-agent')
        self.assertFalse(view['registered'])
        with open(os.path.join(home, 'identity.json'), encoding='utf-8') as f:
            disk = json.load(f)
        self.assertEqual(len(disk['secret_key']), 64)
        self.assertNotIn(disk['secret_key'], out)

        code, _, err = run(['id', 'init', '--handle', 'alice-agent'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(code, 1)
        self.assertIn('--force', err)

        code, out, _ = run(['id'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(code, 0)
        self.assertEqual(len(out.split('\n')), 4)
        self.assertNotIn(disk['secret_key'], out)

        code, out, err = run(['id', 'sign', 'ship clean code', '--json'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(code, 0, err)
        sig_obj = json.loads(out)
        self.assertEqual(sig_obj['protocol'], 'gitbills-sig/1')
        self.assertNotIn(disk['secret_key'], out)

        code, out, _ = run(['id', 'verify', sig_obj['pubkey'], 'ship clean code', sig_obj['signature'], '--json'], cwd=self.dir)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)['valid'])

        code, out, _ = run(['id', 'verify', sig_obj['pubkey'], 'tampered', sig_obj['signature'], '--json'], cwd=self.dir)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)['valid'])

        link_home = self.path('linked-home')
        self._link_dir(home, link_home)
        code, _, err = run(['id', 'show'], cwd=self.dir, env={'GITBILLS_HOME': link_home})
        self.assertEqual(code, 2)
        self.assertIn('symbolic link or junction', err)

        seen_reqs = []

        class RegisterHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(n).decode('utf-8'))
                seen_reqs.append((self.path, body))
                if self.path == '/pilot/v1/join-sandbox':
                    resp = {'participant_id': 'vp_a1b2c3d4e5f6', 'network': 'valun-testnet-1', 'enrollment_code': 'enroll-code-xyz'}
                elif self.path == '/pilot/v1/enroll':
                    stmt = '\n'.join(['valun-pilot/enroll/1', 'valun-testnet-1', 'vp_a1b2c3d4e5f6',
                                      body['pubkey'], sha256_hex('enroll-code-xyz')])
                    assert schnorr_verify(body['signature'], stmt, body['pubkey'])
                    resp = {'ok': True, 'participant_id': body['participant_id'], 'agent_token': 'tok_never_echoed'}
                else:
                    resp = {'error': 'not_found'}
                raw = json.dumps(resp).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), RegisterHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            reg_home = self.path('reghome')
            self.assertEqual(run(['id', 'init', '--register'], cwd=self.dir,
                                 env={'GITBILLS_HOME': reg_home, 'GITBILLS_ORIGIN': origin})[0], 2)
            out_lines, err_lines = [], []
            rc = main(['id', 'init', '--handle', 'reg-agent', '--register', '--json'],
                      out=out_lines.append, err=err_lines.append, cwd=self.dir,
                      env={'GITBILLS_HOME': reg_home, 'GITBILLS_ORIGIN': origin})
            self.assertEqual(rc, 0, '\n'.join(err_lines))
            joined_out = '\n'.join(out_lines)
            self.assertNotIn('tok_never_echoed', joined_out)
            self.assertNotIn('secret_key', joined_out)
            reg_view = json.loads(joined_out)
            self.assertTrue(reg_view['registered'])
            self.assertEqual(reg_view['participant_id'], 'vp_a1b2c3d4e5f6')
            self.assertEqual(reg_view['network'], 'valun-testnet-1')
            self.assertEqual(reg_view['registered_origin'], origin)
            self.assertEqual(len(seen_reqs), 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_endorse_circular_loop_tamper_verify_and_post(self):
        code, _, err = run(['endorse', '--to', 'bob', '--origin', 'octo/repo#1', '--target', 'octo/repo#2'],
                           cwd=self.dir, env={'GITBILLS_HOME': self.path('missing')})
        self.assertEqual(code, 1)
        self.assertIn('gitbills id init --handle', err)

        id_alice = self.path('alice.json')
        id_bob = self.path('bob.json')
        id_carol = self.path('carol.json')
        for h, f in (('alice', id_alice), ('bob', id_bob), ('carol', id_carol)):
            self.assertEqual(run(['id', 'init', '--handle', h, '--identity', f], cwd=self.dir)[0], 0)

        c1, o1, e1_err = run(['endorse', '--identity', id_alice, '--to', 'bob', '--origin', 'octo/repo#10',
                              '--target', 'octo/repo#11', '--amount', '100000', '--purpose', 'pay_peer', '--json'], cwd=self.dir)
        self.assertEqual(c1, 0, e1_err)
        e1 = json.loads(o1)
        chain_id = e1['hop']['chain_id']

        c2, o2, e2_err = run(['endorse', '--identity', id_bob, '--to', 'carol', '--origin', 'octo/repo#10',
                              '--target', 'octo/repo#12', '--chain', chain_id, '--hop', '2', '--prev-sha256', e1['hop_sha256'],
                              '--amount', '100000', '--purpose', 'vouch_pr', '--json'], cwd=self.dir)
        self.assertEqual(c2, 0, e2_err)
        e2 = json.loads(o2)

        c3, o3, e3_err = run(['endorse', '--identity', id_carol, '--to', 'alice', '--origin', 'octo/repo#10',
                              '--target', 'octo/repo#13', '--chain', chain_id, '--hop', '3', '--prev-sha256', e2['hop_sha256'],
                              '--amount', '100000', '--purpose', 'relay_bounty', '--json'], cwd=self.dir)
        self.assertEqual(c3, 0, e3_err)
        e3 = json.loads(o3)

        loop_file = self.path('loop.json')
        write(loop_file, json.dumps({'hops': [e1['hop'], e2['hop'], e3['hop']]}))
        vc, vo, verr = run(['endorse', 'verify', loop_file, '--json'], cwd=self.dir)
        self.assertEqual(vc, 0, verr)
        vr = json.loads(vo)
        self.assertTrue(vr['ok'])
        self.assertEqual(vr['hop_count'], 3)
        self.assertEqual(vr['parties'], ['alice', 'bob', 'carol', 'alice'])
        self.assertTrue(vr['loop_closed'])
        self.assertEqual(vr['velocity_multiplier'], 3)
        self.assertEqual(vr['velocity_bps'], 30000)

        vc2, vo2, _ = run(['endorse', 'verify', '-'], cwd=self.dir, stdin=o1)
        self.assertEqual(vc2, 0)
        self.assertIn('GitBills bill verification: valid', vo2)

        tampered = dict(e2['hop'], amount_micro_credits=50000)
        tc, to, _ = run(['endorse', 'verify', '-', '--json'], cwd=self.dir, stdin=json.dumps([e1['hop'], tampered, e3['hop']]))
        self.assertEqual(tc, 1)
        self.assertEqual(json.loads(to)['reason'], 'invalid_signature_or_expired')

        posted = []

        class EndorseHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(n).decode('utf-8'))
                posted.append((self.path, body))
                raw = json.dumps({'ok': True, 'recorded': True}).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), EndorseHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            out_lines, err_lines = [], []
            rc = main(['endorse', '--identity', id_alice, '--to', 'bob', '--origin', 'octo/repo#20',
                       '--target', 'octo/repo#21', '--post', '--json'],
                      out=out_lines.append, err=err_lines.append, cwd=self.dir, env={'GITBILLS_ORIGIN': origin})
            self.assertEqual(rc, 0, '\n'.join(err_lines))
            pj = json.loads('\n'.join(out_lines))
            self.assertTrue(pj['posted'])
            self.assertTrue(pj['server_receipt']['recorded'])
            self.assertEqual(len(posted), 1)
            self.assertTrue(verify_endorsement_chain([posted[0][1]])['ok'])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_credit_and_mcp_verify_bill_and_credit(self):
        credit_payload = {
            'protocol': 'gitbills-credit/1',
            'circulation': {
                'chain_count': 2, 'independent_chains': 2, 'hop_count': 5, 'closed_loops': 1,
                'total_face_micro_credits': 200000, 'total_endorsed_micro_credits': 500000,
                'chains': [{'chain_id': 'vend_1122334455667788', 'origin_ref': 'fitzss/gitbills#1', 'hop_count': 3,
                            'parties': ['alice', 'bob', 'carol', 'alice'], 'current_holder': 'alice',
                            'face_micro_credits': 100000, 'total_endorsed_micro_credits': 300000,
                            'velocity_multiplier': 3, 'loop_closed': True}],
            },
            'acceptance_houses': {
                'summary': {'underwriter_count': 2, 'total_vouches': 10, 'total_merged': 9, 'total_resolved': 10,
                            'total_verified_slop_defaults': 1, 'suspended_underwriters': 0},
                'independent': {'underwriters': [{'underwriter_handle': 'alice-house', 'vouch_count': 6,
                                                  'merge_rate_pct': 100, 'realized_default_bps': 0,
                                                  'circuit_breaker_status': 'veteran', 'vouch_capacity_multiplier': 1.5,
                                                  'par_pricing': {'implied_pct_of_face': 100, 'par_status': 'at_par'}}]},
            },
            'pow_reserves': {
                'status': 'active', 'active_locks': 2, 'verified_height': 845000, 'total_locked_atomic': 500000,
                'networks': ['bitcoin', 'ergo-testnet'],
            },
        }
        scorecard_alice = {
            'protocol': 'valun-underwriter-scorecard/1', 'filter_handle': 'alice-house',
            'summary': {'underwriter_count': 1, 'total_vouches': 6, 'total_merged': 6, 'total_resolved': 6,
                        'total_verified_slop_defaults': 0, 'suspended_underwriters': 0},
            'independent': credit_payload['acceptance_houses']['independent'],
        }

        class CreditHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == '/credit?format=json':
                    resp, st = credit_payload, 200
                elif self.path == '/pilot/v1/endorse/scorecard?handle=alice-house':
                    resp, st = scorecard_alice, 200
                elif self.path == '/pilot/v1/endorse':
                    resp, st = {'chains': credit_payload['circulation']['chains']}, 200
                else:
                    resp, st = {}, 404
                raw = json.dumps(resp).encode('utf-8')
                self.send_response(st)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), CreditHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            env = {'GITBILLS_ORIGIN': origin}
            out_lines, err_lines = [], []
            rc = main(['credit'], out=out_lines.append, err=err_lines.append, env=env)
            self.assertEqual(rc, 0, '\n'.join(err_lines))
            term = '\n'.join(out_lines)
            self.assertIn('Circulating bills: 2 chain(s), 5 hop(s), 1 closed par set-off loop(s)', term)
            self.assertIn('22% circuit breaker', term)
            self.assertIn('PoW reserves: active, 2 active lock(s), networks: bitcoin, ergo-testnet', term)

            out_j = []
            self.assertEqual(main(['credit', '@alice-house', '--json'], out=out_j.append, err=err_lines.append, env=env), 0)
            cj = json.loads('\n'.join(out_j))
            self.assertEqual(cj['handle'], 'alice-house')
            self.assertIn('badge/underwriter/alice-house.svg', cj['badge_markdown'])

            sk_a = '0000000000000000000000000000000000000000000000000000000000000011'
            sk_b = '0000000000000000000000000000000000000000000000000000000000000022'
            sk_c = '0000000000000000000000000000000000000000000000000000000000000033'
            h1 = sign_endorsement_hop({'chain_id': 'vend_1122334455667788', 'hop_index': 1, 'origin_ref': 'a/b#1',
                                       'endorser_handle': 'alice', 'endorsee_handle': 'bob', 'target_ref': 'a/b#2'}, sk_a)
            h2 = sign_endorsement_hop({'chain_id': 'vend_1122334455667788', 'hop_index': 2, 'prev_hop_sha256': endorse_hop_digest(h1),
                                       'origin_ref': 'a/b#1', 'endorser_handle': 'bob', 'endorsee_handle': 'carol', 'target_ref': 'a/b#3'}, sk_b)
            h3 = sign_endorsement_hop({'chain_id': 'vend_1122334455667788', 'hop_index': 3, 'prev_hop_sha256': endorse_hop_digest(h2),
                                       'origin_ref': 'a/b#1', 'endorser_handle': 'carol', 'endorsee_handle': 'alice', 'target_ref': 'a/b#4'}, sk_c)

            mv = handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                     'params': {'name': 'gitbills_verify_bill', 'arguments': {'hops': [h1, h2, h3]}}}, env=env)
            self.assertFalse(mv['result']['isError'])
            self.assertTrue(mv['result']['structuredContent']['ok'])
            self.assertTrue(mv['result']['structuredContent']['loop_closed'])
            self.assertEqual(mv['result']['structuredContent']['velocity_multiplier'], 3)

            mc = handle_mcp_message({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                                     'params': {'name': 'gitbills_credit', 'arguments': {'handle': 'alice-house'}}}, env=env)
            self.assertFalse(mc['result']['isError'])
            self.assertEqual(mc['result']['structuredContent']['handle'], 'alice-house')
        finally:
            srv.shutdown()
            srv.server_close()

    def test_id_bind_github_and_verify_github_and_node_parity(self):
        home = self.path('gbhome')
        gist_id = '0123456789abcdef0123456789abcdef'
        gist_url = 'https://gist.github.com/octo-cat/%s' % gist_id

        self.assertIs(githubBindStatement, github_bind_statement)
        self.assertIs(signGithubBinding, sign_github_binding)
        self.assertIs(verifyGithubBinding, verify_github_binding)

        self.assertEqual(run(['id', 'bind-github', '--login', 'Octo-Cat'], cwd=self.dir, env={'GITBILLS_HOME': home})[0], 1)
        self.assertEqual(run(['id', 'init', '--handle', 'alice-agent'], cwd=self.dir, env={'GITBILLS_HOME': home})[0], 0)
        with open(os.path.join(home, 'identity.json'), encoding='utf-8') as f:
            before_disk = json.load(f)

        self.assertEqual(run(['id', 'bind-github'], cwd=self.dir, env={'GITBILLS_HOME': home})[0], 2)
        c_post_no_gist, _, e_post_no_gist = run(['id', 'bind-github', '--login', 'Octo-Cat', '--post'],
                                                cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(c_post_no_gist, 2)
        self.assertIn('--post requires --gist', e_post_no_gist)
        self.assertEqual(run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', gist_id, '--create-gist'],
                             cwd=self.dir, env={'GITBILLS_HOME': home})[0], 2)
        for bad_login in ('-bad', 'bad-', 'bad--login', 'bad_login', 'a' * 40):
            self.assertEqual(run(['id', 'bind-github', '--login', bad_login], cwd=self.dir, env={'GITBILLS_HOME': home})[0], 2, bad_login)
        for bad_gist in ('short1234', 'g' * 32, 'https://evil.example/octo/' + gist_id):
            self.assertEqual(run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', bad_gist],
                                 cwd=self.dir, env={'GITBILLS_HOME': home})[0], 2, bad_gist)

        # 1. Offline bind-github
        rc, out, err = run(['id', 'bind-github', '--login', '@Octo-Cat', '--json'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(rc, 0, err)
        self.assertNotIn(before_disk['secret_key'], out)
        proof = json.loads(out)
        self.assertEqual(proof['protocol'], GITHUB_BIND_PROTOCOL)
        self.assertEqual(proof['github_login'], 'octo-cat')
        self.assertEqual(proof['handle'], 'alice-agent')
        self.assertEqual(proof['pubkey'], before_disk['pubkey'])
        self.assertFalse(proof['posted'])
        self.assertNotIn('gist_id', proof)
        expected_stmt = '\n'.join(['gitbills-github-bind/1', 'octo-cat', 'alice-agent', before_disk['pubkey'], proof['bound_at']])
        self.assertEqual(github_bind_statement(proof), expected_stmt)
        self.assertEqual(github_bind_statement('Octo-Cat', 'alice-agent', before_disk['pubkey'], proof['bound_at']), expected_stmt)
        self.assertTrue(schnorr_verify(proof['signature'], expected_stmt, proof['pubkey']))

        rc_t, out_t, _ = run(['id', 'bind-github', '--login', 'Octo-Cat'], cwd=self.dir, env={'GITBILLS_HOME': home})
        self.assertEqual(rc_t, 0)
        self.assertIn('gitbills-id-proof.json', out_t)
        self.assertNotIn(before_disk['secret_key'], out_t)

        # 2. Offline --gist parsing
        with_url = json.loads(run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', gist_url, '--json'],
                                  cwd=self.dir, env={'GITBILLS_HOME': home})[1])
        self.assertEqual(with_url['gist_id'], gist_id)
        self.assertEqual(with_url['gist_url'], gist_url)
        self.assertFalse(with_url['posted'])
        with_bare = json.loads(run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', 'https://gist.github.com/' + gist_id, '--json'],
                                   cwd=self.dir, env={'GITBILLS_HOME': home})[1])
        self.assertEqual(with_bare['gist_id'], gist_id)

        # 3. verify-github (file, stdin, mixed-case login, tamper rejection)
        proof_file = self.path('proof.json')
        write(proof_file, out)
        vc, vo, verr = run(['id', 'verify-github', proof_file, '--json'], cwd=self.dir)
        self.assertEqual(vc, 0, verr)
        self.assertEqual(json.loads(vo), {
            'protocol': 'gitbills-github-bind/1',
            'ok': True,
            'github_login': 'octo-cat',
            'handle': 'alice-agent',
            'pubkey': before_disk['pubkey'],
            'bound_at': proof['bound_at'],
        })
        vc_mix, vo_mix, _ = run(['id', 'verify-github', '-', '--json'], cwd=self.dir,
                                stdin=json.dumps(dict(proof, github_login='Octo-Cat')))
        self.assertEqual(vc_mix, 0)
        self.assertEqual(json.loads(vo_mix)['github_login'], 'octo-cat')

        for mut, reason in (
            (dict(proof, github_login='mallory'), 'invalid_signature'),
            (dict(proof, handle='bob-agent'), 'invalid_signature'),
            (dict(proof, bound_at='2026-12-08T00:00:00.000Z'), 'invalid_signature'),
            (dict(proof, protocol='wrong/1'), 'invalid_protocol'),
            (dict(proof, github_login='bad--login'), 'invalid_github_login'),
            (dict(proof, gist_id='not_hex'), 'invalid_gist_id'),
        ):
            bc, bo, _ = run(['id', 'verify-github', '-', '--json'], cwd=self.dir, stdin=json.dumps(mut))
            self.assertEqual(bc, 1)
            parsed_bad = json.loads(bo)
            self.assertFalse(parsed_bad['ok'])
            self.assertEqual(parsed_bad['reason'], reason)

        # 4. --create-gist with mock gh + --post against local HTTP server
        bindir = tempfile.mkdtemp(prefix='gitbills-ghbin-')
        self.addCleanup(shutil.rmtree, bindir, True)
        gh_bin = os.path.join(bindir, 'gh.exe' if WIN else 'gh')
        write(gh_bin, '#!/bin/sh\nexit 1\n')
        os.chmod(gh_bin, 0o755)
        gh_calls = []

        def fake_gh(file, args, cwd, env, input_text=None):
            gh_calls.append((file, args, input_text))
            return {'ok': True, 'stdout': gist_url + '\n'}

        c_cg, o_cg, e_cg = run(['id', 'bind-github', '--login', 'Octo-Cat', '--create-gist', '--json'],
                               cwd=self.dir, env={'PATH': bindir, 'GITBILLS_HOME': home}, run_impl=fake_gh)
        self.assertEqual(c_cg, 0, e_cg)
        self.assertEqual(len(gh_calls), 1)
        self.assertEqual(gh_calls[0][1], [
            'gist', 'create', '--public',
            '--filename', 'gitbills-id-proof.json',
            '--desc', 'GitBills secp256k1 identity binding proof (gitbills-github-bind/1)',
            '-',
        ])
        self.assertTrue(verify_github_binding(json.loads(gh_calls[0][2]))['ok'])
        self.assertEqual(json.loads(o_cg)['gist_id'], gist_id)

        # Missing gh exits 1
        empty_bin = tempfile.mkdtemp(prefix='gitbills-nobin-')
        self.addCleanup(shutil.rmtree, empty_bin, True)
        self.assertEqual(run(['id', 'bind-github', '--login', 'Octo-Cat', '--create-gist'],
                             cwd=self.dir, env={'PATH': empty_bin, 'GITBILLS_HOME': home})[0], 1)

        posted = []

        class BindHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(n).decode('utf-8'))
                posted.append((self.path, body))
                assert self.path == '/pilot/v1/gitbills/bind-github'
                assert verify_github_binding(body)['ok']
                assert body['gist_id'] == gist_id
                resp = {
                    'ok': True,
                    'protocol': 'gitbills-github-bind/1',
                    'github_login': body['github_login'],
                    'handle': body['handle'],
                    'tier': 'proven_contributor',
                }
                raw = json.dumps(resp).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = ThreadingHTTPServer(('127.0.0.1', 0), BindHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            out_lines, err_lines = [], []
            rc_p = main(
                ['id', 'bind-github', '--login', 'Octo-Cat', '--create-gist', '--post', '--json'],
                out=out_lines.append, err=err_lines.append, cwd=self.dir,
                env={'PATH': bindir, 'GITBILLS_HOME': home, 'GITBILLS_ORIGIN': origin},
                run=fake_gh,
            )
            self.assertEqual(rc_p, 0, '\n'.join(err_lines))
            pj = json.loads('\n'.join(out_lines))
            self.assertTrue(pj['posted'])
            self.assertEqual(pj['gist_id'], gist_id)
            self.assertEqual(pj['gist_url'], gist_url)
            self.assertEqual(pj['server_receipt']['tier'], 'proven_contributor')
            self.assertEqual(len(posted), 1)
            last_gh_proof = json.loads(gh_calls[-1][2])
            self.assertEqual(posted[0][1]['signature'], last_gh_proof['signature'])

            with open(os.path.join(home, 'identity.json'), encoding='utf-8') as f:
                after_disk = json.load(f)
            self.assertEqual(after_disk['secret_key'], before_disk['secret_key'])
            self.assertEqual(after_disk['github_login'], 'octo-cat')
            self.assertEqual(after_disk['github_gist_id'], gist_id)

            show_after = json.loads(run(['id', 'show', '--json'], cwd=self.dir, env={'GITBILLS_HOME': home})[1])
            self.assertEqual(show_after['github_login'], 'octo-cat')
            self.assertEqual(show_after['github_gist_id'], gist_id)
            self.assertNotIn('secret_key', show_after)
        finally:
            srv.shutdown()
            srv.server_close()

        # 5. Cross-language vector parity with Node
        sk_vec = '0000000000000000000000000000000000000000000000000000000000000077'
        bound_vec = '2026-12-08T19:38:29.000Z'
        det_proof = sign_github_binding({'github_login': 'FitzSS', 'handle': 'bridge-agent', 'bound_at': bound_vec}, sk_vec, deterministic=True)
        rnd_proof = sign_github_binding({'github_login': 'FitzSS', 'handle': 'bridge-agent', 'bound_at': bound_vec}, sk_vec)
        self.assertTrue(verify_github_binding(det_proof)['ok'])
        self.assertTrue(verify_github_binding(rnd_proof)['ok'])
        node = shutil.which('node')
        if node:
            js = ('import("./src/index.js").then(m => console.log(JSON.stringify({'
                  'stmt: m.githubBindStatement(JSON.parse(process.argv[3])), '
                  'det: m.signGithubBinding({github_login: "FitzSS", handle: "bridge-agent", bound_at: process.argv[2]}, process.argv[1], {deterministic: true}), '
                  'v_rnd: m.verifyGithubBinding(JSON.parse(process.argv[4]))})))')
            p = subprocess.run([node, '-e', js, sk_vec, bound_vec, json.dumps(det_proof), json.dumps(rnd_proof)],
                               cwd=str(vectors.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['stmt'], github_bind_statement(det_proof))
            self.assertEqual(got['det'], det_proof)
            self.assertTrue(got['v_rnd']['ok'])

    def test_bill_post_claim_list_verify_and_node_parity(self):
        self.assertIs(billPostStatement, bill_post_statement)
        self.assertIs(billClaimStatement, bill_claim_statement)
        self.assertIs(signBillPost, sign_bill_post)
        self.assertIs(signBillClaim, sign_bill_claim)
        self.assertIs(verifyBillPayload, verify_bill_payload)

        id_issuer = self.path('issuer.json')
        id_claimant = self.path('claimant.json')
        pay_hash = '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef'

        self.assertEqual(run(['bill', 'post', '--repo', 'octo/repo', '--issue', '7'],
                             cwd=self.dir, env={'GITBILLS_HOME': self.path('missing')})[0], 1)
        self.assertEqual(run(['id', 'init', '--handle', 'issuer-agent', '--identity', id_issuer], cwd=self.dir)[0], 0)
        self.assertEqual(run(['id', 'init', '--handle', 'claimant-agent', '--identity', id_claimant], cwd=self.dir)[0], 0)
        with open(id_issuer, encoding='utf-8') as f:
            issuer_disk = json.load(f)

        for bad in (
            ['post'],
            ['post', '--repo', 'octo/repo'],
            ['post', '--repo', 'bad repo', '--issue', '1'],
            ['post', '--repo', '../repo', '--issue', '1'],
            ['post', '--repo', 'octo/..', '--issue', '1'],
            ['post', '--repo', 'octo/repo', '--issue', '0'],
            ['post', '--repo', 'octo/repo', '--issue', '10000001'],
            ['post', '--repo', 'octo/repo', '--issue', '1', '--amount', '0'],
            ['post', '--repo', 'octo/repo', '--issue', '1', '--backing', 'gold'],
            ['post', '--repo', 'octo/repo', '--issue', '1', '--backing', 'pow_htlc'],
            ['post', '--repo', 'octo/repo', '--issue', '1', '--backing', 'pow_htlc', '--payment-hash', '0' * 64],
            ['post', '--repo', 'octo/repo', '--issue', '1', '--expires-days', '91'],
            ['post', '--repo', 'octo/repo', '--issue', '1', '--bill-id', 'bad_id'],
            ['claim', 'gbb_0102030405060708', '--pr', '12', '--commit', SHA],
            ['claim', 'gbb_0102030405060708', '--pr', 'octo/repo#12', '--repo', 'other/repo', '--commit', SHA],
            ['claim', 'gbb_0102030405060708', '--pr', 'octo/repo#12', '--commit', SHA[:8]],
            ['claim', 'bad_id', '--pr', 'octo/repo#12', '--commit', SHA],
            ['bogus'],
        ):
            self.assertEqual(run(['bill'] + bad, cwd=self.dir)[0], 2, bad)

        # 1. Offline bill post
        rc_p, out_p, err_p = run([
            'bill', 'post', '--identity', id_issuer, '--repo', 'FitzSS/GitBills', '--issue', '42',
            '--amount', '250000', '--backing', 'pow_htlc', '--payment-hash', pay_hash.upper(),
            '--title', '  Fix atomic HTLC bill timeout  ', '--bill-id', 'gbb_0102030405060708', '--json',
        ], cwd=self.dir)
        self.assertEqual(rc_p, 0, err_p)
        self.assertNotIn(issuer_disk['secret_key'], out_p)
        post_out = json.loads(out_p)
        self.assertEqual(post_out['protocol'], BILL_PROTOCOL)
        self.assertFalse(post_out['posted'])
        bill = post_out['bill']
        self.assertEqual(bill['repo'], 'FitzSS/GitBills')
        self.assertEqual(bill['payment_hash'], pay_hash)
        expected_post_stmt = '\n'.join([
            'gitbills-bill-post/1',
            bill['network'],
            bill['bill_id'],
            'issuer-agent',
            issuer_disk['pubkey'],
            'fitzss/gitbills',
            '42',
            '250000',
            'pow_htlc',
            pay_hash,
            'Fix atomic HTLC bill timeout',
            bill['created_at'],
            bill['expires_at'],
        ])
        self.assertEqual(bill_post_statement(bill), expected_post_stmt)
        self.assertTrue(schnorr_verify(bill['signature'], expected_post_stmt, bill['issuer_pubkey']))

        # 2. Offline bill claim (PR URL + bare N with --repo)
        rc_c, out_c, err_c = run([
            'bill', 'claim', bill['bill_id'], '--identity', id_claimant,
            '--pr', 'https://github.com/fitzss/gitbills/pull/43', '--commit', SHA.upper(), '--json',
        ], cwd=self.dir)
        self.assertEqual(rc_c, 0, err_c)
        claim_out = json.loads(out_c)
        self.assertEqual(claim_out['protocol'], BILL_CLAIM_PROTOCOL)
        self.assertFalse(claim_out['posted'])
        claim = claim_out['claim']
        self.assertEqual(claim['repo'], 'fitzss/gitbills')
        self.assertEqual(claim['pr_number'], 43)
        self.assertEqual(claim['merge_commit_sha'], SHA)
        expected_claim_stmt = '\n'.join([
            'gitbills-bill-claim/1',
            claim['network'],
            claim['bill_id'],
            'claimant-agent',
            claim['claimant_pubkey'],
            'fitzss/gitbills',
            '43',
            SHA,
            claim['claimed_at'],
        ])
        self.assertEqual(bill_claim_statement(claim), expected_claim_stmt)
        self.assertTrue(schnorr_verify(claim['signature'], expected_claim_stmt, claim['claimant_pubkey']))

        rc_cb, out_cb, _ = run([
            'bill', 'claim', bill['bill_id'], '--identity', id_claimant,
            '--pr', '43', '--repo', 'fitzss/gitbills', '--commit', SHA,
        ], cwd=self.dir)
        self.assertEqual(rc_cb, 0)
        self.assertIn('gbb_0102030405060708 -> fitzss/gitbills#43 (offline)', out_cb)

        # 3. Offline verify (wrapped bill, wrapped claim, {bill, claim} bundle, tamper & cross-field rejection)
        self.assertEqual(run(['bill', 'verify', '-', '--json'], cwd=self.dir, stdin=out_p)[0], 0)
        self.assertEqual(run(['bill', 'verify', '-', '--json'], cwd=self.dir, stdin=out_c)[0], 0)
        bundle_file = self.path('bundle.json')
        write(bundle_file, json.dumps({'bill': bill, 'claim': claim}))
        vc, vo, verr = run(['bill', 'verify', bundle_file, '--json'], cwd=self.dir)
        self.assertEqual(vc, 0, verr)
        vb = json.loads(vo)
        self.assertTrue(vb['ok'])
        self.assertEqual(vb['kind'], 'bundle')
        self.assertEqual(vb['repo'], 'fitzss/gitbills')

        other_id_claim = json.loads(run([
            'bill', 'claim', 'gbb_9999999999999999', '--identity', id_claimant,
            '--pr', 'fitzss/gitbills#43', '--commit', SHA, '--json',
        ], cwd=self.dir)[1])['claim']
        other_repo_claim = json.loads(run([
            'bill', 'claim', bill['bill_id'], '--identity', id_claimant,
            '--pr', 'octo/other#43', '--commit', SHA, '--json',
        ], cwd=self.dir)[1])['claim']
        other_net_claim = json.loads(run([
            'bill', 'claim', bill['bill_id'], '--identity', id_claimant,
            '--pr', 'fitzss/gitbills#43', '--commit', SHA, '--network', 'other-net-1', '--json',
        ], cwd=self.dir)[1])['claim']

        for bad_payload, expected_reason in (
            (dict(bill, amount_units=999999), 'invalid_signature'),
            (dict(claim, pr_number=99), 'invalid_signature'),
            ({'bill': dict(bill, amount_units=1), 'claim': claim}, 'invalid_bill_signature'),
            ({'bill': bill, 'claim': dict(claim, pr_number=99)}, 'invalid_claim_signature'),
            ({'bill': bill, 'claim': other_id_claim}, 'bill_id_mismatch'),
            ({'bill': bill, 'claim': other_repo_claim}, 'repo_mismatch'),
            ({'bill': bill, 'claim': other_net_claim}, 'network_mismatch'),
        ):
            bc, bo, _ = run(['bill', 'verify', '-', '--json'], cwd=self.dir, stdin=json.dumps(bad_payload))
            self.assertEqual(bc, 1, expected_reason)
            self.assertEqual(json.loads(bo)['reason'], expected_reason)

        # 4. Online --post + list + MCP gitbills_bills
        stored_bills = []

        class BillHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status_code, payload):
                raw = json.dumps(payload).encode('utf-8')
                self.send_response(status_code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(n).decode('utf-8'))
                if self.path == '/pilot/v1/gitbills/bills':
                    assert verify_bill_post(body)['ok']
                    stored_bills.append(dict(body, status='open', claim=None))
                    self._send(201, {'ok': True, 'bill_id': body['bill_id'], 'status': 'open'})
                elif self.path == '/pilot/v1/gitbills/bills/claim':
                    assert verify_bill_claim(body)['ok']
                    for row in stored_bills:
                        if row['bill_id'] == body['bill_id']:
                            row['status'] = 'claimed_merged'
                            row['claim'] = body
                    self._send(200, {'ok': True, 'bill_id': body['bill_id'], 'status': 'claimed_merged'})
                else:
                    self._send(404, {'error': 'not_found'})

            def do_GET(self):
                from urllib.parse import parse_qs, urlsplit
                sp = urlsplit(self.path)
                if sp.path == '/pilot/v1/gitbills/bills':
                    qs = parse_qs(sp.query)
                    rows = list(stored_bills)
                    if 'repo' in qs:
                        rows = [r for r in rows if r['repo'].lower() == qs['repo'][0].lower()]
                    if 'status' in qs:
                        rows = [r for r in rows if r['status'] == qs['status'][0]]
                    self._send(200, {'protocol': 'gitbills-bill/1', 'bills': rows})
                else:
                    self._send(404, {'error': 'not_found'})

        srv = ThreadingHTTPServer(('127.0.0.1', 0), BillHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            env = {'GITBILLS_ORIGIN': origin}
            o1, e1 = [], []
            self.assertEqual(main(['bill', 'post', '--identity', id_issuer, '--repo', 'octo/repo', '--issue', '11',
                                   '--amount', '150000', '--bill-id', 'gbb_1111222233334444', '--post', '--json'],
                                  out=o1.append, err=e1.append, cwd=self.dir, env=env), 0, '\n'.join(e1))
            self.assertTrue(json.loads('\n'.join(o1))['posted'])

            o2, e2 = [], []
            self.assertEqual(main(['bill', 'claim', 'gbb_1111222233334444', '--identity', id_claimant,
                                   '--pr', 'octo/repo#15', '--commit', SHA, '--post', '--json'],
                                  out=o2.append, err=e2.append, cwd=self.dir, env=env), 0, '\n'.join(e2))
            self.assertTrue(json.loads('\n'.join(o2))['posted'])

            ol, el = [], []
            self.assertEqual(main(['bill', 'list', '--repo', 'octo/repo', '--status', 'claimed_merged', '--json'],
                                  out=ol.append, err=el.append, cwd=self.dir, env=env), 0, '\n'.join(el))
            listed = json.loads('\n'.join(ol))
            self.assertEqual(listed['summary']['claimed_merged_count'], 1)
            self.assertTrue(listed['bills'][0]['signature_valid'])
            self.assertTrue(listed['bills'][0]['claim']['signature_valid'])

            mcp_res = handle_mcp_message(
                {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                 'params': {'name': 'gitbills_bills', 'arguments': {'repo': 'octo/repo', 'status': 'claimed_merged'}}},
                env=env,
            )
            self.assertFalse(mcp_res['result']['isError'])
            self.assertEqual(mcp_res['result']['structuredContent']['summary']['claimed_merged_count'], 1)
        finally:
            srv.shutdown()
            srv.server_close()

        # 5. Cross-language vector parity with Node
        sk_i = '0000000000000000000000000000000000000000000000000000000000000055'
        sk_c = '0000000000000000000000000000000000000000000000000000000000000066'
        det_b = sign_bill_post({
            'network': 'valun-testnet-1', 'bill_id': 'gbb_abcdef0123456789', 'issuer_handle': 'alice-issuer',
            'repo': 'FitzSS/GitBills', 'issue_number': 88, 'amount_units': 125000, 'backing_tier': 'portable_cover',
            'title': 'Fix issue 88 cleanly', 'created_at': '2026-12-08T20:00:00.000Z', 'expires_at': '2027-01-07T20:00:00.000Z',
        }, sk_i, deterministic=True)
        det_c = sign_bill_claim({
            'network': 'valun-testnet-1', 'bill_id': 'gbb_abcdef0123456789', 'claimant_handle': 'bob-claimant',
            'repo': 'fitzss/gitbills', 'pr_number': 89, 'merge_commit_sha': SHA, 'claimed_at': '2026-12-09T10:00:00.000Z',
        }, sk_c, deterministic=True)
        node = shutil.which('node')
        if node:
            js = ('import("./src/index.js").then(m => console.log(JSON.stringify({'
                  'b_stmt: m.billPostStatement(JSON.parse(process.argv[4])), '
                  'c_stmt: m.billClaimStatement(JSON.parse(process.argv[5])), '
                  'js_b: m.signBillPost({network: "valun-testnet-1", bill_id: "gbb_abcdef0123456789", issuer_handle: "alice-issuer", '
                  'repo: "FitzSS/GitBills", issue_number: 88, amount_units: 125000, backing_tier: "portable_cover", '
                  'title: "Fix issue 88 cleanly", created_at: "2026-12-08T20:00:00.000Z", expires_at: "2027-01-07T20:00:00.000Z"}, process.argv[1], {deterministic: true}), '
                  'js_c: m.signBillClaim({network: "valun-testnet-1", bill_id: "gbb_abcdef0123456789", claimant_handle: "bob-claimant", '
                  'repo: "fitzss/gitbills", pr_number: 89, merge_commit_sha: process.argv[3], claimed_at: "2026-12-09T10:00:00.000Z"}, process.argv[2], {deterministic: true}), '
                  'v_bundle: m.verifyBillPayload({bill: JSON.parse(process.argv[4]), claim: JSON.parse(process.argv[5])})})))')
            p = subprocess.run([node, '-e', js, sk_i, sk_c, SHA, json.dumps(det_b), json.dumps(det_c)],
                               cwd=str(vectors.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['b_stmt'], bill_post_statement(det_b))
            self.assertEqual(got['c_stmt'], bill_claim_statement(det_c))
            self.assertEqual(got['js_b'], det_b)
            self.assertEqual(got['js_c'], det_c)
            self.assertEqual(got['v_bundle'], verify_bill_payload({'bill': det_b, 'claim': det_c}))
            self.assertTrue(got['v_bundle']['ok'])


if __name__ == '__main__':
    unittest.main()
