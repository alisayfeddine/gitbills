import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import vectors  # noqa: F401  (puts python/ on sys.path)
from gitbills import PROOF_PROTOCOL, UVX_COMMAND, classify_proof_files, prove_checkout
from gitbills.cli import main
from gitbills.mcp import handle_mcp_message
from gitbills.text import GitBillsError

PY = sys.executable
BUGGY = 'def add(a, b):\n    return a - b\n'
FIXED = 'def add(a, b):\n    return a + b\n'
# Prints only to stdout; the test files live in tests/, so the default classification finds them.
CHECK = ('import sys\nsys.path.insert(0, "src")\nfrom calc import add\nprint("add(2, 3) is %d" % add(2, 3))\n'
         'sys.exit(0 if add(2, 3) == 5 else 1)\n')
ENV = {k: v for k, v in os.environ.items() if k != 'NODE_TEST_CONTEXT'}
COMMAND = [PY, '-B', 'tests/check_calc.py']


@unittest.skipUnless(shutil.which('git'), 'git is not installed')
class ProveTest(unittest.TestCase):
    def setUp(self):
        self.made = []

    def tearDown(self):
        def writable(func, p, _exc):  # git's object files are read-only on Windows
            os.chmod(p, 0o700)
            func(p)
        for d in self.made:
            shutil.rmtree(d, **({'onexc': writable} if sys.version_info >= (3, 12) else {'onerror': writable}))

    def scratch(self, change, moved=None, move=True):
        """main holds a buggy add(); `feature` holds `change`; then main moves on (`moved`, or a README line)."""
        d = tempfile.mkdtemp(prefix='gitbills-proof-repo-')
        self.made.append(d)

        def git(*args):
            return subprocess.run(['git', *args], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout.decode().strip()

        def commit(message, files):
            for p, text in files.items():
                full = os.path.join(d, *p.split('/'))
                os.makedirs(os.path.dirname(full), exist_ok=True)
                if text is None:
                    os.remove(full)
                else:
                    with open(full, 'w', encoding='utf-8', newline='\n') as f:
                        f.write(text)
            git('add', '-A')
            git('commit', '-q', '--allow-empty', '-m', message)

        git('init', '-q', '-b', 'main')
        for k, v in (('user.email', 'test@example.invalid'), ('user.name', 'Test'), ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
            git('config', k, v)
        commit('init', {'src/calc.py': BUGGY, 'README.md': 'calc\n'})
        git('checkout', '-q', '-b', 'feature')
        if change:
            commit('change', change)
        git('checkout', '-q', 'main')
        if move:
            commit('moved', moved or {'README.md': 'calc, moved on\n'})
        git('checkout', '-q', 'feature')
        return d, git

    def prove(self, d, **kw):
        args = dict(cwd=d, base='main', command=COMMAND, env=ENV)
        args.update(kw)
        return prove_checkout(**args)

    @staticmethod
    def worktrees(git):
        return len([line for line in git('worktree', 'list', '--porcelain').split('\n') if line.startswith('worktree ')])

    def test_classify(self):
        paths = ['src/a.js', 'test/a.js', 'pkg/__tests__/b.js', 'Specs/c.rb', 'mdtest/d.md', 'e_test.go', 'test_f.py', 'g.spec.ts',
                 'h-tests.js', 'tests', 'contest.js', 'latest_x.py', 'docs/testing.md']
        self.assertEqual(classify_proof_files(paths), {'test_files': paths[1:9], 'impl_files': [paths[0]] + paths[9:]})
        self.assertEqual(classify_proof_files(['src/a.js', 'checks/v.js'], ['checks/v.js']),
                         {'test_files': ['checks/v.js'], 'impl_files': ['src/a.js']})
        self.assertEqual(classify_proof_files(['src/a.js', 'test/a.js'], []), {'test_files': ['test/a.js'], 'impl_files': ['src/a.js']})

    def test_genuine_fix_on_a_moved_base_leaves_the_checkout_alone(self):
        d, git = self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': 'import os\nprint("cwd " + os.getcwd())\n' + CHECK})
        with open(os.path.join(d, 'scratch.txt'), 'w') as f:
            f.write('uncommitted work\n')
        head, status = git('rev-parse', 'HEAD'), git('status', '--porcelain')
        r = self.prove(d)
        self.assertEqual((r['protocol'], r['verdict'], r['exit_code']), (PROOF_PROTOCOL, 'proven', 0))
        self.assertEqual(list(r), ['protocol', 'verdict', 'exit_code', 'base_ref', 'base_sha', 'merge_base_sha', 'head_sha', 'diff_sha256',
                                   'repo', 'test_command', 'test_files', 'impl_files', 'fail_before', 'pass_after', 'preflight',
                                   'sandbox_mode', 'markdown_receipt'])
        self.assertEqual(r['sandbox_mode'], 'worktree')
        self.assertEqual((r['base_sha'], r['head_sha']), (git('rev-parse', 'main'), head))
        self.assertNotEqual(r['merge_base_sha'], r['base_sha'])
        self.assertEqual((r['test_files'], r['impl_files']), (['tests/check_calc.py'], ['src/calc.py']))
        self.assertEqual((r['fail_before']['exit_code'], r['fail_before']['timed_out'], r['pass_after']['exit_code']), (1, False, 0))
        self.assertTrue(r['fail_before']['excerpt'].endswith('add(2, 3) is -1'))
        self.assertTrue(r['pass_after']['excerpt'].endswith('add(2, 3) is 5'))
        ran = r['fail_before']['excerpt'].split('\n')[0][4:]
        self.assertTrue(os.path.basename(ran).startswith('gitbills-prove-') and not ran.startswith(d), ran)
        self.assertFalse(os.path.exists(ran))
        self.assertEqual(r['preflight'], {'verdict': 'ready', 'risk_grade': 'A', 'signal_count': 0, 'slop_score': 0})
        def sec_of(ms):
            t = (ms + 50) // 100
            return '%d.%ds' % (t // 10, t % 10)

        self.assertEqual(r['markdown_receipt'], '\n'.join([
            '**GitBills Execution Proof (`gitbills-proof/1`):** `PROVEN` at commit `%s` on base `%s` | '
            'Fail-before `exit 1` -> Pass-after `exit 0` | Security `A` (0 signals)' % (head[:12], r['base_sha'][:12]),
            '<details><summary>Execution details &amp; reproduction (gitbills-proof/1)</summary>',
            '',
            '- Test files (`1`): `tests/check_calc.py`',
            '- Implementation files (`1`): `src/calc.py`',
            '- Reproduce: `%s prove --base main -- %s`' % (UVX_COMMAND, r['test_command']),
            '',
            '```text',
            '# fail-before (exit 1, %s)' % sec_of(r['fail_before']['duration_ms']),
            *r['fail_before']['excerpt'].split('\n')[-3:],
            '# pass-after (exit 0, %s)' % sec_of(r['pass_after']['duration_ms']),
            *r['pass_after']['excerpt'].split('\n')[-3:],
            '```',
            '',
            '</details>',
        ]))
        with_repo = self.prove(d, repo='Octo/Repo')
        self.assertEqual(with_repo['repo'], 'octo/repo')
        self.assertIn('- Queue & receipt: https://gitbills.com/octo/repo\n\n```text\n', with_repo['markdown_receipt'])
        self.assertNotIn('- Queue &amp; receipt:', with_repo['markdown_receipt'])
        hd, _ = self.scratch({'src/`[x](evil.invalid)`.py': FIXED,
                              'tests/test_`evil`.py': ('import importlib.util, sys\n'
                                                       'spec = importlib.util.spec_from_file_location("c", "src/`[x](evil.invalid)`.py")\n'
                                                       'm = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n'
                                                       'sys.exit(0 if m.add(2, 3) == 5 else 1)\n')})
        hostile = self.prove(hd, command=[PY, '-B', 'tests/test_`evil`.py'])
        self.assertEqual(hostile['verdict'], 'proven')
        self.assertIn("- Test files (`1`): `tests/test_'evil'.py`", hostile['markdown_receipt'])
        self.assertIn("- Implementation files (`1`): `src/'[x](evil.invalid)'.py`", hostile['markdown_receipt'])
        self.assertIn('- Reproduce: ``%s prove --base main -- %s``\n' % (UVX_COMMAND, hostile['test_command']),
                      hostile['markdown_receipt'])
        self.assertIn('# fail-before (exit 1,', hostile['markdown_receipt'])
        self.assertEqual(self.worktrees(git), 1)
        self.assertEqual((git('rev-parse', 'HEAD'), git('status', '--porcelain')), (head, status))

    def test_tautological_broken_and_conflicting_changes(self):
        taut = self.prove(self.scratch({'src/calc.py': BUGGY + '# tidied\n', 'tests/check_calc.py': 'print("ok")\n'})[0])
        self.assertEqual((taut['verdict'], taut['exit_code'], taut['fail_before']['exit_code'], taut['pass_after']),
                         ('tautological_test', 1, 0, None))
        self.assertIn('`TAUTOLOGICAL_TEST`', taut['markdown_receipt'])
        broken = self.prove(self.scratch({'src/calc.py': 'def add(a, b):\n    return a * b\n', 'tests/check_calc.py': CHECK})[0])
        self.assertEqual((broken['verdict'], broken['exit_code'], broken['pass_after']['exit_code']), ('fix_failed', 1, 1))
        d, git = self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': CHECK}, {'src/calc.py': 'def add(a, b):\n    return b - a\n'})
        conflict = self.prove(d)
        self.assertEqual((conflict['verdict'], conflict['exit_code'], conflict['fail_before']['exit_code'], conflict['pass_after']),
                         ('merge_conflict', 1, 1, None))
        self.assertEqual((self.worktrees(git), git('status', '--porcelain')), (1, ''))

    def test_nothing_to_prove_and_named_test_files(self):
        d, _ = self.scratch({'src/calc.py': FIXED, 'checks/verify.py': CHECK})
        none = self.prove(d, command=[PY, '-B', 'checks/verify.py'])
        self.assertEqual((none['verdict'], none['exit_code'], none['test_files'], none['fail_before'], none['preflight']),
                         ('no_test_changes', 2, [], None, None))
        named = self.prove(d, command=[PY, '-B', 'checks/verify.py'], test_files=['.\\checks\\verify.py'])
        self.assertEqual((named['verdict'], named['test_files'], named['impl_files']), ('proven', ['checks/verify.py'], ['src/calc.py']))
        with self.assertRaises(GitBillsError) as e:
            self.prove(d, test_files=['tests/missing.py'])
        self.assertEqual(e.exception.code, 'invalid_field')
        only = self.prove(self.scratch({'tests/check_calc.py': CHECK})[0])
        self.assertEqual((only['verdict'], only['exit_code'], only['impl_files']), ('no_impl_changes', 2, []))
        empty = self.prove(self.scratch(None, move=False)[0])
        self.assertEqual((empty['verdict'], empty['exit_code'], empty['merge_base_sha'] == empty['head_sha']), ('empty_diff', 2, True))
        self.assertTrue(empty['markdown_receipt'].endswith('Security `not run`'))

    def test_credentials_stay_out_and_output_is_plain_ascii(self):
        token, key = 'gh' + 'p_' + 'A1b2C3d4' * 5, 'sk-' + 'proj-' + 'Zy9xW8' * 7
        script = ('import os, sys\n'
                  'names = [k for k in ("GITHUB_TOKEN", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "DJANGO_SECRET_KEY", "PGPASSWD",\n'
                  '         "GOOGLE_APPLICATION_CREDENTIALS", "GIT_DIR") if k in os.environ]\n'
                  'print("tokenizer " + os.environ["TOKENIZER_PATH"])\n'
                  'print("env %s ci=%s color=%s prompt=%s" % (names, os.environ.get("CI"), os.environ.get("NO_COLOR"), os.environ.get("GIT_TERMINAL_PROMPT")))\n'
                  'print("leak " + os.environ["LEAKY"])\n'
                  'print("pattern " + "gh" + "p_" + "Q7" * 18)\n'
                  'sys.stdout.flush()\n'
                  'sys.stdout.buffer.write(b"\\x1b[31mred\\x1b[0m bell\\x07 caf\\xc3\\xa9\\n")\n') + CHECK
        d, _ = self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': script})
        env = dict(ENV, GITHUB_TOKEN=token, OPENAI_API_KEY=key, AWS_SECRET_ACCESS_KEY='aws-' + 'k' * 30, LEAKY=token,
                   DJANGO_SECRET_KEY='dj', PGPASSWD='pg', GOOGLE_APPLICATION_CREDENTIALS='creds.json', TOKENIZER_PATH='kept',
                   GIT_DIR=os.path.join(d, 'nowhere'))
        r = self.prove(d, env=env, command=COMMAND + [key])
        self.assertEqual(r['verdict'], 'proven')
        for s in (r['fail_before'], r['pass_after']):
            lines = s['excerpt'].split('\n')
            self.assertIn('env [] ci=1 color=1 prompt=0', lines)
            self.assertIn('leak [REDACTED]', lines)
            self.assertIn('tokenizer kept', lines)
            self.assertIn('pattern [REDACTED]', lines)
            self.assertIn('red bell caf[U+00E9]', lines)
            self.assertNotIn(token, s['excerpt'])
            self.assertNotIn(key, s['excerpt'])
        self.assertEqual(r['test_command'], '%s -B tests/check_calc.py [REDACTED]' % PY)
        self.assertNotIn(token, json.dumps(r))

    def test_the_timeout_kills_the_process_tree(self):
        beat_dir = tempfile.mkdtemp(prefix='gitbills-proof-beat-')
        self.made.append(beat_dir)
        beat = os.path.join(beat_dir, 'beat')
        hang = ('import subprocess, sys, time\n'
                'subprocess.Popen([sys.executable, "-c", "import os, time\\nwhile True:\\n    open(os.environ[\'BEAT\'], \'a\').write(\'x\')\\n'
                '    time.sleep(0.05)"])\n'
                'time.sleep(600)\n')
        d, git = self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': hang})
        r = self.prove(d, timeout=3, env=dict(ENV, BEAT=beat))
        self.assertEqual((r['verdict'], r['exit_code'], r['fail_before']['timed_out'], r['fail_before']['exit_code'], r['pass_after']),
                         ('timeout_before', 1, True, None, None))
        size = os.path.getsize(beat)
        self.assertGreater(size, 0, 'the grandchild ran')
        time.sleep(0.5)
        self.assertEqual(os.path.getsize(beat), size, 'and is dead')
        self.assertEqual(self.worktrees(git), 1)
        after = self.prove(self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': CHECK.replace(
            'sys.exit(0 if add(2, 3) == 5 else 1)', 'import time\nif add(2, 3) == 5:\n    time.sleep(600)\nsys.exit(1)')})[0], timeout=2)
        self.assertEqual((after['verdict'], after['fail_before']['exit_code'], after['pass_after']['timed_out']), ('timeout_after', 1, True))

    def test_bad_options_are_refused(self):
        d, _ = self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': CHECK})
        for kw, word in ((dict(command='python tests/check_calc.py'), 'command must be'), (dict(command=[]), 'command must be'),
                         (dict(command=['x'] * 33), 'command must be'), (dict(command=['python', 'a\0b']), 'command must be'),
                         (dict(timeout=0), 'timeout'), (dict(timeout=601), 'timeout'), (dict(timeout=True), 'timeout'),
                         (dict(timeout=1.5), 'timeout'), (dict(test_files='tests/check_calc.py'), 'test_files'), (dict(base='--all'), 'base'),
                         (dict(base='a..b'), 'base'), (dict(base=5), 'base'), (dict(command=['no-such-program-gitbills']), 'was not found on PATH'),
                         (dict(shell_command='echo', command=[PY]), 'command must be')):
            with self.assertRaises(GitBillsError, msg=repr(kw)) as e:
                self.prove(d, **kw)
            self.assertIn(word, e.exception.message)
        with self.assertRaises(GitBillsError) as e:
            self.prove(d, base='nope')
        self.assertEqual((e.exception.code, e.exception.message), ('git_failed', 'nope is not a commit here: fetch it.'))

    def test_cli_views_and_exit_codes(self):
        d, _ = self.scratch({'src/calc.py': FIXED, 'checks/verify.py': CHECK, 'tests/check_calc.py': CHECK})

        def run(argv):
            out, err = [], []
            code = main(argv, out=out.append, err=err.append, env=ENV, cwd=d)
            return code, '\n'.join(out), '\n'.join(err)

        code, out, err = run(['prove', '--base', 'main', '--json', '--test-file', 'checks/verify.py', '--test-file=tests/check_calc.py', '--', *COMMAND])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)['test_files'], ['checks/verify.py', 'tests/check_calc.py'])
        shell_cmd = '"%s" -B tests/check_calc.py' % PY
        code, out, err = run(['prove', '--base=main', '--repo', 'octo/repo', '--markdown', '--test', shell_cmd])
        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith('**GitBills Execution Proof (`gitbills-proof/1`):** `PROVEN`'))
        self.assertIn('<details><summary>Execution details &amp; reproduction (gitbills-proof/1)</summary>', out)
        self.assertIn('- Reproduce: `%s prove --base main --test %s`' % (UVX_COMMAND, json.dumps(shell_cmd)), out)
        self.assertIn('- Queue & receipt: https://gitbills.com/octo/repo\n\n```text\n', out)
        self.assertTrue(out.endswith('add(2, 3) is 5\n```\n\n</details>'), out)
        code, out, err = run(['prove', '--base', 'main', '--timeout', '30', '--', *COMMAND])
        self.assertEqual(code, 0, err)
        self.assertNotIn('<details>', out)
        self.assertTrue(out.endswith('\n  Fail-before:\n    | add(2, 3) is -1\n  Pass-after:\n    | add(2, 3) is 5'), out)
        for argv in (['prove'], ['prove', '--test', 'x', '--', 'y'], ['prove', '--timeout', '0', '--', 'x'], ['prove', '--timeout', 'abc', '--', 'x'],
                     ['prove', '--json', '--markdown', '--', 'x'], ['prove', 'stray', '--', 'x'], ['prove', '--'], ['prove', '--base', 'nope', '--', PY]):
            code, _, err = run(argv)
            self.assertEqual(code, 2, '%s: %s' % (argv, err))
            self.assertTrue(err.startswith('gitbills prove: '), err)
        self.assertEqual(run(['prove', '--help'])[0], 0)

    def test_mcp_tool(self):
        d, _ = self.scratch({'src/calc.py': FIXED, 'tests/check_calc.py': CHECK})

        def call(args):
            return handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'gitbills_prove', 'arguments': args}},
                                      ENV)['result']

        for args, word in (({'cwd': d, 'command': 'python tests/check_calc.py'}, 'command must be'), ({'cwd': 'relative', 'command': [PY]}, 'cwd must be'),
                           ({'cwd': d, 'command': [PY], 'shell': 'echo'}, 'Unknown argument shell'), ({'cwd': d}, 'command must be')):
            r = call(args)
            self.assertTrue(r['isError'])
            self.assertEqual(r['structuredContent']['error'], 'invalid_field')
            self.assertIn(word, r['structuredContent']['message'])
        ok = call({'cwd': d, 'command': COMMAND, 'base': 'main', 'timeout': 60})
        self.assertFalse(ok['isError'])
        self.assertEqual(ok['structuredContent']['verdict'], 'proven')
        self.assertEqual(json.loads(ok['content'][0]['text']), ok['structuredContent'])


if __name__ == '__main__':
    unittest.main()
