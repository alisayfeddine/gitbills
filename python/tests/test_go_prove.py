import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import vectors  # noqa: F401
from gitbills.prove import PROOF_PROTOCOL, classify_proof_files, prove_checkout


def _init_go_repo(tmp, base_code, head_code, head_test):
    def git(*args):
        subprocess.run(['git', *args], cwd=tmp, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    git('init', '-b', 'main')
    git('config', 'user.name', 'tester')
    git('config', 'user.email', 'tester@example.com')
    os.makedirs(os.path.join(tmp, 'pkg', 'testdata'), exist_ok=True)
    with open(os.path.join(tmp, 'go.mod'), 'w', encoding='utf-8') as f:
        f.write('module example.com/calc\n\ngo 1.22\n')
    with open(os.path.join(tmp, 'pkg', 'calc.go'), 'w', encoding='utf-8') as f:
        f.write(base_code)
    with open(os.path.join(tmp, 'pkg', 'calc_test.go'), 'w', encoding='utf-8') as f:
        f.write('package calc\n// baseline\n')
    git('add', '.')
    git('commit', '-m', 'base')
    git('checkout', '-b', 'fix')
    with open(os.path.join(tmp, 'pkg', 'calc.go'), 'w', encoding='utf-8') as f:
        f.write(head_code)
    with open(os.path.join(tmp, 'pkg', 'calc_test.go'), 'w', encoding='utf-8') as f:
        f.write(head_test)
    with open(os.path.join(tmp, 'pkg', 'testdata', 'expected.txt'), 'w', encoding='utf-8') as f:
        f.write('4\n')
    git('add', '.')
    git('commit', '-m', 'fix')


class GoProveTest(unittest.TestCase):
    def test_go_test_classification(self):
        parts = classify_proof_files([
            'go.mod', 'pkg/calc.go', 'pkg/calc_test.go', 'internal/util_test.go', 'pkg/testdata/expected.txt',
        ])
        self.assertEqual(parts['test_files'], ['pkg/calc_test.go', 'internal/util_test.go', 'pkg/testdata/expected.txt'])
        self.assertEqual(parts['impl_files'], ['go.mod', 'pkg/calc.go'])

    def test_go_prove_verdicts(self):
        runner = (
            'import os, sys;'
            'impl = open("pkg/calc.go").read();'
            'tst = open("pkg/calc_test.go").read();'
            'exp = open("pkg/testdata/expected.txt").read().strip() if os.path.exists("pkg/testdata/expected.txt") else "";'
            'sys.exit(0 if ("ALWAYS_PASS" in tst or ("ALWAYS_FAIL" not in tst and "return a + b" in impl and exp == "4")) else 1)'
        )
        scenarios = [
            ('proven', 'package calc\nfunc Add(a, b int) int { return a - b }\n',
             'package calc\nfunc Add(a, b int) int { return a + b }\n', 'package calc\n// EXPECT\n', 'proven', 0),
            ('tautological_test', 'package calc\nfunc Add(a, b int) int { return a - b }\n',
             'package calc\nfunc Add(a, b int) int { return a + b }\n', 'package calc\n// ALWAYS_PASS\n', 'tautological_test', 1),
            ('fix_failed', 'package calc\nfunc Add(a, b int) int { return a - b }\n',
             'package calc\nfunc Add(a, b int) int { return a * b }\n', 'package calc\n// ALWAYS_FAIL\n', 'fix_failed', 1),
        ]
        for name, base_code, head_code, head_test, exp_verdict, exp_exit in scenarios:
            tmp = tempfile.mkdtemp(prefix='gb-py-go-prove-')
            try:
                _init_go_repo(tmp, base_code, head_code, head_test)
                res = prove_checkout(cwd=tmp, base='main', command=[sys.executable, '-c', runner])
                self.assertEqual(res['protocol'], PROOF_PROTOCOL, name)
                self.assertEqual(res['verdict'], exp_verdict, name)
                self.assertEqual(res['exit_code'], exp_exit, name)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
