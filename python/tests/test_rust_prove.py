import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import vectors  # noqa: F401
from gitbills.prove import PROOF_PROTOCOL, classify_proof_files, prove_checkout


def _init_rust_repo(tmp, base_code, head_code, head_test):
    def git(*args):
        subprocess.run(['git', *args], cwd=tmp, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    git('init', '-b', 'main')
    git('config', 'user.name', 'tester')
    git('config', 'user.email', 'tester@example.com')
    os.makedirs(os.path.join(tmp, 'src'), exist_ok=True)
    os.makedirs(os.path.join(tmp, 'tests', 'fixtures'), exist_ok=True)
    os.makedirs(os.path.join(tmp, 'benches'), exist_ok=True)
    with open(os.path.join(tmp, 'Cargo.toml'), 'w', encoding='utf-8') as f:
        f.write('[package]\nname = "calc"\nversion = "0.1.0"\nedition = "2021"\n')
    with open(os.path.join(tmp, 'src', 'lib.rs'), 'w', encoding='utf-8') as f:
        f.write(base_code)
    with open(os.path.join(tmp, 'tests', 'integration.rs'), 'w', encoding='utf-8') as f:
        f.write('// baseline\n')
    git('add', '.')
    git('commit', '-m', 'base')
    git('checkout', '-b', 'fix')
    with open(os.path.join(tmp, 'src', 'lib.rs'), 'w', encoding='utf-8') as f:
        f.write(head_code)
    with open(os.path.join(tmp, 'tests', 'integration.rs'), 'w', encoding='utf-8') as f:
        f.write(head_test)
    with open(os.path.join(tmp, 'tests', 'fixtures', 'expected.txt'), 'w', encoding='utf-8') as f:
        f.write('4\n')
    with open(os.path.join(tmp, 'benches', 'calc_bench.rs'), 'w', encoding='utf-8') as f:
        f.write('// bench fixture\n')
    git('add', '.')
    git('commit', '-m', 'fix')


class RustProveTest(unittest.TestCase):
    def test_rust_test_classification(self):
        parts = classify_proof_files([
            'Cargo.toml',
            'Cargo.lock',
            'src/lib.rs',
            'src/main.rs',
            'src/calc_test.rs',
            'tests/integration.rs',
            'tests/fixtures/expected.txt',
            'benches/calc_bench.rs',
            'crates/core/src/math.rs',
            'crates/core/tests/api.rs',
        ])
        self.assertEqual(parts['test_files'], [
            'src/calc_test.rs',
            'tests/integration.rs',
            'tests/fixtures/expected.txt',
            'benches/calc_bench.rs',
            'crates/core/tests/api.rs',
        ])
        self.assertEqual(parts['impl_files'], [
            'Cargo.toml',
            'Cargo.lock',
            'src/lib.rs',
            'src/main.rs',
            'crates/core/src/math.rs',
        ])

    def test_rust_prove_verdicts(self):
        runner = (
            'import os, sys;'
            'impl = open("src/lib.rs").read();'
            'tst = open("tests/integration.rs").read();'
            'exp = open("tests/fixtures/expected.txt").read().strip() if os.path.exists("tests/fixtures/expected.txt") else "";'
            'sys.exit(0 if ("ALWAYS_PASS" in tst or ("ALWAYS_FAIL" not in tst and "a + b" in impl and exp == "4")) else 1)'
        )
        scenarios = [
            ('proven', 'pub fn add(a: i32, b: i32) -> i32 { a - b }\n',
             'pub fn add(a: i32, b: i32) -> i32 { a + b }\n', '// EXPECT_ADD\n', 'proven', 0),
            ('tautological_test', 'pub fn add(a: i32, b: i32) -> i32 { a - b }\n',
             'pub fn add(a: i32, b: i32) -> i32 { a + b }\n', '// ALWAYS_PASS\n', 'tautological_test', 1),
            ('fix_failed', 'pub fn add(a: i32, b: i32) -> i32 { a - b }\n',
             'pub fn add(a: i32, b: i32) -> i32 { a * b }\n', '// ALWAYS_FAIL\n', 'fix_failed', 1),
        ]
        for name, base_code, head_code, head_test, exp_verdict, exp_exit in scenarios:
            tmp = tempfile.mkdtemp(prefix='gb-py-rust-prove-')
            try:
                _init_rust_repo(tmp, base_code, head_code, head_test)
                res = prove_checkout(cwd=tmp, base='main', command=[sys.executable, '-c', runner])
                self.assertEqual(res['protocol'], PROOF_PROTOCOL, name)
                self.assertEqual(res['verdict'], exp_verdict, name)
                self.assertEqual(res['exit_code'], exp_exit, name)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
