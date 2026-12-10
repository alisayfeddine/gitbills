import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {classifyProofFiles, proveCheckout} from '../src/prove.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function initRustRepo(tmpDir, {baseCode, headCode, headTest}) {
  const git = (...args) => execFileSync('git', args, {cwd: tmpDir, stdio: 'pipe'});
  git('init', '-b', 'main');
  git('config', 'user.name', 'tester');
  git('config', 'user.email', 'tester@example.com');
  fs.mkdirSync(path.join(tmpDir, 'src'), {recursive: true});
  fs.mkdirSync(path.join(tmpDir, 'tests', 'fixtures'), {recursive: true});
  fs.mkdirSync(path.join(tmpDir, 'benches'), {recursive: true});
  fs.writeFileSync(path.join(tmpDir, 'Cargo.toml'), '[package]\nname = "calc"\nversion = "0.1.0"\nedition = "2021"\n');
  fs.writeFileSync(path.join(tmpDir, 'src', 'lib.rs'), baseCode);
  fs.writeFileSync(path.join(tmpDir, 'tests', 'integration.rs'), '// baseline\n');
  git('add', '.');
  git('commit', '-m', 'base');
  git('checkout', '-b', 'fix');
  fs.writeFileSync(path.join(tmpDir, 'src', 'lib.rs'), headCode);
  fs.writeFileSync(path.join(tmpDir, 'tests', 'integration.rs'), headTest);
  fs.writeFileSync(path.join(tmpDir, 'tests', 'fixtures', 'expected.txt'), '4\n');
  fs.writeFileSync(path.join(tmpDir, 'benches', 'calc_bench.rs'), '// bench fixture\n');
  git('add', '.');
  git('commit', '-m', 'fix');
}

function runPythonProve(repoDir, cmd) {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  const code = [
    'import json, sys',
    'sys.path.insert(0, "python")',
    'from gitbills.prove import prove_checkout',
    'inp = json.loads(sys.stdin.read())',
    'res = prove_checkout(cwd=inp["cwd"], base="main", command=inp["cmd"])',
    'sys.stdout.write(json.dumps(res))',
  ].join('\n');
  return JSON.parse(execFileSync(py, ['-c', code], {
    cwd: ROOT,
    input: JSON.stringify({cwd: repoDir, cmd}),
    encoding: 'utf8',
  }));
}

function normalizeProof(p) {
  const out = {...p};
  if (out.fail_before) out.fail_before = {...out.fail_before, duration_ms: 0};
  if (out.pass_after) out.pass_after = {...out.pass_after, duration_ms: 0};
  out.markdown_receipt = out.markdown_receipt.replace(/\d+\.\ds\)/g, '0.0s)');
  return out;
}

test('classifyProofFiles partitions Rust tests/*.rs, benches/*.rs, tests/fixtures/**, and *_test.rs identically in Node and Python', () => {
  const paths = [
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
  ];
  const jsRes = classifyProofFiles(paths);
  assert.deepEqual(jsRes.test_files, [
    'src/calc_test.rs',
    'tests/integration.rs',
    'tests/fixtures/expected.txt',
    'benches/calc_bench.rs',
    'crates/core/tests/api.rs',
  ]);
  assert.deepEqual(jsRes.impl_files, [
    'Cargo.toml',
    'Cargo.lock',
    'src/lib.rs',
    'src/main.rs',
    'crates/core/src/math.rs',
  ]);

  const py = process.platform === 'win32' ? 'python' : 'python3';
  const pyRes = JSON.parse(execFileSync(py, ['-c',
    'import json, sys; sys.path.insert(0, "python"); from gitbills.prove import classify_proof_files; '
    + 'print(json.dumps(classify_proof_files(json.loads(sys.stdin.read()))))',
  ], {cwd: ROOT, input: JSON.stringify(paths), encoding: 'utf8'}));
  assert.deepEqual(jsRes, pyRes);
});

test('gitbills prove Rust vectors (proven, tautological_test, fix_failed) match Node <-> Python', async () => {
  const runnerScript = [
    'const fs = require("node:fs");',
    'const impl = fs.readFileSync("src/lib.rs", "utf8");',
    'const tst = fs.readFileSync("tests/integration.rs", "utf8");',
    'const exp = fs.existsSync("tests/fixtures/expected.txt") ? fs.readFileSync("tests/fixtures/expected.txt", "utf8").trim() : "";',
    'if (tst.includes("ALWAYS_PASS")) process.exit(0);',
    'if (tst.includes("ALWAYS_FAIL")) process.exit(1);',
    'if (impl.includes("a + b") && exp === "4") process.exit(0);',
    'process.exit(1);',
  ].join(' ');
  const cmd = [process.execPath, '-e', runnerScript];

  const scenarios = [
    {
      name: 'proven',
      baseCode: 'pub fn add(a: i32, b: i32) -> i32 { a - b }\n',
      headCode: 'pub fn add(a: i32, b: i32) -> i32 { a + b }\n',
      headTest: '// EXPECT_ADD\n#[test] fn it_adds() { assert_eq!(calc::add(2, 2), 4); }\n',
      expectedVerdict: 'proven',
      expectedExit: 0,
    },
    {
      name: 'tautological_test',
      baseCode: 'pub fn add(a: i32, b: i32) -> i32 { a - b }\n',
      headCode: 'pub fn add(a: i32, b: i32) -> i32 { a + b }\n',
      headTest: '// ALWAYS_PASS\n#[test] fn trivial() { assert!(true); }\n',
      expectedVerdict: 'tautological_test',
      expectedExit: 1,
    },
    {
      name: 'fix_failed',
      baseCode: 'pub fn add(a: i32, b: i32) -> i32 { a - b }\n',
      headCode: 'pub fn add(a: i32, b: i32) -> i32 { a * b }\n',
      headTest: '// ALWAYS_FAIL\n#[test] fn still_broken() { assert_eq!(calc::add(2, 3), 5); }\n',
      expectedVerdict: 'fix_failed',
      expectedExit: 1,
    },
  ];

  for (const sc of scenarios) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `gb-rust-prove-${sc.name}-`));
    try {
      initRustRepo(tmp, sc);
      const jsProof = await proveCheckout({cwd: tmp, base: 'main', command: cmd});
      const pyProof = runPythonProve(tmp, cmd);
      assert.equal(jsProof.verdict, sc.expectedVerdict, sc.name);
      assert.equal(jsProof.exit_code, sc.expectedExit, sc.name);
      assert.equal(jsProof.protocol, 'gitbills-proof/1', sc.name);
      assert.deepEqual(normalizeProof(jsProof), normalizeProof(pyProof), `${sc.name}: Node <-> Python proof mismatch`);
    } finally {
      fs.rmSync(tmp, {recursive: true, force: true});
    }
  }
});
