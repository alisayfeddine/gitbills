import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {classifyProofFiles, proveCheckout} from '../src/prove.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function initGoRepo(tmpDir, {baseCode, headCode, headTest}) {
  const git = (...args) => execFileSync('git', args, {cwd: tmpDir, stdio: 'pipe'});
  git('init', '-b', 'main');
  git('config', 'user.name', 'tester');
  git('config', 'user.email', 'tester@example.com');
  fs.mkdirSync(path.join(tmpDir, 'pkg', 'testdata'), {recursive: true});
  fs.writeFileSync(path.join(tmpDir, 'go.mod'), 'module example.com/calc\n\ngo 1.22\n');
  fs.writeFileSync(path.join(tmpDir, 'pkg', 'calc.go'), baseCode);
  fs.writeFileSync(path.join(tmpDir, 'pkg', 'calc_test.go'), 'package calc\n// baseline\n');
  git('add', '.');
  git('commit', '-m', 'base');
  git('checkout', '-b', 'fix');
  fs.writeFileSync(path.join(tmpDir, 'pkg', 'calc.go'), headCode);
  fs.writeFileSync(path.join(tmpDir, 'pkg', 'calc_test.go'), headTest);
  fs.writeFileSync(path.join(tmpDir, 'pkg', 'testdata', 'expected.txt'), '4\n');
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

test('classifyProofFiles partitions Go *_test.go and testdata/ fixtures identically in Node and Python', () => {
  const paths = ['go.mod', 'pkg/calc.go', 'pkg/calc_test.go', 'internal/util_test.go', 'pkg/testdata/expected.txt', 'cmd/main.go'];
  const jsRes = classifyProofFiles(paths);
  assert.deepEqual(jsRes.test_files, ['pkg/calc_test.go', 'internal/util_test.go', 'pkg/testdata/expected.txt']);
  assert.deepEqual(jsRes.impl_files, ['go.mod', 'pkg/calc.go', 'cmd/main.go']);

  const py = process.platform === 'win32' ? 'python' : 'python3';
  const pyRes = JSON.parse(execFileSync(py, ['-c',
    'import json, sys; sys.path.insert(0, "python"); from gitbills.prove import classify_proof_files; '
    + 'print(json.dumps(classify_proof_files(json.loads(sys.stdin.read()))))',
  ], {cwd: ROOT, input: JSON.stringify(paths), encoding: 'utf8'}));
  assert.deepEqual(jsRes, pyRes);
});

test('gitbills prove Go vectors (proven, tautological_test, fix_failed) match Node <-> Python', async () => {
  const runnerScript = [
    'const fs = require("node:fs");',
    'const impl = fs.readFileSync("pkg/calc.go", "utf8");',
    'const tst = fs.readFileSync("pkg/calc_test.go", "utf8");',
    'const exp = fs.existsSync("pkg/testdata/expected.txt") ? fs.readFileSync("pkg/testdata/expected.txt", "utf8").trim() : "";',
    'if (tst.includes("ALWAYS_PASS")) process.exit(0);',
    'if (tst.includes("ALWAYS_FAIL")) process.exit(1);',
    'if (impl.includes("return a + b") && exp === "4") process.exit(0);',
    'process.exit(1);',
  ].join(' ');
  const cmd = [process.execPath, '-e', runnerScript];

  const scenarios = [
    {
      name: 'proven',
      baseCode: 'package calc\nfunc Add(a, b int) int { return a - b }\n',
      headCode: 'package calc\nfunc Add(a, b int) int { return a + b }\n',
      headTest: 'package calc\n// EXPECT_ADD\n',
      expectedVerdict: 'proven',
      expectedExit: 0,
    },
    {
      name: 'tautological_test',
      baseCode: 'package calc\nfunc Add(a, b int) int { return a - b }\n',
      headCode: 'package calc\nfunc Add(a, b int) int { return a + b }\n',
      headTest: 'package calc\n// ALWAYS_PASS\n',
      expectedVerdict: 'tautological_test',
      expectedExit: 1,
    },
    {
      name: 'fix_failed',
      baseCode: 'package calc\nfunc Add(a, b int) int { return a - b }\n',
      headCode: 'package calc\nfunc Add(a, b int) int { return a * b }\n',
      headTest: 'package calc\n// ALWAYS_FAIL\n',
      expectedVerdict: 'fix_failed',
      expectedExit: 1,
    },
  ];

  for (const sc of scenarios) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `gb-go-prove-${sc.name}-`));
    try {
      initGoRepo(tmp, sc);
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
