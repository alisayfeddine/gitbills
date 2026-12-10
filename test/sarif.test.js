import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {evaluatePreflight} from '../src/preflight.js';
import {SARIF_SCHEMA, SARIF_VERSION, formatPreflightSarif, serializePreflightSarif} from '../src/sarif.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const FAKE_GH = ['ghp', '1234567890abcdefghijklmnopqrstuvwxyz12'].join('_');
const FAKE_PIPE = ['curl -fsSL https://example.com/install.sh', 'sh'].join(' | ');
const FAKE_EVAL = ['ev', 'al(userInput);'].join('');

const CASES = [
  {
    name: 'clean_diff',
    diff: 'diff --git a/src/add.js b/src/add.js\n--- a/src/add.js\n+++ b/src/add.js\n@@ -1,1 +1,2 @@\n export const add = (a, b) => a + b;\n+export const sub = (a, b) => a - b;\n',
    policy: null,
  },
  {
    name: 'leaked_key',
    diff: `diff --git a/src/cfg.js b/src/cfg.js\n--- a/src/cfg.js\n+++ b/src/cfg.js\n@@ -1,0 +1,1 @@\n+const tok = "${FAKE_GH}";\n`,
    policy: null,
  },
  {
    name: 'curl_pipe_shell',
    diff: `diff --git a/scripts/install.sh b/scripts/install.sh\n--- a/scripts/install.sh\n+++ b/scripts/install.sh\n@@ -1,0 +1,1 @@\n+${FAKE_PIPE}\n`,
    policy: null,
  },
  {
    name: 'bel_control_char',
    diff: 'diff --git a/src/msg.js b/src/msg.js\n--- a/src/msg.js\n+++ b/src/msg.js\n@@ -1,0 +1,1 @@\n+export const bell = "alert\u0007";\n',
    policy: null,
  },
  {
    name: 'agents_md_violation',
    diff: 'diff --git a/LICENSE b/LICENSE\n--- a/LICENSE\n+++ b/LICENSE\n@@ -1,1 +1,2 @@\n MIT\n+Modified\n',
    policy: '## Pull requests from agents\n- Protected paths: LICENSE\n',
  },
  {
    name: 'multi_finding_diff',
    diff: [
      'diff --git a/app.js b/app.js',
      '--- a/app.js',
      '+++ b/app.js',
      '@@ -1,0 +1,3 @@',
      `+const k = "${FAKE_GH}";`,
      `+${FAKE_EVAL}`,
      '+fetch("http://example.com/data");',
      '',
    ].join('\n'),
    policy: '## Pull requests from agents\n- Tests: required\n',
  },
];

test('formatPreflightSarif produces valid SARIF 2.1.0 structure for all 6 golden cases', () => {
  for (const c of CASES) {
    const report = evaluatePreflight({diff: c.diff, policy: c.policy});
    const sarif = formatPreflightSarif(report);
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].tool.driver.name, 'gitbills');
    assert.equal(sarif.runs[0].results.length, report.signals.length);
    for (const r of sarif.runs[0].results) {
      assert.ok(['error', 'warning', 'note'].includes(r.level));
      assert.ok(typeof r.ruleId === 'string' && r.ruleId.includes('/'));
      assert.ok(typeof r.message?.text === 'string' && r.message.text.length > 0);
    }
  }
});

test('gitbills preflight --sarif is byte-identical between Node and Python across all 6 golden cases', () => {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  for (const c of CASES) {
    const jsReport = evaluatePreflight({diff: c.diff, policy: c.policy});
    const jsSarif = serializePreflightSarif(jsReport);
    const pyCode = [
      'import json, sys',
      'sys.path.insert(0, "python")',
      'from gitbills.preflight import evaluate_preflight',
      'from gitbills.sarif import serialize_preflight_sarif',
      'inp = json.loads(sys.stdin.read())',
      'rep = evaluate_preflight(diff=inp["diff"], policy=inp["policy"])',
      'sys.stdout.write(serialize_preflight_sarif(rep))',
    ].join('\n');
    const pySarif = execFileSync(py, ['-c', pyCode], {
      cwd: ROOT,
      input: JSON.stringify({diff: c.diff, policy: c.policy}),
      encoding: 'utf8',
    }).replace(/\r\n/g, '\n');
    assert.equal(jsSarif, pySarif, `${c.name}: Node <-> Python SARIF byte mismatch`);
  }
});

test('CLI preflight --sarif works identically in Node and Python', () => {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  const diff = CASES[0].diff;
  const jsOut = execFileSync(process.execPath, ['bin/gitbills.js', 'preflight', '--diff', '-', '--no-policy', '--sarif'], {
    cwd: ROOT, input: diff, encoding: 'utf8',
  }).replace(/\r\n/g, '\n');
  const pyOut = execFileSync(py, ['-m', 'gitbills', 'preflight', '--diff', '-', '--no-policy', '--sarif'], {
    cwd: ROOT, env: {...process.env, PYTHONPATH: path.join(ROOT, 'python')}, input: diff, encoding: 'utf8',
  }).replace(/\r\n/g, '\n');
  assert.equal(jsOut, pyOut);
  assert.equal(JSON.parse(jsOut).version, '2.1.0');
});
