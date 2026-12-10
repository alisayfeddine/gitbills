import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {evaluatePreflight} from '../src/preflight.js';
import {formatPreflightJunit} from '../src/junit.js';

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

// Count `<testcase>` and `<failure>` elements, and assert the XML 1.0 prolog is present.
function parseJunit(xml) {
  assert.ok(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n'), 'XML prolog');
  const attr = re => [...xml.matchAll(re)].map(m => m[1]);
  return {
    tests: Number(xml.match(/<testsuite [^>]*tests="(\d+)"/)[1]),
    failures: Number(xml.match(/<testsuite [^>]*failures="(\d+)"/)[1]),
    cases: attr(/<testcase name="([^"]*)"/g),
    failureTypes: attr(/<failure type="([^"]*)"/g),
  };
}

test('formatPreflightJunit produces well-formed JUnit for all 6 golden cases', () => {
  for (const c of CASES) {
    const report = evaluatePreflight({diff: c.diff, policy: c.policy});
    const parsed = parseJunit(formatPreflightJunit(report));
    const violations = report.policy?.violations ?? [];
    const findings = report.signals.length + report.slop_reasons.length + violations.length;
    assert.equal(parsed.failures, findings, `${c.name}: one failure per finding`);
    assert.equal(parsed.tests, findings || 1, `${c.name}: a clean report still runs one case`);
    assert.equal(parsed.cases.length, parsed.tests, `${c.name}: one testcase per test`);
    assert.equal(parsed.failureTypes.length, findings, `${c.name}: failure type count`);
    const signals = new Set(report.signals.map(s => s.rule));
    for (const name of parsed.cases) {
      assert.ok(name === 'gitbills.preflight' || signals.has(name) || name === 'slop' || violations.includes(name),
        `${c.name}: unexpected testcase ${name}`);
    }
  }
});

test('formatPreflightJunit escapes XML and drops characters XML 1.0 forbids', () => {
  const report = {
    signals: [{rule: 'a&b', severity: 'warning', detail: '<x> "q" \'s\' \u0000\u0007\u001f\u0009\u000a\u000d'}],
    slop_reasons: ['a ]] > b'],
    policy: {violations: ['tabs\tok']},
  };
  const xml = formatPreflightJunit(report);
  assert.equal(xml.includes('\u0000'), false);
  assert.equal(xml.includes('\u0007'), false);
  assert.equal(xml.includes('\u001f'), false);
  assert.ok(xml.includes('name="a&amp;b"'));
  assert.ok(xml.includes('message="a ]] &gt; b"'));
  assert.ok(xml.includes('message="tabs\tok"'));
  assert.ok(xml.includes('&lt;x&gt; &quot;q&quot; &apos;s&apos;'));
  assert.ok(!/<failure[^>]*message="[^"]*[<>&](?![a-z]+;)/.test(xml));
});

test('gitbills preflight --junit is byte-identical between Node and Python across all 6 golden cases', () => {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  for (const c of CASES) {
    const jsXml = formatPreflightJunit(evaluatePreflight({diff: c.diff, policy: c.policy}));
    const pyCode = [
      'import json, sys',
      'sys.path.insert(0, "python")',
      'from gitbills.preflight import evaluate_preflight',
      'from gitbills.junit import format_preflight_junit',
      'inp = json.loads(sys.stdin.read())',
      'rep = evaluate_preflight(diff=inp["diff"], policy=inp["policy"])',
      'sys.stdout.write(format_preflight_junit(rep))',
    ].join('\n');
    const pyXml = execFileSync(py, ['-c', pyCode], {
      cwd: ROOT,
      input: JSON.stringify({diff: c.diff, policy: c.policy}),
      encoding: 'utf8',
    }).replace(/\r\n/g, '\n');
    assert.equal(jsXml, pyXml, `${c.name}: Node <-> Python JUnit byte mismatch`);
  }
});

test('CLI preflight --junit works identically in Node and Python', () => {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  const diff = CASES[0].diff;
  const jsOut = execFileSync(process.execPath, ['bin/gitbills.js', 'preflight', '--diff', '-', '--no-policy', '--junit'], {
    cwd: ROOT, input: diff, encoding: 'utf8',
  }).replace(/\r\n/g, '\n');
  const pyOut = execFileSync(py, ['-m', 'gitbills', 'preflight', '--diff', '-', '--no-policy', '--junit'], {
    cwd: ROOT, env: {...process.env, PYTHONPATH: path.join(ROOT, 'python')}, input: diff, encoding: 'utf8',
  }).replace(/\r\n/g, '\n');
  assert.equal(jsOut, pyOut);
  assert.equal(parseJunit(jsOut).failures, 0);
});

test('preflight --junit is mutually exclusive with the other formats and shows in --help', () => {
  const diff = CASES[0].diff;
  const cli = (...args) => {
    try {
      const out = execFileSync(process.execPath, ['bin/gitbills.js', 'preflight', '--diff', '-', '--no-policy', ...args], {
        cwd: ROOT, input: diff, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'],
      });
      return {code: 0, out};
    } catch (e) {
      return {code: e.status, out: String(e.stdout ?? ''), err: String(e.stderr ?? '')};
    }
  };
  const both = cli('--junit', '--sarif');
  assert.equal(both.code, 2);
  assert.match(both.err + both.out, /--/);
  assert.match(cli('--help').out, /--junit/);
});
