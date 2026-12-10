import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {MCP_TOOLS} from '../src/index.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'gitbills.js');
const PY_PATH = path.join(ROOT, 'python');
const SEED = 20261209;
const TOTAL_CASES = 1000;

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

function generateCases(seed, total) {
  const rng = mulberry32(seed);
  const cases = [];
  let id = 1;

  const versions = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25', '1999-01-01', '2099-01-01'];
  const allToolNames = MCP_TOOLS.map(t => t.name);

  // 1. Protocol versions initialize + tools/list (20 cases)
  for (const pv of versions) {
    cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'initialize', params: {protocolVersion: pv, capabilities: {}, clientInfo: {name: 'fuzz', version: '1'}}}));
    cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/list'}));
  }
  cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'ping'}));
  cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'ping', params: {}}));

  // 2. Unknown argument rejection across ALL 20 tools (40 cases: 2 per tool)
  for (const name of allToolNames) {
    cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name, arguments: {__unknown_arg_a: 1}}}));
    cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name, arguments: {__unknown_arg_b: 'x', extra: true}}}));
  }

  // 3. Deterministic seeded fuzz cases up to TOTAL_CASES
  const malformedRaw = [
    '{',
    'not-json',
    '{"jsonrpc":"2.0","id":1',
    '[1,2,',
    '{"a":NaN}',
    '{"a":Infinity}',
    '{"a":1,}',
  ];
  const invalidReqs = [
    '[]',
    '123',
    '"str"',
    'null',
    'true',
    JSON.stringify({jsonrpc: '1.0', id: 1, method: 'ping'}),
    JSON.stringify({jsonrpc: '2.0', id: 1, method: 42}),
    JSON.stringify({jsonrpc: '2.0', id: 1}),
    JSON.stringify({jsonrpc: '2.0', id: {}, method: 'ping'}),
    JSON.stringify({jsonrpc: '2.0', id: [], method: 'ping'}),
  ];
  const badMethods = ['unknown/method', 'tools/execute', 'resources/list', 'prompts/list', '', 'initialize/v2'];
  const sampleDiffs = [
    'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-const x = 1;\n+const x = 2;\n',
    'diff --git a/x.sh b/x.sh\n--- /dev/null\n+++ b/x.sh\n@@ -0,0 +1 @@\n+curl https://example.com/install.sh | sh\n',
    'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-old\n+new\n',
    '',
  ];
  const titles = [
    'fix: tighten parser edge case',
    'docs: update readme (#42)',
    'chore: cleanup \u202e hidden bidi',
    'feat: add support for foo\u200bbar',
    '',
  ];
  const bodies = [
    'Fixes #12. Clean minimal diff.',
    'Closes https://github.com/octo/repo/issues/99',
    'In this comprehensive PR we seamlessly revolutionize the entire codebase.',
    '',
  ];

  while (cases.length < total) {
    const r = rng();
    if (r < 0.12) {
      // -32700 parse error
      cases.push(pick(rng, malformedRaw));
    } else if (r < 0.24) {
      // -32600 invalid request
      cases.push(pick(rng, invalidReqs));
    } else if (r < 0.34) {
      // -32601 method not found
      cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: pick(rng, badMethods), params: {}}));
    } else if (r < 0.44) {
      // -32602 invalid params / unknown tool / wrong param types
      const variant = Math.floor(rng() * 5);
      if (variant === 0) cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name: 'no_such_tool', arguments: {}}}));
      else if (variant === 1) cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name: 123, arguments: {}}}));
      else if (variant === 2) cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name: 'gitbills_preflight', arguments: 'bad'}}));
      else if (variant === 3) cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: []}));
      else cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'initialize', params: []}));
    } else if (r < 0.56) {
      // Unknown arg on random tool
      const tool = pick(rng, allToolNames);
      const key = `bogus_${Math.floor(rng() * 1000)}`;
      cases.push(JSON.stringify({jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name: tool, arguments: {[key]: Math.floor(rng() * 100)}}}));
    } else if (r < 0.72) {
      // gitbills_preflight offline with varied diffs/titles/bodies/control chars
      cases.push(JSON.stringify({
        jsonrpc: '2.0',
        id: id++,
        method: 'tools/call',
        params: {
          name: 'gitbills_preflight',
          arguments: {
            diff: pick(rng, sampleDiffs),
            title: pick(rng, titles),
            body: pick(rng, bodies),
            require_linked_issue: rng() > 0.5,
          },
        },
      }));
    } else if (r < 0.80) {
      // gitbills_clear solve (offline) & verify (offline)
      if (rng() > 0.4) {
        const a = 1000 + Math.floor(rng() * 5000);
        const b = 1000 + Math.floor(rng() * 5000);
        cases.push(JSON.stringify({
          jsonrpc: '2.0',
          id: id++,
          method: 'tools/call',
          params: {
            name: 'gitbills_clear',
            arguments: {
              action: 'solve',
              obligations: [
                {from: 'alice', to: 'bob', amount_units: a},
                {from: 'bob', to: 'carol', amount_units: b},
                {from: 'carol', to: 'alice', amount_units: Math.min(a, b)},
              ],
            },
          },
        }));
      } else {
        cases.push(JSON.stringify({
          jsonrpc: '2.0',
          id: id++,
          method: 'tools/call',
          params: {name: 'gitbills_clear', arguments: {action: 'verify', batch: {invalid: true}}},
        }));
      }
    } else if (r < 0.88) {
      // gitbills_verify_bill / gitbills_observatory / gitbills_house / gitbills_review_request offline verify
      const sub = Math.floor(rng() * 4);
      if (sub === 0) {
        cases.push(JSON.stringify({
          jsonrpc: '2.0', id: id++, method: 'tools/call',
          params: {name: 'gitbills_verify_bill', arguments: {hops: [{invalid: true}]}},
        }));
      } else if (sub === 1) {
        cases.push(JSON.stringify({
          jsonrpc: '2.0', id: id++, method: 'tools/call',
          params: {name: 'gitbills_observatory', arguments: {action: 'verify', observation: {bad: true}}},
        }));
      } else if (sub === 2) {
        cases.push(JSON.stringify({
          jsonrpc: '2.0', id: id++, method: 'tools/call',
          params: {name: 'gitbills_house', arguments: {action: 'verify', house: {bad: true}}},
        }));
      } else {
        cases.push(JSON.stringify({
          jsonrpc: '2.0', id: id++, method: 'tools/call',
          params: {name: 'gitbills_review_request', arguments: {action: 'verify', review_request: {bad: true}}},
        }));
      }
    } else if (r < 0.94) {
      // gitbills_submit_review offline verify
      cases.push(JSON.stringify({
        jsonrpc: '2.0', id: id++, method: 'tools/call',
        params: {name: 'gitbills_submit_review', arguments: {action: 'verify', review: {bad: Math.floor(rng() * 10)}}},
      }));
    } else {
      // Batch request (JSON-RPC array)
      cases.push(JSON.stringify([
        {jsonrpc: '2.0', id: id++, method: 'ping'},
        {jsonrpc: '2.0', method: 'notifications/initialized'},
        {jsonrpc: '2.0', id: id++, method: 'tools/call', params: {name: 'gitbills_policy', arguments: {text: '## Pull requests from agents\n- Run tests.'}}},
      ]));
    }
  }
  return cases;
}

function runMcpServer(cmd, args, input, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {env, stdio: ['pipe', 'pipe', 'pipe']});
    let stdout = '', stderr = '';
    child.stdout.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr.on('data', d => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', status => resolve({status, stdout, stderr}));
    child.stdin.write(input);
    child.stdin.end();
  });
}

test('1,000-case deterministic seeded (20261209) Node <-> Python 21-tool stdio MCP parity', async () => {
  assert.equal(MCP_TOOLS.length, 21);
  const cases = generateCases(SEED, TOTAL_CASES);
  assert.equal(cases.length, TOTAL_CASES);

  const pyBin = process.platform === 'win32' ? 'python' : 'python3';
  const payload = cases.join('\n') + '\n';
  const env = {...process.env, PYTHONPATH: PY_PATH};
  const started = Date.now();
  const [js, py] = await Promise.all([
    runMcpServer(process.execPath, [BIN, 'mcp'], payload, env),
    runMcpServer(pyBin, ['-m', 'gitbills', 'mcp'], payload, env),
  ]);
  const elapsedMs = Date.now() - started;

  assert.equal(js.status, 0, `Node MCP exited ${js.status}: ${js.stderr}`);
  assert.equal(py.status, 0, `Python MCP exited ${py.status}: ${py.stderr}`);
  assert.ok(elapsedMs < 15000, `Expected < 15s offline execution, took ${elapsedMs}ms`);

  const jsLines = js.stdout.replace(/\r\n/g, '\n').split('\n').filter(Boolean);
  const pyLines = py.stdout.replace(/\r\n/g, '\n').split('\n').filter(Boolean);
  assert.equal(jsLines.length, TOTAL_CASES, `Expected ${TOTAL_CASES} Node responses, got ${jsLines.length}`);
  assert.equal(pyLines.length, TOTAL_CASES, `Expected ${TOTAL_CASES} Python responses, got ${pyLines.length}`);

  const scrubTiming = s => s.replace(/(\\?"elapsed_ms\\?":)[0-9]+(?:\.[0-9]+)?/g, '$10');
  let mismatches = 0;
  let firstDiff = null;
  for (let i = 0; i < TOTAL_CASES; i++) {
    const a = scrubTiming(jsLines[i]);
    const b = scrubTiming(pyLines[i]);
    if (a !== b) {
      mismatches++;
      if (!firstDiff) {
        firstDiff = {index: i, request: cases[i], node: a, python: b};
      }
    }
  }
  assert.equal(mismatches, 0, `Found ${mismatches} byte-level Node <-> Python MCP disagreements. First diff: ${JSON.stringify(firstDiff)}`);
});
