import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {PassThrough} from 'node:stream';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {main, serveMcp, MCP_TOOLS, PASSPORT_PROTOCOL, fetchPassport, formatPassportMarkdown, formatPassportTerminal} from '../src/index.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'gitbills.js');
const PY_PATH = path.join(ROOT, 'python');

const SAMPLE_PAYLOAD = {
  protocol: 'gitbills-standing/1',
  login: 'octocat',
  known: true,
  github_bound: true,
  verified_proofs_count: 7,
  stats: {merged_prs: 4},
  passport_badge_url: 'https://gitbills.com/badge/contributor/octocat.svg',
  passport_badge_markdown: '[![GitBills Credibility Passport](https://gitbills.com/badge/contributor/octocat.svg)](https://gitbills.com/octocat)',
};

function startMockServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const {port} = server.address();
      resolve({server, origin: `http://127.0.0.1:${port}`});
    });
  });
}

function runCmd(cmd, args, {env, input = null} = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {env, stdio: ['pipe', 'pipe', 'pipe']});
    let stdout = '', stderr = '';
    child.stdout.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr.on('data', d => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', status => resolve({status, stdout, stderr}));
    if (input !== null) child.stdin.write(input);
    child.stdin.end();
  });
}

function runMcp(lines, {env = {}, fetchImpl} = {}) {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks = [];
  output.on('data', c => chunks.push(c));
  const done = serveMcp({input, output, env, fetchImpl});
  for (const l of lines) input.write(l + '\n');
  input.end();
  return done.then(() => Buffer.concat(chunks).toString('utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)));
}

test('gitbills_passport is registered in MCP_TOOLS with readOnlyHint: true', () => {
  const tool = MCP_TOOLS.find(t => t.name === 'gitbills_passport');
  assert.ok(tool, 'gitbills_passport must be in MCP_TOOLS');
  assert.equal(tool.annotations.readOnlyHint, true);
  assert.deepEqual(tool.inputSchema.required, ['login']);
});

test('gitbills passport CLI (--markdown, --json, terminal) and MCP match Python byte-for-byte', async () => {
  const seen = [];
  const {server, origin} = await startMockServer((req, res) => {
    seen.push(req.url);
    if (req.url === '/contributors/octocat?format=json') {
      res.writeHead(200, {'content-type': 'application/json'});
      res.end(JSON.stringify(SAMPLE_PAYLOAD));
      return;
    }
    res.writeHead(404, {'content-type': 'application/json'});
    res.end(JSON.stringify({error: 'not_found'}));
  });
  try {
    const pyBin = process.platform === 'win32' ? 'python' : 'python3';
    const norm = s => s.replace(/\r\n/g, '\n');
    const env = {...process.env, GITBILLS_ORIGIN: origin, PYTHONPATH: PY_PATH};
    for (const flags of [[], ['--json'], ['--markdown']]) {
      const [js, py] = await Promise.all([
        runCmd(process.execPath, [BIN, 'passport', 'octocat', ...flags], {env}),
        runCmd(pyBin, ['-m', 'gitbills', 'passport', 'octocat', ...flags], {env}),
      ]);
      assert.equal(js.status, 0, js.stderr);
      assert.equal(py.status, 0, py.stderr);
      assert.equal(norm(js.stdout), norm(py.stdout), `CLI parity mismatch for flags ${flags.join(' ')}`);
    }
    const mdRes = await runCmd(process.execPath, [BIN, 'passport', 'octocat', '--markdown'], {env});
    assert.ok(mdRes.stdout.includes('[![GitBills Credibility Passport](https://gitbills.com/badge/contributor/octocat.svg)]('));
    assert.ok(mdRes.stdout.includes('GitHub bound (yes), 7 verified proof(s), 4 verified merge receipt(s).'));

    const reqLines = [
      JSON.stringify({jsonrpc: '2.0', id: 1, method: 'initialize', params: {protocolVersion: '2025-06-18'}}),
      JSON.stringify({jsonrpc: '2.0', id: 2, method: 'tools/call', params: {name: 'gitbills_passport', arguments: {login: 'octocat'}}}),
      JSON.stringify({jsonrpc: '2.0', id: 3, method: 'tools/call', params: {name: 'gitbills_passport', arguments: {login: '../etc/passwd'}}}),
    ].join('\n') + '\n';
    const [jsMcp, pyMcp] = await Promise.all([
      runCmd(process.execPath, [BIN, 'mcp'], {env, input: reqLines}),
      runCmd(pyBin, ['-m', 'gitbills', 'mcp'], {env, input: reqLines}),
    ]);
    assert.equal(jsMcp.status, 0, jsMcp.stderr);
    assert.equal(pyMcp.status, 0, pyMcp.stderr);
    assert.equal(norm(jsMcp.stdout), norm(pyMcp.stdout), 'MCP parity mismatch between Node and Python');
    const parsed = jsMcp.stdout.trim().split('\n').map(l => JSON.parse(l));
    assert.equal(parsed[1].result.isError, false);
    assert.equal(parsed[1].result.structuredContent.protocol, PASSPORT_PROTOCOL);
    assert.equal(parsed[1].result.structuredContent.github_bound, true);
    assert.equal(parsed[1].result.structuredContent.verified_proofs_count, 7);
    assert.equal(parsed[2].result.isError, true);
    assert.ok(seen.includes('/contributors/octocat?format=json'));
  } finally {
    server.close();
  }
});

test('gitbills passport rejects invalid logins (path traversal, control chars) with exit 2 and MCP isError: true', async () => {
  const badLogins = ['../etc/passwd', 'alice/bob', 'alice\nbob', 'alice\x00', '-leading', 'trailing-', ''];
  for (const bad of badLogins) {
    let out = '', err = '';
    const code = await main(['passport', bad], {
      out: s => { out += s; }, err: s => { err += s; }, env: {},
      fetchImpl: async () => { throw new Error('network should not be called'); },
    });
    assert.equal(code, 2, `Expected exit 2 for ${JSON.stringify(bad)}, got ${code}`);
    assert.equal(out, '');
    assert.ok(err.length > 0);
  }
  const answers = await runMcp([
    JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'gitbills_passport', arguments: {login: '../evil'}}}),
    JSON.stringify({jsonrpc: '2.0', id: 2, method: 'tools/call', params: {name: 'gitbills_passport', arguments: {login: 'bad\nlogin'}}}),
  ], {fetchImpl: async () => { throw new Error('network should not be called'); }});
  assert.equal(answers[0].result.isError, true);
  assert.equal(answers[1].result.isError, true);
});

test('fetchPassport normalizes fallback badge URL when server omits passport_badge_url', async () => {
  const p = await fetchPassport('@octocat', {
    origin: 'https://gitbills.com',
    fetchImpl: async url => {
      assert.equal(url, 'https://gitbills.com/contributors/octocat?format=json');
      return new Response(JSON.stringify({known: false, github_bound: false, verified_proofs_count: 0}), {
        status: 200,
        headers: {'content-type': 'application/json'},
      });
    },
  });
  assert.equal(p.login, 'octocat');
  assert.equal(p.passport_badge_url, 'https://gitbills.com/badge/contributor/octocat.svg');
  assert.equal(p.passport_badge_markdown, '[![GitBills Credibility Passport](https://gitbills.com/badge/contributor/octocat.svg)](https://gitbills.com/octocat)');
  assert.ok(formatPassportTerminal(p).includes('GitHub bound: no'));
  assert.ok(formatPassportMarkdown(p).startsWith('[![GitBills Credibility Passport](https://gitbills.com/badge/contributor/octocat.svg)](https://gitbills.com/octocat)'));
});
