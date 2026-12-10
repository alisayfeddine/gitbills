import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {Readable} from 'node:stream';
import {execFileSync, spawn} from 'node:child_process';
import {ROOT} from './helpers.js';
import {serveMcp, handleMcpMessage, MCP_TOOLS, MCP_VERSIONS, asciiJson, VERSION, signEndorsementHop, endorseHopDigest,
  signBillPost, signBillClaim, signScoutBillPost, signAttestation, formatAttestationTrailer,
  solveMultilateralClearing} from '../src/index.js';

const MAX = 8_388_608;
const DIFF = ['diff --git a/src/x.js b/src/x.js', 'new file mode 100644', '--- /dev/null', '+++ b/src/x.js', '@@ -0,0 +1,1 @@',
  '+const v = eval(input);', ''].join('\n');
const POLICY = '## Pull requests from agents\n- Max files changed: 3\n- Tests: required for code changes\n';
const hasGit = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();
const noNetwork = async () => { throw new Error('no network in tests'); };

/** Serve `chunks` (strings or buffers, fed one by one) and return {code, out} with the raw output. */
async function serve(chunks, {env = {}, fetchImpl = noNetwork} = {}) {
  const out = [];
  const code = await serveMcp({input: Readable.from(chunks.map(c => Buffer.from(c))), output: {write: s => out.push(s)},
    env: {PATH: process.env.PATH ?? '', ...env}, fetchImpl});
  return {code, out: out.join('')};
}
const lines = out => out.split('\n').filter(Boolean).map(l => JSON.parse(l));
const rpc = (id, method, params) => JSON.stringify(params === undefined ? {jsonrpc: '2.0', id, method} : {jsonrpc: '2.0', id, method, params});
const call = (id, name, args) => rpc(id, 'tools/call', {name, arguments: args});
const framed = body => `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;
function unframe(out) {
  const msgs = [];
  for (let rest = out; rest.length;) {
    const m = /^Content-Length: (\d+)\r\n\r\n/.exec(rest);
    assert.ok(m, `framed: ${rest.slice(0, 40)}`);
    msgs.push(JSON.parse(rest.slice(m[0].length, m[0].length + Number(m[1]))));
    rest = rest.slice(m[0].length + Number(m[1]));
  }
  return msgs;
}

test('newline JSON-RPC: initialize, notifications, ping, tools/list and protocol errors', async () => {
  const {code, out} = await serve([[
    rpc(1, 'initialize', {protocolVersion: '2025-03-26', capabilities: {}, clientInfo: {name: 't', version: '1'}}),
    JSON.stringify({jsonrpc: '2.0', method: 'notifications/initialized'}),
    JSON.stringify({jsonrpc: '2.0', method: 'notifications/cancelled', params: {requestId: 1}}),
    rpc('a', 'ping'), rpc(2, 'tools/list'), '', '   ', '{not json', rpc(3, 'resources/list'),
    JSON.stringify({jsonrpc: '2.0', id: 4, result: {}}), JSON.stringify({id: 5, method: 'ping'}), '7', JSON.stringify({jsonrpc: '2.0', id: {}, method: 'ping'}),
    rpc(6, 'tools/call', {name: 'nope'}), rpc(7, 'tools/call', {name: 'gitbills_policy', arguments: [1]}), rpc(8, 'ping', 'x'),
    rpc(9, 'initialize', {protocolVersion: '1999-01-01'}), rpc(10, 'initialize', {protocolVersion: '2024-11-05'}),
  ].join('\n') + `\n${rpc(11, 'ping')}`]);
  assert.equal(code, 0);
  assert.ok(!out.includes('"id":11'), 'a message is a line: an unterminated tail at the end of the input is none');
  assert.ok(out.endsWith('\n') && !out.includes('\r'));
  const r = lines(out);
  assert.deepEqual(r[0], {jsonrpc: '2.0', id: 1, result: {protocolVersion: '2025-03-26', capabilities: {tools: {listChanged: false}},
    serverInfo: {name: 'gitbills', title: 'GitBills', version: VERSION}, instructions: r[0].result.instructions}});
  assert.deepEqual(r[1], {jsonrpc: '2.0', id: 'a', result: {}});
  assert.deepEqual(r[2].result.tools.map(t => t.name), ['gitbills_preflight', 'gitbills_policy', 'gitbills_triage', 'gitbills_standing',
    'gitbills_passport', 'gitbills_prove', 'gitbills_verify_bill', 'gitbills_credit', 'gitbills_bills', 'gitbills_attest', 'gitbills_clear',
    'gitbills_challenge', 'gitbills_scout', 'gitbills_worker_feed', 'gitbills_par_scorecard',
    'gitbills_observatory', 'gitbills_verify_request', 'gitbills_house', 'gitbills_agent_index',
    'gitbills_review_request', 'gitbills_submit_review']);
  for (const t of r[2].result.tools) {
    assert.equal(t.inputSchema.type, 'object');
    assert.equal(t.inputSchema.additionalProperties, false);
    assert.equal(t.annotations.readOnlyHint,
      !['gitbills_prove', 'gitbills_clear', 'gitbills_challenge', 'gitbills_scout', 'gitbills_worker_feed',
        'gitbills_par_scorecard', 'gitbills_verify_request', 'gitbills_house',
        'gitbills_review_request', 'gitbills_submit_review'].includes(t.name));
    assert.equal(t.annotations.destructiveHint, false);
    assert.equal(t.annotations.openWorldHint, !['gitbills_preflight', 'gitbills_prove', 'gitbills_verify_bill'].includes(t.name));
  }
  assert.deepEqual(r.slice(3).map(x => [x.id, x.error?.code ?? null]), [[null, -32700], [3, -32601], [5, -32600], [null, -32600], [null, -32600],
    [6, -32602], [7, -32602], [8, -32602], [9, null], [10, null]]);
  assert.equal(r[8].error.message, 'Unknown tool: nope');
  assert.equal(r[11].result.protocolVersion, MCP_VERSIONS[0], 'an unknown version gets the newest');
  assert.equal(r[12].result.protocolVersion, '2024-11-05');
});

test('batches (2025-03-26): one array of answers, notifications left out; an empty batch is an invalid request', async () => {
  const {out} = await serve([`[${rpc(1, 'ping')},{"jsonrpc":"2.0","method":"notifications/initialized"},5]\n[]\n`
    + '[{"jsonrpc":"2.0","method":"notifications/initialized"}]\n']);
  assert.deepEqual(lines(out), [[{jsonrpc: '2.0', id: 1, result: {}}, {jsonrpc: '2.0', id: null, error: {code: -32600, message: 'Invalid Request'}}],
    {jsonrpc: '2.0', id: null, error: {code: -32600, message: 'Invalid Request'}}]);
});

test('tools/call: offline preflight and policy, checked arguments, results as structured content and its JSON', async () => {
  const {out} = await serve([[
    call(1, 'gitbills_preflight', {diff: DIFF, title: 'feat: x', repo: 'Octo/Repo', pr: 5}),
    call(2, 'gitbills_policy', {text: POLICY}),
    call(3, 'gitbills_preflight', {diff: DIFF, policy: POLICY}),
    call(4, 'gitbills_preflight', {}), call(5, 'gitbills_preflight', {diff: DIFF, cwd: '/x'}), call(6, 'gitbills_preflight', {diff: DIFF, x: 1}),
    call(7, 'gitbills_preflight', {cwd: 'relative/dir'}), call(8, 'gitbills_preflight', {diff: DIFF, base: 'main'}),
    call(9, 'gitbills_preflight', {diff: DIFF, pr: 0}), call(10, 'gitbills_policy', {text: 5}), call(11, 'gitbills_triage', {repo: 'a/b', limit: 21}),
    call(12, 'gitbills_standing', {login: 'bad_login'}), call(13, 'gitbills_preflight', {diff: 7}),
    call(14, 'gitbills_preflight', {cwd: os.tmpdir(), policy: POLICY}), call(15, 'gitbills_preflight', {diff: '', title: null}),
  ].join('\n') + '\n'], {env: {GITBILLS_ORIGIN: 'http://127.0.0.1:9'}});
  const r = lines(out);
  for (const x of r) assert.equal(x.result.content[0].text, asciiJson(x.result.structuredContent, 0));
  const report = r[0].result.structuredContent;
  assert.equal(r[0].result.isError, false, 'a blocked change is an answer, not an error');
  assert.equal(report.protocol, 'gitbills-preflight/1');
  assert.equal(report.verdict, 'blocked_security');
  assert.equal(report.receipt_url, 'http://127.0.0.1:9/octo/repo/pull/5');
  assert.match(report.markdown_receipt, /^\*\*GitBills preflight:\*\* `blocked_security`/);
  assert.equal(r[1].result.structuredContent.found, true);
  assert.equal(r[1].result.structuredContent.rules.max_files_changed, 3);
  assert.equal(r[1].result.structuredContent.source, 'text');
  assert.equal(r[2].result.structuredContent.policy.found, true);
  assert.equal(r[14].result.structuredContent.verdict, 'empty_diff');
  const errors = r.slice(3, 14).map(x => [x.id, x.result.isError, x.result.structuredContent.error]);
  assert.deepEqual(errors, [[4, true, 'invalid_field'], [5, true, 'invalid_field'], [6, true, 'invalid_field'], [7, true, 'invalid_field'],
    [8, true, 'invalid_field'], [9, true, 'invalid_pr'], [10, true, 'invalid_field'], [11, true, 'invalid_field'], [12, true, 'invalid_login'],
    [13, true, 'invalid_diff'], [14, true, 'invalid_field']]);
  assert.equal(r[5].result.structuredContent.message, 'Unknown argument x.');
});

test('one message at most 8 MiB: an oversized line is answered once and skipped, and the next one still runs', async () => {
  const big = `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"${'a'.repeat(MAX)}"}}`;
  const {out} = await serve([big.slice(0, 5_000_000), big.slice(5_000_000), `\n${rpc(2, 'ping')}\n`]);
  assert.deepEqual(lines(out), [{jsonrpc: '2.0', id: null, error: {code: -32600, message: `Invalid Request: over ${MAX} bytes`}},
    {jsonrpc: '2.0', id: 2, result: {}}]);
  const whole = await serve([`${big}\n${rpc(3, 'ping')}\n`]);
  assert.deepEqual(lines(whole.out).map(x => x.id), [null, 3]);
});

test('any chunking gives the same answers, byte for byte', async () => {
  const text = [rpc(1, 'initialize', {protocolVersion: '2025-06-18'}), rpc(2, 'tools/list'), call(3, 'gitbills_policy', {text: POLICY}), 'x'].join('\r\n') + '\r\n';
  const whole = await serve([text]);
  const bytes = await serve([...Buffer.from(text)].map(b => Buffer.from([b])));
  assert.equal(bytes.out, whole.out);
  assert.equal(lines(whole.out).length, 4);
});

test('Content-Length framing: told apart by the first byte, answered framed, oversized bodies skipped', async () => {
  const body = rpc(1, 'initialize', {protocolVersion: '2024-11-05'});
  const big = 'x'.repeat(MAX + 1);
  const input = `\r\n${framed(body)}Content-Length: ${MAX + 1}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n${big}`
    + `content-length:${Buffer.byteLength(rpc(2, 'ping'))}\r\n\r\n${rpc(2, 'ping')}\r\n${framed(JSON.stringify({jsonrpc: '2.0', method: 'notifications/initialized'}))}`
    + framed(call(3, 'gitbills_preflight', {diff: DIFF}));
  const chunks = [];
  for (let i = 0; i < input.length; i += 700_001) chunks.push(input.slice(i, i + 700_001));
  const {code, out} = await serve(chunks);
  assert.equal(code, 0);
  const msgs = unframe(out);
  assert.deepEqual(msgs.map(m => [m.id, m.error?.code ?? null]), [[1, null], [null, -32600], [2, null], [3, null]]);
  assert.equal(msgs[0].result.protocolVersion, '2024-11-05');
  assert.equal(msgs[3].result.structuredContent.verdict, 'blocked_security');
  const broken = await serve([`${framed(rpc(1, 'ping'))}Content-Type: text/plain\r\n\r\n${rpc(2, 'ping')}`]);
  assert.equal(broken.code, 1, 'nothing after a header block without Content-Length can be framed');
  assert.deepEqual(unframe(broken.out).map(m => [m.id, m.error?.code ?? null]), [[1, null], [null, -32700]]);
  const bad = await serve([framed('{oops')]);
  assert.equal(unframe(bad.out)[0].error.code, -32700);
});

test('triage, policy and standing tools answer what their commands print with --json', async () => {
  const sha = 'b'.repeat(40);
  const seen = [];
  const fetchImpl = async (url, opts) => {
    const u = new URL(String(url));
    seen.push(`${opts?.method ?? 'GET'} ${u.host}${u.pathname}`);
    const json = (status, body) => new Response(JSON.stringify(body), {status, headers: {'content-type': 'application/json'}});
    if (u.pathname === '/pilot/v1/gate/triage-repo') {
      assert.deepEqual(JSON.parse(opts.body), {repo: 'octo/repo', limit: 3});
      return json(200, {buckets: {newcomers_awaiting_vouch: [2]}, prs: [{pr_number: 2, title: 'fix', author: 'newbie', bucket: 'newcomers_awaiting_vouch'}]});
    }
    if (u.pathname === '/repos/octo/repo/pulls/2') return json(200, {head: {sha}});
    if (u.pathname === '/repos/octo/repo/contents/AGENTS.md') return json(200, {type: 'file', encoding: 'base64', content: Buffer.from(POLICY).toString('base64')});
    if (u.pathname === '/search/issues') {
      const q = u.searchParams.get('q');
      return json(200, {total_count: q.includes('is:merged') ? 1 : q.includes('is:unmerged') ? 9 : 20, incomplete_results: q.includes('created'),
        items: q.includes('is:merged') ? [{repository_url: 'https://api.github.com/repos/a/b'}] : []});
    }
    return json(404, {});
  };
  const {out} = await serve([[call(1, 'gitbills_triage', {repo: 'Octo/Repo', limit: 3}), call(2, 'gitbills_policy', {repo: 'octo/repo'}),
    call(3, 'gitbills_standing', {login: '@octo-cat'})].join('\n') + '\n'], {fetchImpl, env: {GITHUB_TOKEN: 't0k'}});
  const [triage, policy, standing] = lines(out).map(x => x.result.structuredContent);
  assert.equal(triage.protocol, 'gitbills-triage/1');
  assert.equal(triage.buckets.needs_vouch[0].vouch_command, `/gitbills vouch ${sha}`);
  assert.equal(policy.found, true);
  assert.equal(policy.source, 'https://github.com/octo/repo/blob/HEAD/AGENTS.md');
  assert.equal(policy.server, null);
  assert.deepEqual({...standing, passport: null}, {protocol: 'gitbills-standing/2', login: 'octo-cat', profile_url: 'https://gitbills.com/contributors/octo-cat',
    tier: 'high_volume_low_merge', external_merged: 1, external_closed_unmerged: 9, external_merge_rate: 0.1, recent_7d_prs: 20, burst_warning: true,
    top_repos: [{repo: 'a/b', merged: 1}], incomplete_results: true, passport: null});
  assert.ok(seen.includes('GET api.github.com/search/issues') && seen.includes('POST gitbills.com/pilot/v1/gate/triage-repo'));
});

test('handleMcpMessage leaves notifications and client responses unanswered, and never throws', async () => {
  assert.equal(await handleMcpMessage({jsonrpc: '2.0', method: 'tools/call'}), null);
  assert.equal(await handleMcpMessage({jsonrpc: '2.0', id: 1, result: {}}), null);
  assert.equal(await handleMcpMessage({jsonrpc: '2.0', id: 1, error: {code: 1}}), null);
  assert.deepEqual(await handleMcpMessage(null), {jsonrpc: '2.0', id: null, error: {code: -32600, message: 'Invalid Request'}});
  assert.deepEqual(await handleMcpMessage({jsonrpc: '1.0', id: 1, method: 'ping'}), {jsonrpc: '2.0', id: 1, error: {code: -32600, message: 'Invalid Request'}});
  assert.equal(MCP_TOOLS.length, 21);
});

test('gitbills_preflight with cwd checks a git checkout offline, against its base, as preflight does', {skip: !hasGit && 'git is not installed'}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-mcp-'));
  const git = (...args) => execFileSync('git', args, {cwd: dir, stdio: ['ignore', 'pipe', 'ignore']});
  git('init', '-q', '-b', 'main');
  for (const [k, v] of [['user.email', 'test@example.invalid'], ['user.name', 'Test'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) git('config', k, v);
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), POLICY);
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  git('checkout', '-q', '-b', 'feature');
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src', 'calc.js'), 'export const run = s => eval(s);\n');
  git('add', '.');
  git('commit', '-q', '-m', 'calc');
  const {out} = await serve([[call(1, 'gitbills_preflight', {cwd: dir, base: 'main', title: 'feat: calc'}),
    call(2, 'gitbills_preflight', {cwd: dir}), call(3, 'gitbills_preflight', {cwd: path.join(dir, 'missing')})].join('\n') + '\n'],
  {env: {SystemRoot: process.env.SystemRoot ?? ''}});
  const [based, noBase, missing] = lines(out).map(x => x.result);
  assert.equal(based.isError, false);
  assert.equal(based.structuredContent.verdict, 'blocked_security');
  assert.equal(based.structuredContent.policy.source, 'main:AGENTS.md', 'the policy as the base commit holds it');
  assert.ok(based.structuredContent.policy.violations.includes('tests_required'));
  assert.deepEqual([noBase.isError, noBase.structuredContent.error], [true, 'git_failed']);
  assert.match(noBase.structuredContent.message, /could not tell the pull request base/);
  assert.deepEqual([missing.isError, missing.structuredContent.error], [true, 'invalid_field']);
});

test('bin/gitbills.js mcp serves standard input until it ends', async () => {
  const r = await runServer(process.execPath, [path.join(ROOT, 'bin/gitbills.js'), 'mcp'], `${rpc(1, 'ping')}\n${rpc(2, 'tools/list')}\n`, process.env);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(lines(r.out).map(x => x.id), [1, 2]);
  assert.equal(r.err, '');
});

function runServer(cmd, args, input, env) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, {env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true});
    const out = [], err = [];
    p.stdout.on('data', d => out.push(d));
    p.stderr.on('data', d => err.push(d));
    p.on('error', reject);
    p.on('close', code => resolve({code, out: Buffer.concat(out).toString('latin1'), err: Buffer.concat(err).toString('utf8')}));
    p.stdin.end(input);
  });
}

function pythonCmd() {
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      const v = execFileSync(c, ['-c', 'import sys; print(sys.version_info >= (3, 10))'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      if (v.trim() === 'True') return c;
    } catch { /* try the next */ }
  }
  return null;
}

test('the Node and Python servers answer the same session byte for byte, network tools included', {skip: !pythonCmd() && 'python is not installed'}, async () => {
  const sha = 'c'.repeat(40);
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const json = (status, body) => { res.writeHead(status, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    if (u.pathname === '/pilot/v1/gate/triage-repo') {
      return json(200, {summary: {total_scanned: 2}, buckets: {ready_for_review: [1], newcomers_awaiting_vouch: [2]}, prs: [
        {pr_number: 1, title: `docs: a${String.fromCharCode(0x202e)}b`, author: 'alice', bucket: 'ready_for_review'},
        {pr_number: 2, title: 'fix: b', author: 'newbie', bucket: 'newcomers_awaiting_vouch'}]});
    }
    if (u.pathname === '/repos/octo/repo/pulls/2') return json(200, {head: {sha}});
    if (u.pathname === '/repos/octo/repo/contents/AGENTS.md') return json(200, {type: 'file', encoding: 'base64', content: Buffer.from(POLICY).toString('base64')});
    if (u.pathname === '/search/issues') {
      const q = u.searchParams.get('q');
      return json(200, {total_count: q.includes('is:merged') ? 7 : q.includes('is:unmerged') ? 3 : 2, incomplete_results: false,
        items: q.includes('is:merged') ? ['x/y', 'X/Y', 'p/q'].map(r => ({repository_url: `https://api.github.com/repos/${r}`})) : []});
    }
    if (u.pathname === '/contributors/octo-cat') {
      return json(200, {protocol: 'gitbills-standing/1', known: true, vouch_line_capacity: 2, circuit_breaker: {tripped: false},
        stats: {merged_prs: 1, scouted_merged_prs: 2, scouted_rejected_prs: 1, adverse_rate: 0.3333}, merge_receipts: [{repo: 'x/y', pr_number: 4}]});
    }
    if (u.pathname === '/credit') {
      return json(200, {protocol: 'gitbills-credit/1', circulation: {chain_count: 1, independent_chains: 1, hop_count: 3, closed_loops: 1,
        total_face_micro_credits: 100000, total_endorsed_micro_credits: 300000, chains: [{chain_id: 'vend_0102030405060708',
          origin_ref: 'octo/repo#1', hop_count: 3, parties: ['alice', 'bob', 'carol', 'alice'], current_holder: 'alice',
          face_micro_credits: 100000, total_endorsed_micro_credits: 300000, velocity_multiplier: 3, loop_closed: true}]},
      acceptance_houses: {summary: {underwriter_count: 1, total_vouches: 5, total_merged: 5, total_resolved: 5,
        total_verified_slop_defaults: 0, suspended_underwriters: 0}, independent: {underwriters: [{underwriter_handle: 'alice-house',
          vouch_count: 5, merge_rate_pct: 100, realized_default_bps: 0, circuit_breaker_status: 'veteran', vouch_capacity_multiplier: 1.5,
          par_pricing: {implied_pct_of_face: 100, par_status: 'at_par'}}]}},
      pow_reserves: {status: 'active', active_locks: 1, verified_height: 840000, total_locked_atomic: 250000, networks: ['bitcoin']}});
    }
    if (u.pathname === '/pilot/v1/gitbills/bills') {
      const skBill = '0000000000000000000000000000000000000000000000000000000000000011';
      const skClm = '0000000000000000000000000000000000000000000000000000000000000022';
      const openBill = signBillPost({network: 'valun-testnet-1', bill_id: 'gbb_0102030405060708', issuer_handle: 'alice',
        repo: 'octo/repo', issue_number: 5, amount_units: 100000, backing_tier: 'credit', title: 'Fix octo/repo#5',
        created_at: '2026-12-08T00:00:00.000Z', expires_at: '2027-01-07T00:00:00.000Z'}, skBill, {deterministic: true});
      const settledBill = signBillPost({network: 'valun-testnet-1', bill_id: 'gbb_1122334455667788', issuer_handle: 'alice',
        repo: 'octo/repo', issue_number: 6, amount_units: 200000, backing_tier: 'portable_cover', title: 'Fix octo/repo#6',
        created_at: '2026-12-08T00:00:00.000Z', expires_at: '2027-01-07T00:00:00.000Z'}, skBill, {deterministic: true});
      const settledClaim = signBillClaim({network: 'valun-testnet-1', bill_id: 'gbb_1122334455667788', claimant_handle: 'bob',
        repo: 'octo/repo', pr_number: 7, merge_commit_sha: sha, claimed_at: '2026-12-09T00:00:00.000Z'}, skClm, {deterministic: true});
      const all = [{...openBill, status: 'open', claim: null}, {...settledBill, status: 'claimed_merged', claim: settledClaim}];
      const st = u.searchParams.get('status');
      return json(200, {protocol: 'gitbills-bill/1', bills: st ? all.filter(x => x.status === st) : all});
    }
    if (u.pathname === '/pilot/v1/gitbills/scout-bills') {
      const skSb = '0000000000000000000000000000000000000000000000000000000000000011';
      const sb = signScoutBillPost({network: 'valun-testnet-1', scout_bill_id: 'gbs_0102030405060708', issuer_handle: 'alice',
        repo: 'octo/repo', pr_number: 7, target_head_sha: sha, amount_units: 75000, backing_tier: 'credit',
        created_at: '2026-12-08T00:00:00.000Z', expires_at: '2027-01-07T00:00:00.000Z'}, skSb, {deterministic: true});
      return json(200, {protocol: 'gitbills-scout-bill/1', scout_bills: [{...sb, status: 'open', attestation: null}]});
    }
    if (u.pathname === '/pilot/v1/gitbills/attestations') {
      const skAtt = '0000000000000000000000000000000000000000000000000000000000000022';
      const att = signAttestation({network: 'valun-testnet-1', attestation_id: 'gba_0102030405060708', attester_handle: 'bob',
        repo: 'octo/repo', pr_number: 7, base_sha: 'a'.repeat(40), head_sha: sha, diff_sha256: 'd'.repeat(64),
        test_files: ['test/fix.test.js'], test_command: 'node --test test/fix.test.js', fail_before_exit: 1,
        pass_after_exit: 0, risk_grade: 'A', created_at: '2026-12-09T00:00:00.000Z'}, skAtt, {deterministic: true});
      return json(200, {protocol: 'gitbills-attestation/1', attestations: [att]});
    }
    if (u.pathname === '/pilot/v1/gitbills/clearing') {
      const liveBatch = solveMultilateralClearing([
        {obligation_id: 'ob-1', kind: 'issue_bill', debtor_handle: 'alice', creditor_handle: 'bob', amount_units: 100000, ref: 'octo/repo#1'},
        {obligation_id: 'ob-2', kind: 'scout_bill', debtor_handle: 'bob', creditor_handle: 'carol', amount_units: 100000, ref: 'octo/repo#2'},
        {obligation_id: 'ob-3', kind: 'endorsement', debtor_handle: 'carol', creditor_handle: 'alice', amount_units: 100000, ref: 'octo/repo#3'},
      ]);
      return json(200, liveBatch);
    }
    return json(404, {});
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const env = {...process.env, GITBILLS_ORIGIN: base, GITBILLS_GITHUB_API: base};
    delete env.GITHUB_TOKEN;
    delete env.GH_TOKEN;
    const skA = '0000000000000000000000000000000000000000000000000000000000000011';
    const skB = '0000000000000000000000000000000000000000000000000000000000000022';
    const hop1 = signEndorsementHop({network: 'valun-testnet-1', chain_id: 'vend_0102030405060708', hop_index: 1,
      origin_ref: 'octo/repo#1', endorser_handle: 'alice', endorsee_handle: 'bob', amount_micro_credits: 100000,
      purpose: 'pay_peer', target_ref: 'octo/repo#2', expires_at: '2030-01-15T00:00:00.000Z'}, skA, {deterministic: true});
    const hop2 = signEndorsementHop({network: 'valun-testnet-1', chain_id: 'vend_0102030405060708', hop_index: 2,
      prev_hop_sha256: endorseHopDigest(hop1), origin_ref: 'octo/repo#1', endorser_handle: 'bob', endorsee_handle: 'alice',
      amount_micro_credits: 100000, purpose: 'pay_peer', target_ref: 'octo/repo#3', expires_at: '2030-01-15T00:00:00.000Z'}, skB, {deterministic: true});
    const fixedNow = Date.parse('2030-01-01T00:00:00.000Z');
    const session = [rpc(1, 'initialize', {protocolVersion: '2025-06-18'}), JSON.stringify({jsonrpc: '2.0', method: 'notifications/initialized'}),
      rpc(2, 'tools/list'), call(3, 'gitbills_preflight', {diff: DIFF, title: 'feat: x', policy: POLICY, repo: 'octo/repo', pr: 1}),
      call(4, 'gitbills_policy', {text: `${POLICY}- Protected paths: .github/, ${String.fromCharCode(0xe9)}t${String.fromCharCode(0xe9)}/\n`}),
      call(5, 'gitbills_policy', {repo: 'octo/repo'}),
      call(6, 'gitbills_triage', {repo: 'octo/repo'}), call(7, 'gitbills_standing', {login: 'octo-cat'}), call(8, 'gitbills_standing', {login: 'x-'}),
      '{"jsonrpc":"2.0","id":1.0,"method":"ping"}', '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"gitbills_triage","arguments":{"repo":"a/b","limit":2.5}}}',
      '[]', 'NaN', `[${rpc(10, 'ping')},{"jsonrpc":"2.0","method":"x"}]`, call(11, 'gitbills_preflight', {diff: DIFF, x: 1}),
      call(12, 'gitbills_verify_bill', {hops: [hop1, hop2], now_ms: fixedNow}),
      call(13, 'gitbills_credit', {}),
      call(14, 'gitbills_bills', {repo: 'Octo/Repo', status: 'open'}),
      call(15, 'gitbills_bills', {}),
      call(16, 'gitbills_bills', {status: 'bogus'}),
      call(17, 'gitbills_bills', {kind: 'scout', repo: 'octo/repo', pr: 7}),
      call(18, 'gitbills_attest', {action: 'list', repo: 'octo/repo', pr: 7}),
      call(19, 'gitbills_attest', {action: 'verify', attestation: formatAttestationTrailer(signAttestation({
        network: 'valun-testnet-1', attestation_id: 'gba_0102030405060708', attester_handle: 'bob',
        repo: 'octo/repo', pr_number: 7, base_sha: 'a'.repeat(40), head_sha: sha, diff_sha256: 'd'.repeat(64),
        test_files: ['test/fix.test.js'], test_command: 'node --test test/fix.test.js', fail_before_exit: 1,
        pass_after_exit: 0, risk_grade: 'A', created_at: '2026-12-09T00:00:00.000Z'}, skB, {deterministic: true}))}),
      call(20, 'gitbills_clear', {action: 'solve', obligations: [
        {obligation_id: 'ob-2', kind: 'scout_bill', debtor_handle: 'bob', creditor_handle: 'alice', amount_units: 40000, ref: 'octo/repo#7'},
        {obligation_id: 'ob-1', kind: 'issue_bill', debtor_handle: 'alice', creditor_handle: 'bob', amount_units: 100000, ref: 'octo/repo#5'},
      ]}),
      call(21, 'gitbills_clear', {action: 'verify', batch: solveMultilateralClearing([
        {obligation_id: 'ob-1', kind: 'issue_bill', debtor_handle: 'alice', creditor_handle: 'bob', amount_units: 50000, ref: 'octo/repo#5'},
      ])}),
      call(22, 'gitbills_clear', {action: 'live'})].join('\n') + '\n';
    const py = ['-B', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); from gitbills.cli import main; raise SystemExit(main(sys.argv[2:]))',
      path.join(ROOT, 'python'), 'mcp'];
    const [n, p] = await Promise.all([runServer(process.execPath, [path.join(ROOT, 'bin/gitbills.js'), 'mcp'], session, env),
      runServer(pythonCmd(), py, session, env)]);
    assert.equal(n.code, 0, n.err);
    assert.equal(p.code, 0, p.err);
    const timeless = s => s.replace(/(\\?"elapsed_ms\\?":)[0-9.e+-]+/g, '$1X');
    assert.equal(timeless(p.out), timeless(n.out));
    const answers = lines(n.out);
    assert.equal(answers.length, 25);
    assert.equal(answers[6].result.structuredContent.top_repos[0].repo, 'x/y');
    assert.equal(answers[6].result.structuredContent.passport.merged_prs, 1);
    assert.equal(answers[14].result.structuredContent.ok, true);
    assert.equal(answers[14].result.structuredContent.loop_closed, true);
    assert.equal(answers[14].result.structuredContent.velocity_multiplier, 2);
    assert.equal(answers[15].result.structuredContent.circulation.closed_loops, 1);
    assert.equal(answers[15].result.structuredContent.pow_reserves.active_locks, 1);
    assert.equal(answers[16].result.structuredContent.summary.open_count, 1);
    assert.equal(answers[16].result.structuredContent.bills[0].signature_valid, true);
    assert.equal(answers[17].result.structuredContent.summary.total_count, 2);
    assert.equal(answers[17].result.structuredContent.bills[1].claim.signature_valid, true);
    assert.equal(answers[18].result.isError, true);
    assert.equal(answers[18].result.structuredContent.error, 'invalid_field');
    assert.equal(answers[19].result.structuredContent.summary.open_count, 1);
    assert.equal(answers[19].result.structuredContent.scout_bills[0].signature_valid, true);
    assert.equal(answers[20].result.structuredContent.summary.valid_count, 1);
    assert.equal(answers[21].result.structuredContent.ok, true);
    assert.equal(answers[22].result.structuredContent.bilateral_extinguished_units, 80000);
    assert.equal(answers[23].result.structuredContent.ok, true);
    assert.equal(answers[24].result.structuredContent.clearing_efficiency_bps, 10000);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});
