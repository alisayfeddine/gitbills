import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {
  CLEARING_TICK_PROTOCOL,
  MCP_TOOLS,
  OBLIGATION_KINDS,
  OBSERVATION_PROTOCOL,
  OBSERVATION_SANDBOX_MODES,
  OBSERVATION_VERDICTS,
  OBSERVATORY_PROTOCOL,
  PROOF_PROTOCOL,
  SANDBOX_CLI_MODES,
  SANDBOX_MODES,
  VERIFY_REQUEST_PROTOCOL,
  VERSION,
  WORKER_FEED_PROTOCOL,
  asciiJson,
  collectVerifyRequestObligations,
  computeCommandSha256,
  computeTestFilesSha256,
  createObservationFromProof,
  createObservationId,
  createVerifyRequest,
  createVerifyRequestId,
  derivePublicKey,
  fetchObservations,
  fetchObservatory,
  fetchVerifyRequests,
  fetchWorkerFeed,
  formatObservatoryTerminal,
  formatObserveListTerminal,
  formatObserveRunTerminal,
  formatObserveVerifyTerminal,
  formatVerifyRequestListTerminal,
  formatVerifyRequestPostTerminal,
  formatVerifyRequestVerifyTerminal,
  handleMcpMessage,
  hasBwrapSandbox,
  main,
  observationStatement,
  provePullRequest,
  resolveSandboxMode,
  signObservation,
  solveMultilateralClearing,
  verifyClearingBatch,
  verifyObservation,
  verifyRequestStatement,
  verifyVerifyRequest,
  wrapBwrapCommand,
} from '../src/index.js';

const SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1';
const SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2';
const SK_CAROL = '00000000000000000000000000000000000000000000000000000000000000c3';
const BASE_SHA = '1111111111111111111111111111111111111111';
const HEAD_SHA = '2222222222222222222222222222222222222222';
const DIFF_HASH = '3333333333333333333333333333333333333333333333333333333333333333';

const hasGit = (() => {
  try {
    execFileSync('git', ['--version'], {stdio: 'ignore'});
    return true;
  } catch {
    return false;
  }
})();

function pythonCmd() {
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      const v = execFileSync(c, ['-c', 'import sys; print(sys.version_info >= (3, 10))'],
        {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      if (v.trim() === 'True') return c;
    } catch { /* try next */ }
  }
  return null;
}

function writeIdentityFile(filePath, handle, sk, network = 'valun-testnet-1') {
  const record = {
    protocol: 'gitbills-id/1',
    handle,
    pubkey: derivePublicKey(sk),
    secret_key: sk,
    created_at: '2026-12-09T00:00:00.000Z',
    participant_id: null,
    network,
    registered_origin: null,
  };
  fs.writeFileSync(filePath, `${JSON.stringify(record, null, 2)}\n`, {mode: 0o600});
  return record;
}

async function runCli(argv, {cwd = process.cwd(), env = {}, stdin = null, fetch = null} = {}) {
  const out = [], err = [];
  const code = await main(argv, {
    out: s => out.push(s),
    err: s => err.push(s),
    cwd,
    env: {PATH: process.env.PATH ?? process.env.Path ?? '', SystemRoot: process.env.SystemRoot ?? '', ...env},
    readStdin: () => ({bytes: Buffer.from(stdin ?? '', 'utf8')}),
    ...(fetch ? {fetch} : {}),
  });
  return {code, out: out.join('\n'), err: err.join('\n')};
}

test('gitbills v0.9.0: execution observations across all 3 verdicts, exit invariants, and Node <-> Python parity', () => {
  assert.equal(VERSION, '0.11.2');
  assert.equal(MCP_TOOLS.length, 20);
  assert.deepEqual(OBSERVATION_SANDBOX_MODES, ['bwrap-no-net', 'docker-no-net', 'worktree']);
  assert.deepEqual(OBSERVATION_VERDICTS, ['proven', 'tautological_test', 'fix_failed']);
  assert.match(createObservationId(), /^gbo_[0-9a-f]{16}$/);

  const makeProof = (verdict, fbCode, paStage, sandboxMode = 'bwrap-no-net') => ({
    protocol: PROOF_PROTOCOL,
    verdict,
    exit_code: verdict === 'proven' ? 0 : 1,
    base_sha: BASE_SHA,
    head_sha: HEAD_SHA,
    diff_sha256: DIFF_HASH,
    repo: 'Octo/Repo',
    test_command: 'pytest -q tests/test_fix.py',
    test_files: ['tests/test_fix.py'],
    impl_files: ['src/fix.py'],
    fail_before: {exit_code: fbCode, timed_out: false, duration_ms: 15, excerpt: 'fail'},
    pass_after: paStage,
    preflight: {verdict: 'ready', risk_grade: 'A', signal_count: 0, slop_score: 0},
    sandbox_mode: sandboxMode,
  });

  const idAlice = {handle: 'alice-house', secret_key: SK_ALICE, network: 'valun-testnet-1'};
  const obsProven = createObservationFromProof(
    makeProof('proven', -9, {exit_code: 0, timed_out: false, duration_ms: 12, excerpt: 'ok'}),
    idAlice,
    {observation_id: 'gbo_1111222233334444', pr_number: 42, created_at: '2026-12-09T06:00:00.000Z', deterministic: true},
  );
  assert.equal(obsProven.protocol, OBSERVATION_PROTOCOL);
  assert.equal(obsProven.verdict, 'proven');
  assert.equal(obsProven.fail_before_exit, 9, 'negative/signal exit codes clamp into 1..255');
  assert.equal(obsProven.pass_after_exit, 0);
  assert.equal(obsProven.sandbox_mode, 'bwrap-no-net');
  const stmtLines = observationStatement(obsProven).split('\n');
  assert.equal(stmtLines.length, 18);
  assert.equal(stmtLines[0], 'gitbills-observation/1');
  assert.equal(stmtLines[5], 'octo/repo');
  assert.equal(stmtLines[12], 'bwrap-no-net');
  assert.equal(stmtLines[13], 'proven');
  assert.equal(verifyObservation(obsProven).ok, true);

  const obsTaut = createObservationFromProof(
    makeProof('tautological_test', 0, null, 'worktree'),
    idAlice,
    {observation_id: 'gbo_2222333344445555', pr_number: 43, created_at: '2026-12-09T06:01:00.000Z', deterministic: true},
  );
  assert.equal(obsTaut.verdict, 'tautological_test');
  assert.deepEqual([obsTaut.fail_before_exit, obsTaut.pass_after_exit], [0, 0]);
  assert.equal(verifyObservation(obsTaut).ok, true);

  const obsFailed = createObservationFromProof(
    makeProof('fix_failed', 1, {exit_code: 2, timed_out: false, duration_ms: 18, excerpt: 'still broken'}, 'docker-no-net'),
    idAlice,
    {observation_id: 'gbo_3333444455556666', pr_number: 44, created_at: '2026-12-09T06:02:00.000Z', deterministic: true},
  );
  assert.equal(obsFailed.verdict, 'fix_failed');
  assert.deepEqual([obsFailed.fail_before_exit, obsFailed.pass_after_exit], [1, 2]);
  assert.equal(verifyObservation(obsFailed).ok, true);

  // Invalid exit-code combinations must be rejected both at sign time and at verify time
  for (const [verdict, fb, pa] of [['proven', 0, 0], ['proven', 1, 1], ['tautological_test', 1, 0], ['tautological_test', 0, 1], ['fix_failed', 1, 0]]) {
    assert.throws(() => signObservation({
      network: 'valun-testnet-1',
      observation_id: 'gbo_9999999999999999',
      observer_handle: 'alice-house',
      repo: 'octo/repo',
      pr_number: 1,
      base_sha: BASE_SHA,
      head_sha: HEAD_SHA,
      diff_sha256: DIFF_HASH,
      test_files: ['tests/test_fix.py'],
      test_command: 'pytest -q',
      sandbox_mode: 'worktree',
      verdict,
      fail_before_exit: fb,
      pass_after_exit: pa,
      risk_grade: 'A',
      created_at: '2026-12-09T06:00:00.000Z',
    }, SK_ALICE), e => e.code === 'invalid_field');
    const tampered = {...obsProven, verdict, fail_before_exit: fb, pass_after_exit: pa};
    assert.equal(verifyObservation(tampered).ok, false);
    assert.equal(verifyObservation(tampered).reason, 'verdict_exit_mismatch');
  }

  assert.match(formatObserveRunTerminal({protocol: OBSERVATION_PROTOCOL, observation: obsProven, posted: false}), /\[proven\]/);
  assert.match(formatObserveVerifyTerminal(verifyObservation(obsProven)), /valid \(gitbills-observation\/1\)/);

  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills.observatory import observation_statement, sign_observation, verify_observation',
      'from gitbills.text import ascii_json',
      'obs = json.loads(sys.argv[2])',
      'v = verify_observation(obs)',
      're_signed = sign_observation(obs, sys.argv[3], deterministic=True)',
      'print(ascii_json({"ok": v["ok"], "stmt": observation_statement(obs), "sig": re_signed["signature"]}, 0))',
    ].join('\n');
    const out = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), JSON.stringify(obsProven), SK_ALICE],
      {encoding: 'utf8'}).trim());
    assert.equal(out.ok, true);
    assert.equal(out.stmt, observationStatement(obsProven));
    assert.equal(out.sig, obsProven.signature);
  }
});

test('gitbills v0.9.0: reciprocal verify-requests and 3-party Suffolk clearing cycle extinguishment at par', () => {
  assert.deepEqual(OBLIGATION_KINDS, ['issue_bill', 'scout_bill', 'endorsement', 'verify_request', 'peer_review']);
  assert.match(createVerifyRequestId(), /^gbrq_[0-9a-f]{16}$/);

  const reqAlice = createVerifyRequest({
    network: 'valun-testnet-1',
    request_id: 'gbrq_aaaa111122223333',
    requester_handle: 'alice-house',
    repo: 'Octo/Repo-A',
    pr_number: 11,
    target_head_sha: HEAD_SHA,
    target_diff_sha256: DIFF_HASH,
    reward_units: 50_000,
    created_at: '2026-12-09T06:00:00.000Z',
    expires_at: '2026-12-23T06:00:00.000Z',
  }, SK_ALICE, {deterministic: true});
  const reqBob = createVerifyRequest({
    network: 'valun-testnet-1',
    request_id: 'gbrq_bbbb111122223333',
    requester_handle: 'bob-scout',
    repo: 'octo/repo-b',
    pr_number: 22,
    target_head_sha: HEAD_SHA,
    reward_units: 50_000,
    created_at: '2026-12-09T06:01:00.000Z',
    expires_at: '2026-12-23T06:01:00.000Z',
  }, SK_BOB, {deterministic: true});
  const reqCarol = createVerifyRequest({
    network: 'valun-testnet-1',
    request_id: 'gbrq_cccc111122223333',
    requester_handle: 'carol-auditor',
    repo: 'octo/repo-c',
    pr_number: 33,
    target_head_sha: HEAD_SHA,
    reward_units: 50_000,
    created_at: '2026-12-09T06:02:00.000Z',
    expires_at: '2026-12-23T06:02:00.000Z',
  }, SK_CAROL, {deterministic: true});

  assert.equal(verifyRequestStatement(reqAlice).split('\n').length, 12);
  assert.equal(verifyVerifyRequest(reqAlice).ok, true);
  assert.equal(verifyVerifyRequest({...reqAlice, status: 'fulfilled', fulfilled_by_handle: 'alice-house'}).reason, 'self_fulfillment');
  assert.throws(() => createVerifyRequest({
    repo: 'octo/repo', pr_number: 1, target_head_sha: HEAD_SHA, requester_handle: 'alice-house',
    created_at: '2026-12-09T00:00:00.000Z', expires_at: '2027-06-01T00:00:00.000Z',
  }, SK_ALICE), e => e.code === 'invalid_field');

  assert.match(formatVerifyRequestPostTerminal({protocol: VERIFY_REQUEST_PROTOCOL, verify_request: reqAlice, posted: false}), /gbrq_aaaa/);
  assert.match(formatVerifyRequestVerifyTerminal(verifyVerifyRequest(reqAlice)), /valid \(gitbills-verify-request\/1\)/);

  // Alice's PR verified by Bob, Bob's PR verified by Carol, Carol's PR verified by Alice -> 100% par set-off!
  const obligations = collectVerifyRequestObligations([
    {...reqAlice, status: 'fulfilled', fulfilled_by_handle: 'bob-scout'},
    {...reqBob, status: 'fulfilled', fulfilled_by_handle: 'carol-auditor'},
    {...reqCarol, status: 'fulfilled', fulfilled_by_handle: 'alice-house'},
  ]);
  assert.equal(obligations.length, 3);
  assert.ok(obligations.every(o => o.kind === 'verify_request'));
  const batch = solveMultilateralClearing(obligations);
  assert.equal(batch.gross_obligations_units, 150_000);
  assert.equal(batch.total_extinguished_units, 150_000);
  assert.equal(batch.net_residual_units, 0);
  assert.equal(batch.clearing_efficiency_bps, 10_000);
  assert.equal(verifyClearingBatch(batch).ok, true);

  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills.clear import solve_multilateral_clearing, verify_clearing_batch',
      'from gitbills.observatory import create_verify_request, verify_request_statement, verify_verify_request',
      'from gitbills.text import ascii_json',
      'req = json.loads(sys.argv[2])',
      'obs = json.loads(sys.argv[3])',
      're_req = create_verify_request(req, sys.argv[4], deterministic=True)',
      'batch = solve_multilateral_clearing(obs)',
      'print(ascii_json({"ok": verify_verify_request(req)["ok"], "stmt": verify_request_statement(req),',
      '                  "sig": re_req["signature"], "batch_sha256": batch["batch_sha256"],',
      '                  "vbatch": verify_clearing_batch(batch)["ok"]}, 0))',
    ].join('\n');
    const out = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), JSON.stringify(reqAlice),
      JSON.stringify(obligations), SK_ALICE], {encoding: 'utf8'}).trim());
    assert.equal(out.ok, true);
    assert.equal(out.stmt, verifyRequestStatement(reqAlice));
    assert.equal(out.sig, reqAlice.signature);
    assert.equal(out.batch_sha256, batch.batch_sha256);
    assert.equal(out.vbatch, true);
  }
});

test('gitbills v0.9.0: wrapBwrapCommand kernel sandbox vector construction & bounds', () => {
  assert.deepEqual(SANDBOX_MODES, ['none', 'bwrap']);
  assert.deepEqual(SANDBOX_CLI_MODES, ['none', 'bwrap', 'auto']);
  assert.equal(resolveSandboxMode('none'), 'none');
  assert.ok(['none', 'bwrap'].includes(resolveSandboxMode('auto')));
  assert.throws(() => resolveSandboxMode('docker'), e => e.code === 'invalid_field');

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-bwrap-unit-'));
  const roDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-ro-unit-'));
  try {
    const argv = wrapBwrapCommand(['/usr/bin/python3', '-m', 'unittest'], {
      worktreeDir: tmp,
      roBinds: [roDir],
      extraPathDirs: ['/opt/venv/bin'],
      envVars: {CI: '1'},
      bwrapPath: '/usr/bin/bwrap',
    });
    assert.equal(argv[0], '/usr/bin/bwrap');
    for (const flag of ['--unshare-net', '--unshare-pid', '--unshare-ipc', '--die-with-parent', '--clearenv']) {
      assert.ok(argv.includes(flag), flag);
    }
    const tmpfsHomeIdx = argv.findIndex((x, i) => x === '--tmpfs' && argv[i + 1] === '/home');
    const roBindIdx = argv.findIndex((x, i) => x === '--ro-bind' && argv[i + 1] === path.resolve(roDir));
    const bindWtIdx = argv.findIndex((x, i) => x === '--bind' && argv[i + 1] === path.resolve(tmp));
    assert.ok(tmpfsHomeIdx > 0 && roBindIdx > tmpfsHomeIdx && bindWtIdx > tmpfsHomeIdx,
      'tmpfs /home and /tmp are mounted before caller roBinds and worktreeDir');
    assert.ok(!argv.includes('/mnt') && !argv.includes('/etc/shadow'), 'zero /mnt or /etc/shadow leaks');
    const sep = argv.indexOf('--');
    assert.deepEqual(argv.slice(sep + 1), ['/usr/bin/python3', '-m', 'unittest']);

    assert.throws(() => wrapBwrapCommand([], {worktreeDir: tmp, bwrapPath: '/usr/bin/bwrap'}), e => e.code === 'invalid_field');
    assert.throws(() => wrapBwrapCommand(['echo'], {worktreeDir: path.join(tmp, 'missing'), bwrapPath: '/usr/bin/bwrap'}),
      e => e.code === 'invalid_field');
    assert.throws(() => wrapBwrapCommand(['echo'], {worktreeDir: tmp, envVars: {GITHUB_TOKEN: 'x'}, bwrapPath: '/usr/bin/bwrap'}),
      e => e.code === 'invalid_field');
    assert.throws(() => wrapBwrapCommand(['echo'], {worktreeDir: tmp, envVars: {GIT_DIR: '/x'}, bwrapPath: '/usr/bin/bwrap'}),
      e => e.code === 'invalid_field');
  } finally {
    fs.rmSync(tmp, {recursive: true, force: true});
    fs.rmSync(roDir, {recursive: true, force: true});
  }
});

test('gitbills v0.9.0: live Linux/WSL bwrap --unshare-net execution and provePullRequest sandbox_mode="bwrap-no-net"',
  {skip: (!hasBwrapSandbox() && 'bwrap --unshare-net not available on this host') || (!hasGit && 'git is not installed')},
  async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-bwrap-live-'));
    const roDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-bwrap-ro-'));
    try {
      const pyBin = fs.existsSync('/usr/bin/python3') ? '/usr/bin/python3' : null;
      if (pyBin) {
        fs.writeFileSync(path.join(roDir, 'fixture.txt'), 'ro-ok\n');
        const wrapped = wrapBwrapCommand([
          pyBin, '-c',
          'import os, socket, sys; '
            + 'assert "mnt" not in os.listdir("/"); '
            + 'assert os.listdir("/home") == []; '
            + 's = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); '
            + 'rc = s.connect_ex(("8.8.8.8", 53)); '
            + 'assert rc != 0, rc; '
            + 'print("ISOLATED", open(sys.argv[1]).read().strip())',
          path.join(roDir, 'fixture.txt'),
        ], {worktreeDir: tmp, roBinds: [roDir]});
        const out = execFileSync(wrapped[0], wrapped.slice(1), {encoding: 'utf8'}).trim();
        assert.equal(out, 'ISOLATED ro-ok');

        const repoDir = path.join(tmp, 'repo');
        fs.mkdirSync(repoDir);
        const git = (...args) => execFileSync('git', args, {cwd: repoDir, encoding: 'utf8'});
        git('init', '-q', '-b', 'main');
        for (const [k, v] of [['user.email', 't@example.invalid'], ['user.name', 'T'], ['commit.gpgsign', 'false']]) git('config', k, v);
        fs.mkdirSync(path.join(repoDir, 'src'));
        fs.mkdirSync(path.join(repoDir, 'tests'));
        fs.writeFileSync(path.join(repoDir, 'src', 'add.py'), 'def add(a, b):\n    return a - b\n');
        fs.writeFileSync(path.join(repoDir, 'tests', 'test_add.py'), 'import sys; sys.path.insert(0, "src"); from add import add; assert add(2, 1) == 1\n');
        git('add', '.');
        git('commit', '-q', '-m', 'base');
        const baseSha = git('rev-parse', 'HEAD').trim();
        git('checkout', '-q', '-b', 'fix');
        fs.writeFileSync(path.join(repoDir, 'src', 'add.py'), 'def add(a, b):\n    return a + b\n');
        fs.writeFileSync(path.join(repoDir, 'tests', 'test_add.py'),
          'import os, socket, sys\nsys.path.insert(0, "src")\nfrom add import add\n'
          + 's = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\nassert s.connect_ex(("8.8.8.8", 53)) != 0\n'
          + 'assert "mnt" not in os.listdir("/")\nassert add(2, 3) == 5\n');
        git('add', '.');
        git('commit', '-q', '-m', 'fix');
        const headSha = git('rev-parse', 'HEAD').trim();
        const proof = await provePullRequest({
          cwd: repoDir, base: baseSha, head: headSha, command: [pyBin, '-B', 'tests/test_add.py'],
          sandbox: 'bwrap', roBinds: [roDir], repo: 'octo/bwrap',
        });
        assert.equal(proof.verdict, 'proven');
        assert.equal(proof.sandbox_mode, 'bwrap-no-net');
      }
    } finally {
      fs.rmSync(tmp, {recursive: true, force: true});
      fs.rmSync(roDir, {recursive: true, force: true});
    }
  });

test('gitbills v0.9.0 E2E: observatory, observe CLI, verify-request fulfillment in worker (proven + tautological), and 16 MCP tools',
  {skip: !hasGit && 'git is not installed'}, async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-w98-'));
    try {
      const repoDir = path.join(tmpDir, 'repo');
      fs.mkdirSync(repoDir);
      const git = (...args) => execFileSync('git', args, {cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      git('init', '-q', '-b', 'main');
      for (const [k, v] of [['user.email', 't@example.invalid'], ['user.name', 'T'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) {
        git('config', k, v);
      }
      fs.mkdirSync(path.join(repoDir, 'src'));
      fs.mkdirSync(path.join(repoDir, 'test'));
      fs.writeFileSync(path.join(repoDir, 'src', 'math.js'), 'export const triple = n => n + 2;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'math.test.js'),
        'import assert from "node:assert/strict";\nimport {triple} from "../src/math.js";\nassert.equal(triple(1), 3);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'base');
      const baseCommit = git('rev-parse', 'HEAD').trim();

      // Branch 1: genuine proven fix
      git('checkout', '-q', '-b', 'proven-fix');
      fs.writeFileSync(path.join(repoDir, 'src', 'math.js'), 'export const triple = n => n * 3;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'math.test.js'),
        'import assert from "node:assert/strict";\nimport {triple} from "../src/math.js";\nassert.equal(triple(4), 12);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'fix triple');
      const provenHead = git('rev-parse', 'HEAD').trim();

      // Branch 2: tautological test (passes on base too!)
      git('checkout', '-q', 'main');
      git('checkout', '-q', '-b', 'taut-pr');
      fs.writeFileSync(path.join(repoDir, 'src', 'math.js'), 'export const triple = n => n + 2;\nexport const extra = 1;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'math.test.js'),
        'import assert from "node:assert/strict";\nimport {triple} from "../src/math.js";\nassert.equal(triple(1), 3);\nassert.equal(1, 1);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'tautological pr');
      const tautHead = git('rev-parse', 'HEAD').trim();
      git('checkout', '-q', 'proven-fix');

      const idAlicePath = path.join(tmpDir, 'id-alice.json');
      const idBobPath = path.join(tmpDir, 'id-bob.json');
      writeIdentityFile(idAlicePath, 'alice-house', SK_ALICE);
      writeIdentityFile(idBobPath, 'bob-scout', SK_BOB);

      const state = {observations: [], verifyRequests: [], attestations: [], ticks: 0};
      const readBody = req => new Promise(resolve => {
        const chunks = [];
        req.on('data', d => chunks.push(d));
        req.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')));
      });

      const server = http.createServer(async (req, res) => {
        const u = new URL(req.url, 'http://127.0.0.1');
        const send = (code, body) => {
          res.writeHead(code, {'content-type': 'application/json'});
          res.end(JSON.stringify(body));
        };
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/observations') {
          const body = await readBody(req);
          if (!verifyObservation(body).ok) return send(400, {error: 'invalid_observation'});
          state.observations.push(body);
          for (const vr of state.verifyRequests) {
            if (vr.status === 'open' && vr.repo.toLowerCase() === body.repo.toLowerCase()
              && vr.pr_number === body.pr_number && vr.target_head_sha === body.head_sha
              && vr.requester_handle !== body.observer_handle) {
              vr.status = 'fulfilled';
              vr.fulfilled_by_handle = body.observer_handle;
              vr.fulfillment_receipt_id = body.observation_id;
              vr.fulfillment_verdict = body.verdict;
            }
          }
          return send(201, {ok: true, observation_id: body.observation_id, verdict: body.verdict});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/observations') {
          return send(200, {protocol: OBSERVATION_PROTOCOL, observations: state.observations});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/observatory') {
          return send(200, {
            protocol: OBSERVATORY_PROTOCOL,
            observations: state.observations,
            open_verify_requests: state.verifyRequests.filter(r => r.status === 'open'),
          });
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/verify-requests') {
          const body = await readBody(req);
          if (!verifyVerifyRequest(body).ok) return send(400, {error: 'invalid_verify_request'});
          const rec = {...body, status: 'open', reciprocity_tier: 'reciprocal_peer'};
          state.verifyRequests.push(rec);
          return send(201, {ok: true, request_id: body.request_id});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/verify-requests') {
          return send(200, {protocol: VERIFY_REQUEST_PROTOCOL, verify_requests: state.verifyRequests});
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/attestations') {
          const body = await readBody(req);
          state.attestations.push(body);
          return send(201, {ok: true, attestation_id: body.attestation_id});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/worker-feed') {
          return send(200, {
            protocol: WORKER_FEED_PROTOCOL,
            open_scout_bills: [],
            unchallenged_attestations: [],
            verification_requests: state.verifyRequests.filter(r => r.status === 'open'),
            clearing_window: {clearable_now: false, cycle_count: 0},
          });
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/clearing/tick') {
          state.ticks++;
          return send(200, {ok: true, protocol: CLEARING_TICK_PROTOCOL, recorded_now: true, cycle_count: 1,
            obligation_count: 2, residual_count: 0});
        }
        return send(404, {error: 'not_found'});
      });

      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      try {
        const origin = `http://127.0.0.1:${server.address().port}`;
        const testCmd = `"${process.execPath}" test/math.test.js`;

        // 1. CLI observe run --post on proven-fix
        const obsCli = await runCli([
          'observe', 'run', '--base', baseCommit, '--repo', 'octo/repo', '--pr', '10',
          '--id', idAlicePath, '--origin', origin, '--post', '--json', '--', process.execPath, 'test/math.test.js',
        ], {cwd: repoDir});
        assert.equal(obsCli.code, 0, obsCli.err);
        const obsRes = JSON.parse(obsCli.out);
        assert.equal(obsRes.posted, true);
        assert.equal(obsRes.observation.verdict, 'proven');
        assert.equal(state.observations.length, 1);

        // 2. Alice posts 2 verify-requests (PR #11 provenHead, PR #12 tautHead); Bob's worker fulfills BOTH!
        const vr1Cli = await runCli([
          'verify-request', 'post', '--pr', 'octo/repo#11', '--head', provenHead, '--reward', '60000',
          '--id', idAlicePath, '--origin', origin, '--post', '--json',
        ], {cwd: tmpDir});
        assert.equal(vr1Cli.code, 0, vr1Cli.err);
        const vr2Cli = await runCli([
          'verify-request', 'post', '--pr', 'octo/repo#12', '--head', tautHead, '--reward', '40000',
          '--id', idAlicePath, '--origin', origin, '--post', '--json',
        ], {cwd: tmpDir});
        assert.equal(vr2Cli.code, 0, vr2Cli.err);

        const feedBob = await fetchWorkerFeed({identityFile: idBobPath, origin});
        assert.equal(feedBob.verification_requests.length, 2);
        assert.equal(feedBob.verification_requests[0].reward_units, 60000);

        const workerCli = await runCli([
          'worker', 'run', '--repo', 'octo/repo', '--repo-dir', repoDir, '--base', baseCommit,
          '--test-cmd', testCmd, '--clear-tick', '--id', idBobPath, '--origin', origin, '--json',
        ], {cwd: tmpDir});
        assert.equal(workerCli.code, 0, workerCli.err);
        const workerOut = JSON.parse(workerCli.out);
        assert.equal(workerOut.summary.verify_requests_fulfilled_count, 2);
        assert.deepEqual(workerOut.verify_request_results.map(r => r.verdict), ['proven', 'tautological_test']);
        assert.equal(state.attestations.length, 1, 'attestation posted only for proven PR #11');
        assert.equal(state.observations.length, 3, 'all 3 empirical observations recorded');
        assert.equal(state.ticks, 1);

        // 3. Observatory summary & formatters
        const obsView = await fetchObservatory({origin});
        assert.equal(obsView.protocol, OBSERVATORY_PROTOCOL);
        assert.equal(obsView.summary.total_observations, 3);
        assert.equal(obsView.summary.proven_count, 2);
        assert.equal(obsView.summary.tautological_test_count, 1);
        assert.match(formatObservatoryTerminal(obsView), /Execution Observatory/);
        assert.match(formatObserveListTerminal(await fetchObservations({origin})), /3 observation\(s\)/);
        assert.match(formatVerifyRequestListTerminal(await fetchVerifyRequests({origin})), /fulfilled: 2/);

        // 4. MCP gitbills_observatory & gitbills_verify_request
        const mcpEnv = {...process.env, GITBILLS_ORIGIN: origin};
        const mcpObs = await handleMcpMessage({
          jsonrpc: '2.0', id: 1, method: 'tools/call',
          params: {name: 'gitbills_observatory', arguments: {action: 'summary'}},
        }, {env: mcpEnv});
        assert.equal(mcpObs.result.isError, false);
        assert.equal(mcpObs.result.structuredContent.summary.total_observations, 3);

        const mcpObsVerify = await handleMcpMessage({
          jsonrpc: '2.0', id: 2, method: 'tools/call',
          params: {name: 'gitbills_observatory', arguments: {action: 'verify', observation: obsRes.observation}},
        }, {env: mcpEnv});
        assert.equal(mcpObsVerify.result.structuredContent.ok, true);

        const mcpVrPost = await handleMcpMessage({
          jsonrpc: '2.0', id: 3, method: 'tools/call',
          params: {
            name: 'gitbills_verify_request',
            arguments: {action: 'post', repo: 'octo/repo', pr: 15, head_sha: provenHead, identity_file: idBobPath, post: false},
          },
        }, {env: mcpEnv});
        assert.equal(mcpVrPost.result.isError, false);
        assert.equal(mcpVrPost.result.structuredContent.posted, false);
        const mcpVrVerify = await handleMcpMessage({
          jsonrpc: '2.0', id: 4, method: 'tools/call',
          params: {name: 'gitbills_verify_request', arguments: {verify_request: mcpVrPost.result.structuredContent.verify_request}},
        }, {env: mcpEnv});
        assert.equal(mcpVrVerify.result.structuredContent.ok, true);
      } finally {
        server.closeAllConnections?.();
        server.close();
      }
    } finally {
      fs.rmSync(tmpDir, {recursive: true, force: true});
    }
  });
