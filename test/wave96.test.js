import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {
  CHALLENGE_OUTCOMES,
  CHALLENGE_PROTOCOL,
  MCP_TOOLS,
  RESIDUAL_SETTLE_PROTOCOL,
  VERSION,
  challengeStatement,
  classifyChallengeOutcome,
  computeCommandSha256,
  createChallenge,
  createChallengeId,
  createResidualId,
  createResidualSettlement,
  derivePublicKey,
  handleMcpMessage,
  hexToBytes,
  main,
  residualSettleStatement,
  schnorrVerify,
  sha256Hex,
  signAttestation,
  signScoutBillPost,
  solveMultilateralClearing,
  verifyChallenge,
  verifyResidualSettlement,
  verifyScoutClaimReady,
} from '../src/index.js';

const BASE_SHA = '1111111111111111111111111111111111111111';
const HEAD_SHA = '2222222222222222222222222222222222222222';
const DIFF_HASH = '3333333333333333333333333333333333333333333333333333333333333333';
const BATCH_HASH = '4444444444444444444444444444444444444444444444444444444444444444';
const PREIMAGE = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
const PAY_HASH = sha256Hex(hexToBytes(PREIMAGE));
const SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1';
const SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2';
const SK_CAROL = '00000000000000000000000000000000000000000000000000000000000000c3';
const SK_MALLORY = '00000000000000000000000000000000000000000000000000000000000000d4';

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

test('gitbills v0.7.0: residual net-settlement (gitbills-residual-settle/1) statement, validation & Python parity', () => {
  assert.equal(VERSION, '0.12.2');
  assert.match(createResidualId(), /^gbr_[0-9a-f]{16}$/);

  const pkAlice = derivePublicKey(SK_ALICE);
  const rec = createResidualSettlement({
    network: 'valun-testnet-1',
    residual_id: 'gbr_0102030405060708',
    batch_sha256: BATCH_HASH,
    debtor_handle: 'alice-house',
    payer_handle: 'alice-house',
    creditor_handle: 'bob-scout',
    amount_units: 75000,
    preimage: PREIMAGE,
    settled_at: '2026-12-09T02:30:00.000Z',
  }, SK_ALICE, {deterministic: true});

  const expectedStmt = [
    RESIDUAL_SETTLE_PROTOCOL,
    'valun-testnet-1',
    'gbr_0102030405060708',
    BATCH_HASH,
    'alice-house',
    'alice-house',
    pkAlice,
    'bob-scout',
    '75000',
    PAY_HASH,
    PREIMAGE,
    '2026-12-09T02:30:00.000Z',
  ].join('|');

  assert.equal(residualSettleStatement(rec), expectedStmt);
  assert.equal(schnorrVerify(rec.signature, expectedStmt, pkAlice), true);
  const vOk = verifyResidualSettlement(rec);
  assert.equal(vOk.ok, true);
  assert.equal(vOk.payment_hash, PAY_HASH);
  assert.equal(vOk.amount_units, 75000);

  // Reject wrong preimage, self-payment, and malformed hex
  assert.throws(() => createResidualSettlement({
    residual_id: 'gbr_0102030405060708',
    batch_sha256: BATCH_HASH,
    debtor_handle: 'alice-house',
    creditor_handle: 'bob-scout',
    amount_units: 75000,
    preimage: PREIMAGE,
    payment_hash: 'f'.repeat(64),
  }, SK_ALICE), /preimage SHA-256/);

  assert.throws(() => createResidualSettlement({
    residual_id: 'gbr_0102030405060708',
    batch_sha256: BATCH_HASH,
    debtor_handle: 'alice-house',
    payer_handle: 'bob-scout',
    creditor_handle: 'bob-scout',
    amount_units: 75000,
    preimage: PREIMAGE,
  }, SK_BOB), /payer_handle and creditor_handle must differ/);

  assert.throws(() => createResidualSettlement({
    residual_id: 'gbr_0102030405060708',
    batch_sha256: BATCH_HASH,
    debtor_handle: 'bob-scout',
    payer_handle: 'alice-house',
    creditor_handle: 'bob-scout',
    amount_units: 75000,
    preimage: PREIMAGE,
  }, SK_ALICE), /debtor_handle and creditor_handle must differ/);

  assert.throws(() => createResidualSettlement({
    residual_id: 'gbr_0102030405060708',
    batch_sha256: BATCH_HASH,
    debtor_handle: 'alice-house',
    creditor_handle: 'bob-scout',
    amount_units: 75000,
    preimage: PREIMAGE.toUpperCase(),
  }, SK_ALICE), /64 lowercase hex/);

  assert.throws(() => createResidualSettlement({
    residual_id: 'gbr_0102030405060708',
    batch_sha256: 'z'.repeat(64),
    debtor_handle: 'alice-house',
    creditor_handle: 'bob-scout',
    amount_units: 75000,
    preimage: PREIMAGE,
  }, SK_ALICE), /64 lowercase hex/);

  assert.equal(verifyResidualSettlement({...rec, preimage: 'e'.repeat(64)}).reason, 'preimage_hash_mismatch');
  assert.equal(verifyResidualSettlement({...rec, payer_handle: 'bob-scout'}).reason, 'self_settlement');
  assert.equal(verifyResidualSettlement({...rec, preimage: 'Z'.repeat(64)}).reason, 'invalid_preimage');
  assert.equal(verifyResidualSettlement({...rec, amount_units: 90000}).reason, 'invalid_signature');

  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import residualSettleStatement, createResidualSettlement, verifyResidualSettlement',
      'sk, js_rec = sys.argv[2], json.loads(sys.argv[3])',
      'py_rec = createResidualSettlement({',
      '  "network": "valun-testnet-1", "residual_id": "gbr_0102030405060708",',
      '  "batch_sha256": js_rec["batch_sha256"], "debtor_handle": "alice-house",',
      '  "payer_handle": "alice-house", "creditor_handle": "bob-scout",',
      '  "amount_units": 75000, "preimage": js_rec["preimage"],',
      '  "settled_at": "2026-12-09T02:30:00.000Z",',
      '}, sk, {"deterministic": True})',
      'py_rnd = createResidualSettlement(dict(py_rec), sk)',
      'print(json.dumps({',
      '  "stmt": residualSettleStatement(py_rec),',
      '  "rec": py_rec,',
      '  "v_js": verifyResidualSettlement(js_rec),',
      '  "rnd": py_rnd,',
      '}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), SK_ALICE,
      JSON.stringify(rec)], {encoding: 'utf8'}));
    assert.equal(pyOut.stmt, expectedStmt);
    assert.deepEqual(pyOut.rec, rec);
    assert.deepEqual(pyOut.v_js, vOk);
    assert.equal(verifyResidualSettlement(pyOut.rnd).ok, true);
  }
});

test('gitbills v0.7.0: fraud-proof execution challenge (gitbills-challenge/1) classification, anti-self & Python parity', () => {
  assert.match(createChallengeId(), /^gbc_[0-9a-f]{16}$/);
  assert.deepEqual([...CHALLENGE_OUTCOMES], ['corroborated', 'disputed']);

  const cmd = 'node --test test/fix.test.js';
  const cmdHash = computeCommandSha256(cmd);
  const targetAtt = signAttestation({
    network: 'valun-testnet-1',
    attestation_id: 'gba_1122334455667788',
    attester_handle: 'bob-scout',
    repo: 'octo/repo',
    pr_number: 9,
    base_sha: BASE_SHA,
    head_sha: HEAD_SHA,
    diff_sha256: DIFF_HASH,
    test_files: ['test/fix.test.js'],
    test_command: cmd,
    fail_before_exit: 1,
    pass_after_exit: 0,
    risk_grade: 'A',
    created_at: '2026-12-09T01:00:00.000Z',
  }, SK_BOB, {deterministic: true});

  assert.equal(classifyChallengeOutcome({
    observed_fail_before_exit: 1,
    observed_pass_after_exit: 0,
    observed_diff_sha256: DIFF_HASH,
    target_diff_sha256: DIFF_HASH,
  }), 'corroborated');
  assert.equal(classifyChallengeOutcome({
    observed_fail_before_exit: 0,
    observed_pass_after_exit: 0,
    observed_diff_sha256: DIFF_HASH,
    target_diff_sha256: DIFF_HASH,
  }), 'disputed');
  assert.equal(classifyChallengeOutcome({
    observed_fail_before_exit: 1,
    observed_pass_after_exit: 2,
    observed_diff_sha256: DIFF_HASH,
    target_diff_sha256: DIFF_HASH,
  }), 'disputed');
  assert.equal(classifyChallengeOutcome({
    observed_fail_before_exit: 1,
    observed_pass_after_exit: 0,
    observed_diff_sha256: '9'.repeat(64),
    target_diff_sha256: DIFF_HASH,
  }), 'disputed');

  const pkCarol = derivePublicKey(SK_CAROL);
  const ch = createChallenge({
    target: targetAtt,
    network: 'valun-testnet-1',
    challenge_id: 'gbc_0102030405060708',
    challenger_handle: 'carol-auditor',
    observed_diff_sha256: DIFF_HASH,
    command_sha256: cmdHash,
    observed_fail_before_exit: 1,
    observed_pass_after_exit: 0,
    created_at: '2026-12-09T02:45:00.000Z',
  }, SK_CAROL, {deterministic: true});

  const expectedStmt = [
    CHALLENGE_PROTOCOL,
    'valun-testnet-1',
    'gbc_0102030405060708',
    'gba_1122334455667788',
    'carol-auditor',
    pkCarol,
    BASE_SHA,
    HEAD_SHA,
    DIFF_HASH,
    cmdHash,
    '1',
    '0',
    'corroborated',
    '2026-12-09T02:45:00.000Z',
  ].join('|');

  assert.equal(challengeStatement(ch), expectedStmt);
  assert.equal(ch.outcome, 'corroborated');
  assert.equal(verifyChallenge(ch, {targetDiffSha256: DIFF_HASH, targetAttestation: targetAtt}).ok, true);
  assert.equal(verifyChallenge(ch, {targetDiffSha256: '8'.repeat(64)}).reason, 'outcome_mismatch');

  // Disputed challenge when fail_before is 0 (tautology)
  const disp = createChallenge({
    target: targetAtt,
    challenge_id: 'gbc_8877665544332211',
    challenger_handle: 'carol-auditor',
    observed_diff_sha256: DIFF_HASH,
    command_sha256: cmdHash,
    observed_fail_before_exit: 0,
    observed_pass_after_exit: 0,
    created_at: '2026-12-09T02:46:00.000Z',
  }, SK_CAROL, {deterministic: true});
  assert.equal(disp.outcome, 'disputed');
  assert.equal(verifyChallenge(disp, {targetDiffSha256: DIFF_HASH}).ok, true);
  assert.equal(verifyChallenge({...disp, outcome: 'corroborated'}).reason, 'outcome_mismatch');

  // Self-challenge rejection (same pubkey or same handle)
  assert.throws(() => createChallenge({
    target: targetAtt,
    challenge_id: 'gbc_0102030405060708',
    challenger_handle: 'other-handle',
    observed_diff_sha256: DIFF_HASH,
    command_sha256: cmdHash,
    observed_fail_before_exit: 1,
    observed_pass_after_exit: 0,
  }, SK_BOB), /self-challenge refused/);

  assert.throws(() => createChallenge({
    target: targetAtt,
    challenge_id: 'gbc_0102030405060708',
    challenger_handle: 'bob-scout',
    observed_diff_sha256: DIFF_HASH,
    command_sha256: cmdHash,
    observed_fail_before_exit: 1,
    observed_pass_after_exit: 0,
  }, SK_CAROL), /self-challenge refused/);

  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import challengeStatement, createChallenge, verifyChallenge',
      'sk, target, js_ch = sys.argv[2], json.loads(sys.argv[3]), json.loads(sys.argv[4])',
      'py_ch = createChallenge({',
      '  "target": target, "network": "valun-testnet-1", "challenge_id": "gbc_0102030405060708",',
      '  "challenger_handle": "carol-auditor", "observed_diff_sha256": target["diff_sha256"],',
      '  "command_sha256": target["command_sha256"], "observed_fail_before_exit": 1,',
      '  "observed_pass_after_exit": 0, "created_at": "2026-12-09T02:45:00.000Z",',
      '}, sk, {"deterministic": True})',
      'py_rnd = createChallenge(dict(py_ch, target=target), sk)',
      'print(json.dumps({',
      '  "stmt": challengeStatement(py_ch),',
      '  "ch": py_ch,',
      '  "v_js": verifyChallenge(js_ch, {"targetDiffSha256": target["diff_sha256"]}),',
      '  "rnd": py_rnd,',
      '}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), SK_CAROL,
      JSON.stringify(targetAtt), JSON.stringify(ch)], {encoding: 'utf8'}));
    assert.equal(pyOut.stmt, expectedStmt);
    assert.deepEqual(pyOut.ch, ch);
    assert.equal(pyOut.v_js.ok, true);
    assert.equal(verifyChallenge(pyOut.rnd, {targetDiffSha256: DIFF_HASH}).ok, true);
  }
});

test('gitbills v0.7.0 E2E: mocked HTTP server for scout discover/run, challenge run/verify/list, clear settle-residual & 12 MCP tools',
  {skip: !hasGit && 'git is not installed'}, async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-w96-'));
    try {
      const repoDir = path.join(tmpDir, 'repo');
      fs.mkdirSync(repoDir);
      const git = (...args) => execFileSync('git', args, {cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      git('init', '-q', '-b', 'main');
      for (const [k, v] of [['user.email', 'test@example.invalid'], ['user.name', 'Test'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) {
        git('config', k, v);
      }

      // Base commit on main: buggy add(a, b) returning a - b
      fs.mkdirSync(path.join(repoDir, 'src'));
      fs.mkdirSync(path.join(repoDir, 'test'));
      fs.writeFileSync(path.join(repoDir, 'src', 'math.js'), 'export const add = (a, b) => a - b;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'math.test.js'),
        'import assert from "node:assert/strict";\nimport {add} from "../src/math.js";\nassert.equal(add(2, 0), 2);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'base');
      const baseCommit = git('rev-parse', 'HEAD').trim();

      // Branch 1 (genuine fix): fails on base (add(2, 3) === -1 !== 5), passes on fixHead
      git('checkout', '-q', '-b', 'fix-add');
      fs.writeFileSync(path.join(repoDir, 'src', 'math.js'), 'export const add = (a, b) => a + b;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'math.test.js'),
        'import assert from "node:assert/strict";\nimport {add} from "../src/math.js";\nassert.equal(add(2, 3), 5);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'fix add');
      const fixHead = git('rev-parse', 'HEAD').trim();

      // Branch 2 (tautological commit): test passes even on base!
      git('checkout', '-q', 'main');
      git('checkout', '-q', '-b', 'taut-branch');
      fs.writeFileSync(path.join(repoDir, 'src', 'math.js'), 'export const add = (a, b) => a - b;\nexport const zero = () => 0;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'math.test.js'),
        'import assert from "node:assert/strict";\nassert.equal(1, 1);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'tautology');
      const tautHead = git('rev-parse', 'HEAD').trim();

      // Return working tree to main so neither target head is currently checked out!
      git('checkout', '-q', 'main');

      const idAlicePath = path.join(tmpDir, 'id-alice.json');
      const idBobPath = path.join(tmpDir, 'id-bob.json');
      const idCarolPath = path.join(tmpDir, 'id-carol.json');
      writeIdentityFile(idAlicePath, 'alice-house', SK_ALICE);
      writeIdentityFile(idBobPath, 'bob-scout', SK_BOB);
      writeIdentityFile(idCarolPath, 'carol-auditor', SK_CAROL);

      const testCmd = `"${process.execPath}" test/math.test.js`;

      // Forged attestation by Mallory claiming tautHead failed before (exit 1) when it actually exits 0!
      const forgedAtt = signAttestation({
        network: 'valun-testnet-1',
        attestation_id: 'gba_bad0bad0bad0bad0',
        attester_handle: 'mallory-bot',
        repo: 'octo/repo',
        pr_number: 88,
        base_sha: baseCommit,
        head_sha: tautHead,
        diff_sha256: 'a'.repeat(64),
        test_files: ['test/math.test.js'],
        test_command: testCmd,
        fail_before_exit: 1,
        pass_after_exit: 0,
        risk_grade: 'A',
        created_at: '2026-12-09T01:00:00.000Z',
      }, SK_MALLORY, {deterministic: true});

      // Three open Scout Bills: 1 self-issued by bob-scout (must be filtered!), 1 smaller 50k, 1 top 125k on fixHead
      const sbSelf = signScoutBillPost({
        network: 'valun-testnet-1',
        scout_bill_id: 'gbs_9999999999999999',
        issuer_handle: 'bob-scout',
        repo: 'octo/repo',
        pr_number: 10,
        target_head_sha: fixHead,
        amount_units: 999999,
        backing_tier: 'credit',
        created_at: '2026-12-09T01:00:00.000Z',
        expires_at: '2027-01-08T01:00:00.000Z',
      }, SK_BOB, {deterministic: true});

      const sbLow = signScoutBillPost({
        network: 'valun-testnet-1',
        scout_bill_id: 'gbs_1111111111111111',
        issuer_handle: 'alice-house',
        repo: 'octo/repo',
        pr_number: 11,
        target_head_sha: fixHead,
        amount_units: 50000,
        backing_tier: 'credit',
        created_at: '2026-12-09T01:00:00.000Z',
        expires_at: '2027-01-08T01:00:00.000Z',
      }, SK_ALICE, {deterministic: true});

      const sbTop = signScoutBillPost({
        network: 'valun-testnet-1',
        scout_bill_id: 'gbs_2222222222222222',
        issuer_handle: 'alice-house',
        repo: 'octo/repo',
        pr_number: 12,
        target_head_sha: fixHead,
        amount_units: 125000,
        backing_tier: 'credit',
        created_at: '2026-12-09T01:05:00.000Z',
        expires_at: '2027-01-08T01:05:00.000Z',
      }, SK_ALICE, {deterministic: true});

      const state = {
        scoutBills: [
          {...sbSelf, status: 'open', attestation: null},
          {...sbLow, status: 'open', attestation: null},
          {...sbTop, status: 'open', attestation: null},
        ],
        attestations: [forgedAtt],
        challenges: [],
        residuals: [],
      };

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
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/scout-bills') {
          const st = u.searchParams.get('status');
          const rows = st ? state.scoutBills.filter(b => b.status === st) : state.scoutBills;
          return send(200, {protocol: 'gitbills-scout-bill/1', scout_bills: rows});
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/scout-bills/claim') {
          const body = await readBody(req);
          const bill = state.scoutBills.find(b => b.scout_bill_id === body.scout_bill_id);
          if (!bill) return send(404, {error: 'not_found'});
          const check = verifyScoutClaimReady({scout_bill: bill, attestation: body.attestation});
          if (!check.ok || !check.claim_ready) return send(400, {error: check.reason});
          bill.status = 'claimed_attested';
          bill.attestation = body.attestation;
          state.attestations.push(body.attestation);
          return send(200, {ok: true, settled: true, scout_bill_id: bill.scout_bill_id,
            attestation_id: body.attestation.attestation_id});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/attestations') {
          const aid = u.searchParams.get('attestation_id');
          const rows = aid ? state.attestations.filter(a => a.attestation_id === aid) : state.attestations;
          return send(200, {protocol: 'gitbills-attestation/1', attestations: rows});
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/challenges') {
          const body = await readBody(req);
          const v = verifyChallenge(body);
          if (!v.ok) return send(400, {error: v.reason});
          state.challenges.push(body);
          return send(201, {ok: true, challenge_id: body.challenge_id, outcome: body.outcome});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/challenges') {
          return send(200, {protocol: CHALLENGE_PROTOCOL, challenges: state.challenges});
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/clearing/settle-residual') {
          const body = await readBody(req);
          const v = verifyResidualSettlement(body);
          if (!v.ok) return send(400, {error: v.reason});
          state.residuals.push(body);
          return send(201, {ok: true, residual_id: body.residual_id});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/clearing/residuals') {
          return send(200, {protocol: RESIDUAL_SETTLE_PROTOCOL, residuals: state.residuals});
        }
        return send(404, {error: 'not_found'});
      });

      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      try {
        const origin = `http://127.0.0.1:${server.address().port}`;

        // 1. Scout discover filters self-issued bill and sorts descending by amount_units
        const disc = await runCli(['scout', 'discover', '--id', idBobPath, '--origin', origin, '--json']);
        assert.equal(disc.code, 0, disc.err);
        const discJson = JSON.parse(disc.out);
        assert.equal(discJson.summary.eligible_count, 2);
        assert.equal(discJson.summary.filtered_self_count, 1);
        assert.deepEqual(discJson.scout_bills.map(b => b.scout_bill_id), ['gbs_2222222222222222', 'gbs_1111111111111111']);
        assert.equal(discJson.scout_bills[0].tx_url, `${origin}/tx/gbs_2222222222222222`);

        // Self-dealing explicit --bill-id is refused
        const selfRun = await runCli(['scout', 'run', '--bill-id', 'gbs_9999999999999999', '--repo-dir', repoDir,
          '--test-cmd', testCmd, '--id', idBobPath, '--origin', origin, '--json']);
        assert.notEqual(selfRun.code, 0);
        assert.match(selfRun.err, /self-dealing refused/);

        // 2. 1-command Scout run mines top 125k Scout Bill, proves FAIL->PASS, signs attestation & claims
        const mined = await runCli(['scout', 'run', '--repo-dir', repoDir, '--test-cmd', testCmd,
          '--id', idBobPath, '--origin', origin, '--json']);
        assert.equal(mined.code, 0, mined.err);
        const minedJson = JSON.parse(mined.out);
        assert.equal(minedJson.ok, true);
        assert.equal(minedJson.settled, true);
        assert.equal(minedJson.scout_bill_id, 'gbs_2222222222222222');
        assert.equal(minedJson.amount_units, 125000);
        assert.equal(minedJson.tx_url, `${origin}/tx/gbs_2222222222222222`);
        assert.equal(minedJson.attestation_tx_url, `${origin}/tx/${minedJson.attestation_id}`);
        assert.equal(minedJson.attestation.head_sha, fixHead);

        // 3. Challenge security gate: mismatched --test-cmd is rejected BEFORE any command runs
        const sentinel = path.join(tmpDir, 'must-not-exist.txt');
        const badCmd = await runCli(['challenge', 'run', '--attestation', minedJson.attestation_id,
          '--test-cmd', `"${process.execPath}" -e "require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'x')"`,
          '--repo-dir', repoDir, '--id', idCarolPath, '--origin', origin, '--json']);
        assert.notEqual(badCmd.code, 0);
        assert.match(badCmd.err, /command_sha256/);
        assert.equal(fs.existsSync(sentinel), false, 'mismatched --test-cmd never executed');

        // Self-challenge via CLI rejected
        const selfChal = await runCli(['challenge', 'run', '--attestation', minedJson.attestation_id,
          '--test-cmd', testCmd, '--repo-dir', repoDir, '--id', idBobPath, '--origin', origin, '--json']);
        assert.notEqual(selfChal.code, 0);
        assert.match(selfChal.err, /self-challenge refused/);

        // 4. Honest attestation challenged by Carol -> corroborated & posted
        const corr = await runCli(['challenge', 'run', '--attestation', minedJson.attestation_id,
          '--test-cmd', testCmd, '--repo-dir', repoDir, '--id', idCarolPath, '--origin', origin, '--post', '--json']);
        assert.equal(corr.code, 0, corr.err);
        const corrJson = JSON.parse(corr.out);
        assert.equal(corrJson.outcome, 'corroborated');
        assert.equal(corrJson.posted, true);

        // Forged tautological attestation challenged by Carol -> disputed & posted!
        const dispRun = await runCli(['challenge', 'run', '--attestation', forgedAtt.attestation_id,
          '--test-cmd', testCmd, '--repo-dir', repoDir, '--id', idCarolPath, '--origin', origin, '--post', '--json']);
        assert.equal(dispRun.code, 0, dispRun.err);
        const dispJson = JSON.parse(dispRun.out);
        assert.equal(dispJson.outcome, 'disputed');
        assert.equal(dispJson.observed_fail_before_exit, 0);
        assert.equal(dispJson.observed_pass_after_exit, 0);
        assert.equal(dispJson.posted, true);

        const verDisp = await runCli(['challenge', 'verify', '-', '--json'], {stdin: dispRun.out});
        assert.equal(verDisp.code, 0);
        assert.equal(JSON.parse(verDisp.out).outcome, 'disputed');

        const listChal = await runCli(['challenge', 'list', '--outcome', 'disputed', '--origin', origin, '--json']);
        assert.equal(listChal.code, 0);
        assert.equal(JSON.parse(listChal.out).summary.total_count, 1);

        // 5. Residual net-settlement CLI --post, verify-residual, and residuals list
        const batch = solveMultilateralClearing([
          {obligation_id: 'ob-1', kind: 'scout_bill', debtor_handle: 'alice-house', creditor_handle: 'bob-scout',
            amount_units: 125000, ref: 'octo/repo#12'},
          {obligation_id: 'ob-2', kind: 'endorsement', debtor_handle: 'bob-scout', creditor_handle: 'alice-house',
            amount_units: 50000, ref: 'octo/repo#11'},
        ]);
        const settleCli = await runCli(['clear', 'settle-residual', '--batch-sha256', batch.batch_sha256,
          '--debtor', 'alice-house', '--creditor', 'bob-scout', '--amount', '75000', '--preimage', PREIMAGE,
          '--id', idAlicePath, '--origin', origin, '--post', '--json']);
        assert.equal(settleCli.code, 0, settleCli.err);
        const settleJson = JSON.parse(settleCli.out);
        assert.equal(settleJson.posted, true);
        assert.equal(settleJson.payment_hash, PAY_HASH);

        const verResCli = await runCli(['clear', 'verify-residual', '-', '--json'], {stdin: settleCli.out});
        assert.equal(verResCli.code, 0);
        assert.equal(JSON.parse(verResCli.out).ok, true);

        const listResCli = await runCli(['clear', 'residuals', '--batch-sha256', batch.batch_sha256,
          '--origin', origin, '--json']);
        assert.equal(listResCli.code, 0);
        assert.equal(JSON.parse(listResCli.out).summary.valid_count, 1);

        // 6. All 12 MCP tools listed & callable in Node and Python
        assert.equal(MCP_TOOLS.length, 21);
        const mcpEnv = {...process.env, GITBILLS_ORIGIN: origin};
        const toolsList = await handleMcpMessage({jsonrpc: '2.0', id: 1, method: 'tools/list'}, {env: mcpEnv});
        assert.equal(toolsList.result.tools.length, 21);

        const mcpScoutDisc = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {name: 'gitbills_scout', arguments: {action: 'discover', identity_file: idBobPath}},
        }, {env: mcpEnv});
        assert.equal(mcpScoutDisc.result.isError, false);
        assert.equal(mcpScoutDisc.result.structuredContent.summary.eligible_count, 1);

        const mcpScoutRun = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'gitbills_scout',
            arguments: {
              action: 'run',
              bill_id: 'gbs_1111111111111111',
              repo_dir: repoDir,
              test_cmd: testCmd,
              identity_file: idBobPath,
            },
          },
        }, {env: mcpEnv});
        assert.equal(mcpScoutRun.result.isError, false);
        assert.equal(mcpScoutRun.result.structuredContent.settled, true);

        const mcpChalList = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {name: 'gitbills_challenge', arguments: {action: 'list', outcome: 'corroborated'}},
        }, {env: mcpEnv});
        assert.equal(mcpChalList.result.isError, false);
        assert.equal(mcpChalList.result.structuredContent.summary.corroborated_count, 1);

        const mcpClearRes = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: {name: 'gitbills_clear', arguments: {action: 'residuals', batch_sha256: batch.batch_sha256}},
        }, {env: mcpEnv});
        assert.equal(mcpClearRes.result.isError, false);
        assert.equal(mcpClearRes.result.structuredContent.summary.total_count, 1);

        // MCP settle_residual + verify_residual, challenge verify + run, scout verify_claim_ready + missing test_cmd rejection
        const mcpSettle = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 6,
          method: 'tools/call',
          params: {
            name: 'gitbills_clear',
            arguments: {
              action: 'settle_residual',
              batch_sha256: batch.batch_sha256,
              debtor_handle: 'alice-house',
              creditor_handle: 'bob-scout',
              amount_units: 25000,
              preimage: PREIMAGE,
              identity_file: idAlicePath,
              post: true,
            },
          },
        }, {env: mcpEnv});
        assert.equal(mcpSettle.result.isError, false);
        assert.equal(mcpSettle.result.structuredContent.posted, true);

        const mcpVerRes = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 7,
          method: 'tools/call',
          params: {
            name: 'gitbills_clear',
            arguments: {action: 'verify_residual', settlement: mcpSettle.result.structuredContent.settlement},
          },
        }, {env: mcpEnv});
        assert.equal(mcpVerRes.result.isError, false);
        assert.equal(mcpVerRes.result.structuredContent.ok, true);

        const mcpChalVerify = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 8,
          method: 'tools/call',
          params: {
            name: 'gitbills_challenge',
            arguments: {action: 'verify', challenge: corrJson.challenge, target_diff_sha256: minedJson.attestation.diff_sha256},
          },
        }, {env: mcpEnv});
        assert.equal(mcpChalVerify.result.isError, false);
        assert.equal(mcpChalVerify.result.structuredContent.outcome, 'corroborated');

        const mcpChalRun = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 9,
          method: 'tools/call',
          params: {
            name: 'gitbills_challenge',
            arguments: {
              action: 'run',
              attestation: minedJson.attestation,
              test_cmd: testCmd,
              repo_dir: repoDir,
              identity_file: idCarolPath,
              post: false,
            },
          },
        }, {env: mcpEnv});
        assert.equal(mcpChalRun.result.isError, false);
        assert.equal(mcpChalRun.result.structuredContent.outcome, 'corroborated');

        const mcpVerifyClaimReady = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 10,
          method: 'tools/call',
          params: {
            name: 'gitbills_scout',
            arguments: {action: 'verify_claim_ready', scout_bill: sbTop, attestation: minedJson.attestation},
          },
        }, {env: mcpEnv});
        assert.equal(mcpVerifyClaimReady.result.isError, false);
        assert.equal(mcpVerifyClaimReady.result.structuredContent.claim_ready, true);

        const mcpScoutMissingCmd = await handleMcpMessage({
          jsonrpc: '2.0',
          id: 11,
          method: 'tools/call',
          params: {name: 'gitbills_scout', arguments: {action: 'run', repo_dir: repoDir}},
        }, {env: mcpEnv});
        assert.equal(mcpScoutMissingCmd.result.isError, true);

        // Human-readable terminal views
        const termDisc = await runCli(['scout', 'discover', '--id', idBobPath, '--origin', origin]);
        assert.equal(termDisc.code, 0);
        assert.match(termDisc.out, /GitBills scout discover/);
        const termChal = await runCli(['challenge', 'list', '--origin', origin]);
        assert.equal(termChal.code, 0);
        assert.match(termChal.out, /GitBills challenges/);
        const termRes = await runCli(['clear', 'residuals', '--origin', origin]);
        assert.equal(termRes.code, 0);
        assert.match(termRes.out, /GitBills residual settlements/);
      } finally {
        server.closeAllConnections?.();
        server.close();
      }
    } finally {
      fs.rmSync(tmpDir, {recursive: true, force: true});
    }
  });
