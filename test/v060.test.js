import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {
  ATTESTATION_PROTOCOL,
  CLEARING_BATCH_PROTOCOL,
  HTLC_REVEAL_PROTOCOL,
  SCOUT_BILL_PROTOCOL,
  SCOUT_POST_STATEMENT_PROTOCOL,
  asciiJson,
  attestationStatement,
  computeCommandSha256,
  computeTestFilesSha256,
  createAttestationId,
  createScoutBillId,
  derivePublicKey,
  formatAttestationTrailer,
  handleMcpMessage,
  hexToBytes,
  htlcRevealStatement,
  main,
  parseAttestationTrailer,
  schnorrVerify,
  scoutBillPostStatement,
  sha256Hex,
  signAttestation,
  signHtlcReveal,
  signProofAttestation,
  signScoutBillPost,
  solveMultilateralClearing,
  verifyAttestation,
  verifyBillPayload,
  verifyClearingBatch,
  verifyHtlcReveal,
  verifyScoutBillPost,
  verifyScoutBundle,
} from '../src/index.js';

const BASE_SHA = '1111111111111111111111111111111111111111';
const HEAD_SHA = '2222222222222222222222222222222222222222';
const DIFF_HASH = '3333333333333333333333333333333333333333333333333333333333333333';
const SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1';
const SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-v060-'));
const hasGit = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();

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

async function runCli(argv, {cwd = process.cwd(), env = {}, stdin = null, fetch = null} = {}) {
  const out = [], err = [];
  const code = await main(argv, {
    out: s => out.push(s),
    err: s => err.push(s),
    cwd,
    env: {PATH: process.env.PATH ?? process.env.Path ?? '', SystemRoot: process.env.SystemRoot ?? '', ...env},
    readStdin: () => ({bytes: Buffer.from(stdin ?? '', 'utf8')}),
    fetch: fetch ?? (async () => { throw new Error('no network in tests'); }),
  });
  return {code, out: out.join('\n'), err: err.join('\n')};
}

test('gitbills-attestation/1: canonical 16-line statement, trailers, tamper rejection, and cross-runtime Python parity', () => {
  assert.match(createAttestationId(), /^gba_[0-9a-f]{16}$/);
  const unsortedFiles = ['tests/test_z.py', 'tests/test_a.py'];
  const expectedFilesHash = sha256Hex('tests/test_a.py\ntests/test_z.py');
  const cmd = 'pytest -q tests/test_a.py tests/test_z.py';
  const expectedCmdHash = sha256Hex(cmd);
  assert.equal(computeTestFilesSha256(unsortedFiles), expectedFilesHash);
  assert.equal(computeCommandSha256(cmd), expectedCmdHash);

  const att = signAttestation({
    network: 'valun-testnet-1',
    attestation_id: 'gba_0102030405060708',
    attester_handle: 'scout-bob',
    repo: 'FitzSS/GitBills',
    pr_number: 42,
    base_sha: BASE_SHA.toUpperCase(),
    head_sha: HEAD_SHA.toUpperCase(),
    diff_sha256: DIFF_HASH.toUpperCase(),
    test_files: unsortedFiles,
    test_command: cmd,
    fail_before_exit: 1,
    pass_after_exit: 0,
    risk_grade: 'A',
    created_at: '2026-12-09T01:02:03.000Z',
  }, SK_BOB, {deterministic: true});

  const pkBob = derivePublicKey(SK_BOB);
  const expectedStmt = [
    'gitbills-attestation/1',
    'valun-testnet-1',
    'gba_0102030405060708',
    'scout-bob',
    pkBob,
    'fitzss/gitbills',
    '42',
    BASE_SHA,
    HEAD_SHA,
    DIFF_HASH,
    expectedFilesHash,
    expectedCmdHash,
    '1',
    '0',
    'A',
    '2026-12-09T01:02:03.000Z',
  ].join('\n');
  assert.equal(expectedStmt.split('\n').length, 16);
  assert.equal(attestationStatement(att), expectedStmt);
  assert.equal(schnorrVerify(att.signature, expectedStmt, pkBob), true);

  // Repo null serializes as '-' on line 6 and pr_number 0 on line 7
  const localAtt = signAttestation({
    attestation_id: 'gba_1111222233334444',
    attester_handle: 'scout-bob',
    repo: null,
    pr_number: 0,
    base_sha: BASE_SHA,
    head_sha: HEAD_SHA,
    diff_sha256: DIFF_HASH,
    test_files: ['test/a.test.js'],
    test_command: 'node --test test/a.test.js',
    fail_before_exit: 2,
    pass_after_exit: 0,
    risk_grade: 'B',
    created_at: '2026-12-09T01:02:03Z',
  }, SK_BOB, {deterministic: true});
  assert.equal(attestationStatement(localAtt).split('\n')[5], '-');
  assert.equal(attestationStatement(localAtt).split('\n')[6], '0');
  assert.equal(verifyAttestation(localAtt).ok, true);
  assert.equal(verifyAttestation(localAtt).repo, null);

  // Trailer formatting, multi-trailer commit extraction (last line wins), and offline verification
  const trailer = formatAttestationTrailer(att);
  const trailerLines = trailer.split('\n');
  assert.equal(trailerLines.length, 2);
  assert.equal(
    trailerLines[0],
    `GitBills-Proof: gitbills-attestation/1 PROVEN head=${HEAD_SHA.slice(0, 12)} diff=${DIFF_HASH.slice(0, 12)} by=@scout-bob (${pkBob.slice(0, 10)})`,
  );
  assert.match(trailerLines[1], /^GitBills-Attestation: [A-Za-z0-9_-]{40,16384}$/);
  assert.ok(!trailerLines[1].includes('='));

  const commitText = [
    'fix: guard boundary in parser',
    '',
    'Regression test fails before and passes after.',
    '',
    formatAttestationTrailer(localAtt),
    ...trailer.split('\n').map(l => `    ${l}`),
  ].join('\n');
  const parsedFromCommit = parseAttestationTrailer(commitText);
  assert.deepEqual(parsedFromCommit, att);
  const verCommit = verifyAttestation(commitText);
  assert.equal(verCommit.ok, true);
  assert.equal(verCommit.attestation_id, 'gba_0102030405060708');
  assert.equal(verCommit.repo, 'fitzss/gitbills');
  assert.equal(verifyAttestation({attestation: att}).ok, true);

  // Tamper rejections
  for (const [mut, expectedReason] of [
    [{...att, test_files: ['tests/test_other.py']}, 'test_files_sha256_mismatch'],
    [{...att, test_files: ['tests/test_other.py'], test_files_sha256: sha256Hex('tests/test_other.py')}, 'invalid_signature'],
    [{...att, test_command: 'pytest -q tests/test_evil.py'}, 'command_sha256_mismatch'],
    [{...att, test_command: 'pytest -q', command_sha256: sha256Hex('pytest -q')}, 'invalid_signature'],
    [{...att, diff_sha256: '4'.repeat(64)}, 'invalid_signature'],
    [{...att, head_sha: '5'.repeat(40)}, 'invalid_signature'],
    [{...att, fail_before_exit: 0}, 'invalid_fail_before_exit'],
    [{...att, pass_after_exit: 1}, 'invalid_pass_after_exit'],
    [{...att, risk_grade: 'Z'}, 'invalid_risk_grade'],
    [{...att, test_files: ['../escape.py']}, 'invalid_test_files'],
    [{...att, test_files: []}, 'invalid_test_files'],
    ['commit with no trailer', 'missing_attestation_trailer'],
    [`GitBills-Attestation: ${'A'.repeat(48)}`, 'invalid_attestation_trailer'],
  ]) {
    const r = verifyAttestation(mut);
    assert.equal(r.ok, false, expectedReason);
    assert.equal(r.reason, expectedReason);
  }

  // Cross-runtime byte parity with Python
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import attestationStatement, signAttestation, verifyAttestation, formatAttestationTrailer',
      'sk, js_att, js_trailer = sys.argv[2], json.loads(sys.argv[3]), sys.argv[4]',
      'py_att = signAttestation({',
      '  "network": "valun-testnet-1", "attestation_id": "gba_0102030405060708", "attester_handle": "scout-bob",',
      '  "repo": "FitzSS/GitBills", "pr_number": 42,',
      '  "base_sha": js_att["base_sha"], "head_sha": js_att["head_sha"], "diff_sha256": js_att["diff_sha256"],',
      '  "test_files": ["tests/test_z.py", "tests/test_a.py"],',
      '  "test_command": js_att["test_command"], "fail_before_exit": 1, "pass_after_exit": 0,',
      '  "risk_grade": "A", "created_at": "2026-12-09T01:02:03.000Z",',
      '}, sk, {"deterministic": True})',
      'py_rnd = signAttestation(dict(py_att), sk)',
      'print(json.dumps({',
      '  "stmt": attestationStatement(py_att),',
      '  "att": py_att,',
      '  "trailer": formatAttestationTrailer(py_att),',
      '  "v_trailer": verifyAttestation(js_trailer),',
      '  "rnd": py_rnd,',
      '}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), SK_BOB,
      JSON.stringify(att), trailer], {encoding: 'utf8'}));
    assert.equal(pyOut.stmt, expectedStmt);
    assert.deepEqual(pyOut.att, att);
    assert.equal(pyOut.trailer, trailer);
    assert.deepEqual(pyOut.v_trailer, verifyAttestation(trailer));
    assert.equal(verifyAttestation(pyOut.rnd).ok, true);
  }
});

test('gitbills-scout-bill/1 & gitbills-htlc-reveal/1: signing, bundle verification, preimage hash check, CLI, HTTP, and Python parity', async () => {
  assert.match(createScoutBillId(), /^gbs_[0-9a-f]{16}$/);
  const preimage = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
  const payHash = sha256Hex(hexToBytes(preimage));

  // Non-HTLC scout bill rejects non-zero payment_hash; pow_htlc requires non-zero payment_hash
  assert.throws(() => signScoutBillPost({
    scout_bill_id: 'gbs_0102030405060708',
    issuer_handle: 'issuer-alice',
    repo: 'octo/repo',
    pr_number: 17,
    target_head_sha: HEAD_SHA,
    backing_tier: 'credit',
    payment_hash: payHash,
  }, SK_ALICE), /64 zeros unless backing_tier is pow_htlc/);
  assert.throws(() => signScoutBillPost({
    scout_bill_id: 'gbs_0102030405060708',
    issuer_handle: 'issuer-alice',
    repo: 'octo/repo',
    pr_number: 17,
    target_head_sha: HEAD_SHA,
    backing_tier: 'pow_htlc',
  }, SK_ALICE), /non-zero 64-hex payment_hash/);

  const sb = signScoutBillPost({
    network: 'valun-testnet-1',
    scout_bill_id: 'gbs_0102030405060708',
    issuer_handle: 'issuer-alice',
    repo: 'FitzSS/GitBills',
    pr_number: 17,
    target_head_sha: HEAD_SHA,
    target_diff_sha256: DIFF_HASH,
    amount_units: 150000,
    backing_tier: 'pow_htlc',
    payment_hash: payHash.toUpperCase(),
    created_at: '2026-12-09T00:00:00.000Z',
    expires_at: '2027-01-08T00:00:00.000Z',
  }, SK_ALICE, {deterministic: true});

  const pkAlice = derivePublicKey(SK_ALICE);
  const expectedSbStmt = [
    SCOUT_POST_STATEMENT_PROTOCOL,
    'valun-testnet-1',
    'gbs_0102030405060708',
    'issuer-alice',
    pkAlice,
    'fitzss/gitbills',
    '17',
    HEAD_SHA,
    DIFF_HASH,
    '150000',
    'pow_htlc',
    payHash,
    '2026-12-09T00:00:00.000Z',
    '2027-01-08T00:00:00.000Z',
  ].join('\n');
  assert.equal(expectedSbStmt.split('\n').length, 14);
  assert.equal(scoutBillPostStatement(sb), expectedSbStmt);
  assert.equal(verifyScoutBillPost(sb).ok, true);
  assert.equal(verifyScoutBillPost(sb, {nowMs: Date.parse('2027-02-01T00:00:00.000Z')}).reason, 'bill_expired');

  const att = signAttestation({
    network: 'valun-testnet-1',
    attestation_id: 'gba_1122334455667788',
    attester_handle: 'scout-bob',
    repo: 'fitzss/gitbills',
    pr_number: 17,
    base_sha: BASE_SHA,
    head_sha: HEAD_SHA,
    diff_sha256: DIFF_HASH,
    test_files: ['test/fix.test.js'],
    test_command: 'node --test test/fix.test.js',
    fail_before_exit: 1,
    pass_after_exit: 0,
    risk_grade: 'A',
    created_at: '2026-12-09T02:00:00.000Z',
  }, SK_BOB, {deterministic: true});

  const bundleRes = verifyScoutBundle({scout_bill: sb, attestation: att});
  assert.equal(bundleRes.ok, true);
  assert.equal(bundleRes.kind, 'scout_bundle');
  assert.deepEqual(verifyBillPayload({scout_bill: sb, attestation: att}), bundleRes);
  assert.equal(verifyBillPayload(sb).kind, 'scout_bill');

  // Cross-field scout bundle mismatches
  const wrongHeadAtt = signAttestation({...att, head_sha: '9'.repeat(40)}, SK_BOB);
  const wrongDiffAtt = signAttestation({...att, diff_sha256: '8'.repeat(64)}, SK_BOB);
  const wrongPrAtt = signAttestation({...att, pr_number: 99}, SK_BOB);
  const wrongRepoAtt = signAttestation({...att, repo: 'other/repo'}, SK_BOB);
  const wrongNetAtt = signAttestation({...att, network: 'other-net-1'}, SK_BOB);
  assert.equal(verifyScoutBundle({scout_bill: sb, attestation: wrongHeadAtt}).reason, 'head_sha_mismatch');
  assert.equal(verifyScoutBundle({scout_bill: sb, attestation: wrongDiffAtt}).reason, 'diff_sha256_mismatch');
  assert.equal(verifyScoutBundle({scout_bill: sb, attestation: wrongPrAtt}).reason, 'pr_number_mismatch');
  assert.equal(verifyScoutBundle({scout_bill: sb, attestation: wrongRepoAtt}).reason, 'repo_mismatch');
  assert.equal(verifyScoutBundle({scout_bill: sb, attestation: wrongNetAtt}).reason, 'network_mismatch');

  // HTLC Preimage Reveal (8-line statement + sha256(bytes.fromhex(preimage)) === payment_hash)
  const reveal = signHtlcReveal({
    network: 'valun-testnet-1',
    bill_id: sb.scout_bill_id,
    revealer_handle: 'issuer-alice',
    preimage: preimage.toUpperCase(),
    revealed_at: '2026-12-09T03:00:00.000Z',
  }, SK_ALICE, {deterministic: true});
  assert.equal(reveal.protocol, HTLC_REVEAL_PROTOCOL);
  assert.equal(reveal.payment_hash, payHash);
  const expectedRevStmt = [
    'gitbills-htlc-reveal/1',
    'valun-testnet-1',
    'gbs_0102030405060708',
    'issuer-alice',
    pkAlice,
    payHash,
    preimage,
    '2026-12-09T03:00:00.000Z',
  ].join('\n');
  assert.equal(expectedRevStmt.split('\n').length, 8);
  assert.equal(htlcRevealStatement(reveal), expectedRevStmt);
  assert.equal(verifyHtlcReveal(reveal).ok, true);
  assert.equal(verifyBillPayload(reveal).kind, 'htlc_reveal');
  assert.equal(verifyHtlcReveal({...reveal, preimage: 'f'.repeat(64)}).reason, 'preimage_hash_mismatch');
  assert.throws(() => signHtlcReveal({
    bill_id: sb.scout_bill_id,
    revealer_handle: 'issuer-alice',
    preimage,
    payment_hash: 'a'.repeat(64),
  }, SK_ALICE), /does not match payment_hash/);

  // CLI end-to-end for scout-post, scout-claim, scout-list, reveal-preimage, and bill verify against mock HTTP server
  const dir = tmp();
  const idAlice = path.join(dir, 'alice.json');
  const idBob = path.join(dir, 'bob.json');
  assert.equal((await runCli(['id', 'init', '--handle', 'alice-house', '--identity', idAlice], {cwd: dir})).code, 0);
  assert.equal((await runCli(['id', 'init', '--handle', 'bob-scout', '--identity', idBob], {cwd: dir})).code, 0);

  const scoutStore = [];
  const reveals = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const send = (code, body) => { res.writeHead(code, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/scout-bills') {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyScoutBillPost(body).ok, true);
        scoutStore.push({...body, status: 'open', attestation: null});
        send(201, {ok: true, scout_bill_id: body.scout_bill_id, status: 'open'});
      });
      return;
    }
    if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/scout-bills/claim') {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyAttestation(body.attestation).ok, true);
        const found = scoutStore.find(x => x.scout_bill_id === body.scout_bill_id);
        if (found) { found.status = 'claimed_attested'; found.attestation = body.attestation; }
        send(200, {ok: true, scout_bill_id: body.scout_bill_id, status: 'claimed_attested'});
      });
      return;
    }
    if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/scout-bills') {
      return send(200, {protocol: SCOUT_BILL_PROTOCOL, scout_bills: scoutStore});
    }
    if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/bills/reveal-preimage') {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyHtlcReveal(body).ok, true);
        reveals.push(body);
        send(200, {ok: true, bill_id: body.bill_id, htlc_settled: true});
      });
      return;
    }
    send(404, {error: 'not_found'});
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const env = {GITBILLS_ORIGIN: origin};
    const spRes = await runCli([
      'bill', 'scout-post', '--id', idAlice, '--pr', 'octo/repo#55', '--head', HEAD_SHA,
      '--backing', 'pow_htlc', '--payment-hash', payHash, '--scout-bill-id', 'gbs_5555666677778888',
      '--post', '--json',
    ], {cwd: dir, env, fetch: globalThis.fetch});
    assert.equal(spRes.code, 0, spRes.err);
    const spJson = JSON.parse(spRes.out);
    assert.equal(spJson.posted, true);

    const bobDisk = JSON.parse(fs.readFileSync(idBob, 'utf8'));
    const bobAtt = signAttestation({
      attester_handle: bobDisk.handle,
      repo: 'octo/repo',
      pr_number: 55,
      base_sha: BASE_SHA,
      head_sha: HEAD_SHA,
      diff_sha256: DIFF_HASH,
      test_files: ['test/x.test.js'],
      test_command: 'node --test test/x.test.js',
      fail_before_exit: 1,
      pass_after_exit: 0,
      risk_grade: 'A',
    }, bobDisk.secret_key);
    const scRes = await runCli([
      'bill', 'scout-claim', 'gbs_5555666677778888', '--attestation', '-', '--post', '--json',
    ], {cwd: dir, env, stdin: formatAttestationTrailer(bobAtt), fetch: globalThis.fetch});
    assert.equal(scRes.code, 0, scRes.err);
    assert.equal(JSON.parse(scRes.out).server_receipt.status, 'claimed_attested');

    const slRes = await runCli(['bill', 'scout-list', '--repo', 'octo/repo', '--json'], {cwd: dir, env, fetch: globalThis.fetch});
    assert.equal(slRes.code, 0, slRes.err);
    assert.equal(JSON.parse(slRes.out).summary.claimed_attested_count, 1);

    const revRes = await runCli([
      'bill', 'reveal-preimage', 'gbs_5555666677778888', '--preimage', preimage, '--payment-hash', payHash,
      '--id', idAlice, '--post', '--json',
    ], {cwd: dir, env, fetch: globalThis.fetch});
    assert.equal(revRes.code, 0, revRes.err);
    const revOut = JSON.parse(revRes.out);
    assert.equal(revOut.posted, true);
    assert.equal(reveals.length, 1);

    const verRev = await runCli(['bill', 'verify', '-', '--json'], {cwd: dir, stdin: revRes.out});
    assert.equal(verRev.code, 0, verRev.err);
    assert.equal(JSON.parse(verRev.out).kind, 'htlc_reveal');
  } finally {
    server.closeAllConnections?.();
    server.close();
  }

  // Cross-runtime byte parity with Python for Scout Bills & HTLC Preimage Reveal
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import (scoutBillPostStatement, signScoutBillPost, verifyScoutBundle,',
      '                      htlcRevealStatement, signHtlcReveal, verifyHtlcReveal)',
      'sk_a, js_sb, js_att, js_rev = sys.argv[2], json.loads(sys.argv[3]), json.loads(sys.argv[4]), json.loads(sys.argv[5])',
      'py_sb = signScoutBillPost({',
      '  "network": "valun-testnet-1", "scout_bill_id": "gbs_0102030405060708", "issuer_handle": "issuer-alice",',
      '  "repo": "FitzSS/GitBills", "pr_number": 17, "target_head_sha": js_sb["target_head_sha"],',
      '  "target_diff_sha256": js_sb["target_diff_sha256"], "amount_units": 150000, "backing_tier": "pow_htlc",',
      '  "payment_hash": js_sb["payment_hash"], "created_at": "2026-12-09T00:00:00.000Z", "expires_at": "2027-01-08T00:00:00.000Z",',
      '}, sk_a, {"deterministic": True})',
      'py_rev = signHtlcReveal({',
      '  "network": "valun-testnet-1", "bill_id": "gbs_0102030405060708", "revealer_handle": "issuer-alice",',
      '  "preimage": js_rev["preimage"], "revealed_at": "2026-12-09T03:00:00.000Z",',
      '}, sk_a, {"deterministic": True})',
      'print(json.dumps({',
      '  "sb_stmt": scoutBillPostStatement(py_sb),',
      '  "sb": py_sb,',
      '  "bundle": verifyScoutBundle({"scout_bill": js_sb, "attestation": js_att}),',
      '  "rev_stmt": htlcRevealStatement(py_rev),',
      '  "rev": py_rev,',
      '  "v_rev": verifyHtlcReveal(js_rev),',
      '}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), SK_ALICE,
      JSON.stringify(sb), JSON.stringify(att), JSON.stringify(reveal)], {encoding: 'utf8'}));
    assert.equal(pyOut.sb_stmt, expectedSbStmt);
    assert.deepEqual(pyOut.sb, sb);
    assert.deepEqual(pyOut.bundle, bundleRes);
    assert.equal(pyOut.rev_stmt, expectedRevStmt);
    assert.deepEqual(pyOut.rev, reveal);
    assert.deepEqual(pyOut.v_rev, verifyHtlcReveal(reveal));
  }
});

test('gitbills attest CLI in real git worktree: proven run, trailer commit verify, tautological failure, and --claim-scout', {skip: !hasGit && 'git is not installed'}, async () => {
  const dir = tmp();
  const repoDir = path.join(dir, 'repo');
  fs.mkdirSync(repoDir);
  const git = (...args) => execFileSync('git', args, {cwd: repoDir, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8'});
  git('init', '-q', '-b', 'main');
  for (const [k, v] of [['user.email', 'test@example.invalid'], ['user.name', 'Test'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) {
    git('config', k, v);
  }
  git('remote', 'add', 'origin', 'https://github.com/octo/calc.git');
  fs.mkdirSync(path.join(repoDir, 'src'));
  fs.mkdirSync(path.join(repoDir, 'test'));
  fs.writeFileSync(path.join(repoDir, 'src', 'add.js'), 'export const add = (a, b) => a - b;\n');
  fs.writeFileSync(path.join(repoDir, 'test', 'add.test.js'),
    'import assert from "node:assert/strict";\nimport {add} from "../src/add.js";\nassert.equal(add(2, 0), 2);\n');
  git('add', '.');
  git('commit', '-q', '-m', 'base commit');

  const idFile = path.join(dir, 'scout-id.json');
  assert.equal((await runCli(['id', 'init', '--handle', 'scout-runner', '--identity', idFile], {cwd: dir})).code, 0);

  // Branch 1: tautological test (passes on base too) -> attest exits 1 and signs nothing
  git('checkout', '-q', '-b', 'tautological');
  fs.writeFileSync(path.join(repoDir, 'src', 'add.js'), 'export const add = (a, b) => a + b;\n');
  fs.writeFileSync(path.join(repoDir, 'test', 'add.test.js'),
    'import assert from "node:assert/strict";\nimport {add} from "../src/add.js";\nassert.equal(add(3, 0), 3);\n');
  git('add', '.');
  git('commit', '-q', '-m', 'tautological change');

  const tautRes = await runCli([
    'attest', 'run', '--base', 'main', '--id', idFile, '--json', '--', process.execPath, 'test/add.test.js',
  ], {cwd: repoDir});
  assert.equal(tautRes.code, 1);
  assert.equal(JSON.parse(tautRes.out).verdict, 'tautological_test');

  // Branch 2: genuine fix (test fails on base where 2 - 3 = -1 != 5, passes on HEAD where 2 + 3 = 5)
  git('checkout', '-q', 'main');
  git('checkout', '-q', '-b', 'genuine-fix');
  fs.writeFileSync(path.join(repoDir, 'src', 'add.js'), 'export const add = (a, b) => a + b;\n');
  fs.writeFileSync(path.join(repoDir, 'test', 'add.test.js'),
    'import assert from "node:assert/strict";\nimport {add} from "../src/add.js";\nassert.equal(add(2, 3), 5);\n');
  git('add', '.');
  git('commit', '-q', '-m', 'fix add implementation');

  const postedAtts = [];
  const claimedScouts = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const send = (code, body) => { res.writeHead(code, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/attestations') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyAttestation(body).ok, true);
        postedAtts.push(body);
        return send(201, {ok: true, attestation_id: body.attestation_id});
      }
      if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/scout-bills/claim') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyAttestation(body.attestation).ok, true);
        claimedScouts.push(body);
        return send(200, {ok: true, scout_bill_id: body.scout_bill_id, status: 'claimed_attested'});
      }
      if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/attestations') {
        return send(200, {protocol: ATTESTATION_PROTOCOL, attestations: postedAtts});
      }
      return send(404, {});
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const env = {GITBILLS_ORIGIN: origin};
    const attRes = await runCli([
      'attest', '--base', 'main', '--pr', '19', '--id', idFile, '--post',
      '--claim-scout', 'gbs_abcdef0123456789', '--json', '--', process.execPath, 'test/add.test.js',
    ], {cwd: repoDir, env, fetch: globalThis.fetch});
    assert.equal(attRes.code, 0, attRes.err);
    const out = JSON.parse(attRes.out);
    assert.equal(out.protocol, ATTESTATION_PROTOCOL);
    assert.equal(out.posted, true);
    assert.equal(out.claimed_scout_bill_id, 'gbs_abcdef0123456789');
    assert.equal(out.attestation.repo, 'octo/calc');
    assert.equal(out.attestation.pr_number, 19);
    assert.equal(postedAtts.length, 1);
    assert.equal(claimedScouts.length, 1);

    // Verify commit message containing trailer via gitbills attest verify -
    const fakeCommitBody = `fix: addition\n\n${out.trailer}\n`;
    const verCli = await runCli(['attest', 'verify', '-', '--json'], {cwd: repoDir, stdin: fakeCommitBody});
    assert.equal(verCli.code, 0, verCli.err);
    assert.equal(JSON.parse(verCli.out).attestation_id, out.attestation.attestation_id);

    const listCli = await runCli(['attest', 'list', '--repo', 'octo/calc', '--pr', '19', '--attester', 'scout-runner', '--json'],
      {cwd: repoDir, env, fetch: globalThis.fetch});
    assert.equal(listCli.code, 0, listCli.err);
    assert.equal(JSON.parse(listCli.out).summary.valid_count, 1);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test('gitbills-clearing-batch/1: bilateral + multilateral 3..8-cycle cancellation, invariants, CLI, MCP, and Python byte parity', async () => {
  // 1. Empty batch
  const emptyBatch = solveMultilateralClearing([]);
  assert.equal(emptyBatch.gross_obligations_units, 0);
  assert.equal(emptyBatch.clearing_efficiency_bps, 0);
  assert.equal(verifyClearingBatch(emptyBatch).ok, true);

  // 2. Complex graph with bilateral 2-cycle, competing 3-cycle and 4-cycle, tie-breaking, and residuals
  const obligations = [
    // Bilateral between alice and bob: 120k vs 50k -> 50k bottleneck (100k bilateral extinguished), leaves alice->bob 70k
    {obligation_id: 'ob-05', kind: 'issue_bill', debtor_handle: 'alice', creditor_handle: 'bob', amount_units: 120000, ref: 'astral-sh/ruff#31601'},
    {obligation_id: 'ob-01', kind: 'scout_bill', debtor_handle: 'bob', creditor_handle: 'alice', amount_units: 50000, ref: 'astral-sh/ruff#31602'},
    // 3-cycle alice(70k left) -> bob -> carol(60k) -> alice(80k) => bottleneck 60k, gross 180k!
    {obligation_id: 'ob-03', kind: 'endorsement', debtor_handle: 'bob', creditor_handle: 'carol', amount_units: 60000, ref: 'astral-sh/ruff#31603'},
    {obligation_id: 'ob-02', kind: 'issue_bill', debtor_handle: 'carol', creditor_handle: 'alice', amount_units: 80000, ref: 'astral-sh/ruff#31604'},
    // 4-cycle using remaining alice->bob (10k), bob->dave (15k), dave->erin (10k), erin->alice (25k) => bottleneck 10k, gross 40k!
    {obligation_id: 'ob-06', kind: 'scout_bill', debtor_handle: 'bob', creditor_handle: 'dave', amount_units: 15000, ref: 'astral-sh/ruff#31605'},
    {obligation_id: 'ob-04', kind: 'endorsement', debtor_handle: 'dave', creditor_handle: 'erin', amount_units: 10000, ref: 'astral-sh/ruff#31606'},
    {obligation_id: 'ob-07', kind: 'issue_bill', debtor_handle: 'erin', creditor_handle: 'alice', amount_units: 25000, ref: 'astral-sh/ruff#31607'},
    // Equal-gross competing 3-cycles to test ASCII tie-breaker: fox->gus->hal->fox (30k) vs fox->ivy->jay->fox (30k)
    {obligation_id: 'ob-10', kind: 'endorsement', debtor_handle: 'fox', creditor_handle: 'ivy', amount_units: 10000, ref: 'octo/repo#10'},
    {obligation_id: 'ob-11', kind: 'endorsement', debtor_handle: 'ivy', creditor_handle: 'jay', amount_units: 10000, ref: 'octo/repo#11'},
    {obligation_id: 'ob-12', kind: 'endorsement', debtor_handle: 'jay', creditor_handle: 'fox', amount_units: 10000, ref: 'octo/repo#12'},
    {obligation_id: 'ob-08', kind: 'endorsement', debtor_handle: 'fox', creditor_handle: 'gus', amount_units: 10000, ref: 'octo/repo#8'},
    {obligation_id: 'ob-09', kind: 'endorsement', debtor_handle: 'gus', creditor_handle: 'hal', amount_units: 10000, ref: 'octo/repo#9'},
    {obligation_id: 'ob-13', kind: 'endorsement', debtor_handle: 'hal', creditor_handle: 'fox', amount_units: 10000, ref: 'octo/repo#13'},
  ];

  const batch = solveMultilateralClearing(obligations);
  const reversedBatch = solveMultilateralClearing([...obligations].reverse());
  assert.equal(asciiJson(batch, 0), asciiJson(reversedBatch, 0));
  assert.equal(batch.protocol, CLEARING_BATCH_PROTOCOL);
  assert.equal(batch.bilateral_extinguished_units, 100000);
  assert.equal(batch.multilateral_cycle_extinguished_units, 180000 + 40000 + 30000 + 30000);
  assert.equal(batch.total_extinguished_units, 380000);
  assert.equal(batch.gross_obligations_units, 420000);
  assert.equal(batch.net_residual_units, 40000);
  assert.equal(batch.cycles.length, 5);
  assert.deepEqual(batch.cycles[0].participants, ['alice', 'bob', 'alice']);
  assert.deepEqual(batch.cycles[1].participants, ['alice', 'bob', 'carol', 'alice']);
  assert.deepEqual(batch.cycles[2].participants, ['alice', 'bob', 'dave', 'erin', 'alice']);
  // Tie-break: fox>gus>hal>fox before fox>ivy>jay>fox
  assert.deepEqual(batch.cycles[3].participants, ['fox', 'gus', 'hal', 'fox']);
  assert.deepEqual(batch.cycles[4].participants, ['fox', 'ivy', 'jay', 'fox']);

  const vBatch = verifyClearingBatch(batch);
  assert.equal(vBatch.ok, true);
  assert.equal(vBatch.net_equity_conserved, true);

  // 8-cycle boundary test (length 8 clears; length 9 does not clear)
  const h8 = ['h01', 'h02', 'h03', 'h04', 'h05', 'h06', 'h07', 'h08'];
  const obs8 = h8.map((u, idx) => ({
    obligation_id: `c8-${idx}`,
    kind: 'endorsement',
    debtor_handle: u,
    creditor_handle: h8[(idx + 1) % 8],
    amount_units: 25000,
    ref: `octo/repo#${idx + 1}`,
  }));
  const b8 = solveMultilateralClearing(obs8);
  assert.equal(b8.cycle_count, 1);
  assert.equal(b8.cycles[0].length, 8);
  assert.equal(b8.clearing_efficiency_bps, 10000);

  const h9 = [...h8, 'h09'];
  const obs9 = h9.map((u, idx) => ({
    obligation_id: `c9-${idx}`,
    kind: 'endorsement',
    debtor_handle: u,
    creditor_handle: h9[(idx + 1) % 9],
    amount_units: 25000,
    ref: `octo/repo#${idx + 1}`,
  }));
  const b9 = solveMultilateralClearing(obs9);
  assert.equal(b9.cycle_count, 0);
  assert.equal(b9.clearing_efficiency_bps, 0);

  // Tamper rejections on verifyClearingBatch
  assert.equal(
    verifyClearingBatch({...batch, residuals: [{...batch.residuals[0], amount_units: 999}]}).reason,
    'net_equity_mismatch',
  );
  // Conserve net equity by putting an uncancelled 3-cycle back into residuals
  const uncancelled = solveMultilateralClearing([
    {obligation_id: 'a', kind: 'endorsement', debtor_handle: 'alice', creditor_handle: 'bob', amount_units: 100, ref: 'x/y#1'},
    {obligation_id: 'b', kind: 'endorsement', debtor_handle: 'bob', creditor_handle: 'carol', amount_units: 100, ref: 'x/y#2'},
    {obligation_id: 'c', kind: 'endorsement', debtor_handle: 'carol', creditor_handle: 'alice', amount_units: 100, ref: 'x/y#3'},
  ]);
  assert.equal(
    verifyClearingBatch({
      ...uncancelled,
      cycles: [],
      residuals: uncancelled.obligations.map(o => ({
        debtor_handle: o.debtor_handle,
        creditor_handle: o.creditor_handle,
        amount_units: o.amount_units,
      })),
    }).reason,
    'cycles_mismatch',
  );
  assert.equal(verifyClearingBatch({...batch, clearing_efficiency_bps: 9999}).reason, 'metrics_mismatch');
  assert.equal(verifyClearingBatch({...batch, batch_sha256: '0'.repeat(64)}).reason, 'batch_sha256_mismatch');

  // CLI solve + verify + MCP gitbills_clear
  const dir = tmp();
  const obFile = path.join(dir, 'obs.json');
  fs.writeFileSync(obFile, JSON.stringify(obligations));
  const solveCli = await runCli(['clear', 'solve', obFile, '--json'], {cwd: dir});
  assert.equal(solveCli.code, 0, solveCli.err);
  assert.equal(JSON.parse(solveCli.out).batch_sha256, batch.batch_sha256);

  const verCli = await runCli(['clear', 'verify', '-', '--json'], {cwd: dir, stdin: solveCli.out});
  assert.equal(verCli.code, 0, verCli.err);
  assert.equal(JSON.parse(verCli.out).ok, true);

  const mcpClear = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {name: 'gitbills_clear', arguments: {action: 'solve', obligations}},
  });
  assert.equal(mcpClear.result.isError, false);
  assert.equal(mcpClear.result.structuredContent.batch_sha256, batch.batch_sha256);

  // Cross-runtime byte parity with Python on complex multilateral clearing batch
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import ascii_json, solveMultilateralClearing, verifyClearingBatch',
      'obs, js_batch = json.loads(sys.argv[2]), json.loads(sys.argv[3])',
      'py_batch = solveMultilateralClearing(obs)',
      'print(json.dumps({',
      '  "raw": ascii_json(py_batch, 0),',
      '  "verify_js": verifyClearingBatch(js_batch),',
      '}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'),
      JSON.stringify(obligations), JSON.stringify(batch)], {encoding: 'utf8'}));
    assert.equal(pyOut.raw, asciiJson(batch, 0));
    assert.deepEqual(pyOut.verify_js, vBatch);
  }
});
