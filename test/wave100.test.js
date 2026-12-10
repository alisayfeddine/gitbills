import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {
  DEFAULT_REVIEW_REWARD_UNITS,
  MCP_TOOLS,
  OBLIGATION_KINDS,
  PEER_REVIEW_PROTOCOL,
  REVIEW_REQUEST_PROTOCOL,
  REVIEW_VERDICTS,
  VERSION,
  asciiJson,
  boundDiffExcerpt,
  collectReviewRequestObligations,
  collectVerifyRequestObligations,
  computeFindingsSha256,
  createPeerReview,
  createPeerReviewId,
  createReviewRequest,
  createReviewRequestId,
  createVerifyRequest,
  fetchPeerReviews,
  fetchReviewRequests,
  fetchWorkerFeed,
  generateIdentity,
  handleMcpMessage,
  main,
  normalizeFindings,
  normalizeWorkerFeed,
  peerReviewStatement,
  postPeerReview,
  postReviewRequest,
  reviewRequestStatement,
  reviewRequestToObligation,
  runAdversarialDiffReview,
  solveMultilateralClearing,
  verifyClearingBatch,
  verifyPeerReview,
  verifyReviewPayload,
  verifyReviewRequest,
} from '../src/index.js';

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

async function runCli(args, {cwd = ROOT, env = process.env, stdinText = ''} = {}) {
  const out = [], err = [];
  const code = await main(args, {
    cwd,
    env,
    out: s => out.push(s),
    err: s => err.push(s),
    readStdin: () => ({bytes: Buffer.from(stdinText, 'utf8')}),
  });
  return {code, out: out.join('\n'), err: err.join('\n')};
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeIdentityFile(dir, name, id) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, JSON.stringify(id, null, 2) + '\n', {mode: 0o600});
  return file;
}

const CLEAN_WITH_TEST_DIFF = [
  'diff --git a/src/math.js b/src/math.js',
  '--- a/src/math.js',
  '+++ b/src/math.js',
  '@@ -1,3 +1,3 @@',
  ' export function add(a, b) {',
  '-  return a - b;',
  '+  return a + b;',
  ' }',
  'diff --git a/test/math.test.js b/test/math.test.js',
  '--- a/test/math.test.js',
  '+++ b/test/math.test.js',
  '@@ -1,2 +1,2 @@',
  ' import assert from "node:assert/strict";',
  '-assert.equal(add(1, 1), 0);',
  '+assert.equal(add(1, 2), 3);',
  '',
].join('\n');

const CODE_ONLY_DIFF = [
  'diff --git a/src/math.js b/src/math.js',
  '--- a/src/math.js',
  '+++ b/src/math.js',
  '@@ -1,3 +1,3 @@',
  ' export function add(a, b) {',
  '-  return a - b;',
  '+  return a + b;',
  ' }',
  '',
].join('\n');

test('gitbills v0.11.0: gbrv_/gbrr_ 12-line statements, canonical findings_sha256, anti-self-review, and Node <-> Python parity', () => {
  assert.equal(VERSION, '0.12.1');
  assert.equal(MCP_TOOLS.length, 21);
  assert.equal(DEFAULT_REVIEW_REWARD_UNITS, 40_000);
  assert.deepEqual([...REVIEW_VERDICTS], ['approve', 'changes_requested', 'block']);
  assert.match(createReviewRequestId(), /^gbrv_[0-9a-f]{16}$/);
  assert.match(createPeerReviewId(), /^gbrr_[0-9a-f]{16}$/);

  const alice = generateIdentity({handle: 'alice-dev'});
  const bob = generateIdentity({handle: 'bob-reviewer'});
  const headSha = 'a'.repeat(40);
  const diffHash = 'b'.repeat(64);

  // 1. Review Request (gitbills-review-request/1) 12-line statement
  const reqFields = {
    network: 'valun-testnet-1',
    review_request_id: 'gbrv_0123456789abcdef',
    requester_handle: 'alice-dev',
    repo: 'Octo/Repo',
    pr_number: 42,
    target_head_sha: headSha,
    diff_sha256: diffHash,
    reward_units: 40_000,
    created_at: '2026-12-09T12:00:00Z',
    expires_at: '2027-01-08T12:00:00Z',
    title: 'Fix arithmetic bug',
    diff_excerpt: CLEAN_WITH_TEST_DIFF,
    focus: ['Security', 'tests', 'security'],
  };
  const req = createReviewRequest(reqFields, alice, {deterministic: true});
  assert.equal(req.protocol, REVIEW_REQUEST_PROTOCOL);
  assert.equal(req.repo, 'octo/repo');
  assert.deepEqual(req.focus, ['security', 'tests']);
  const reqStmt = reviewRequestStatement(req);
  assert.equal(reqStmt.split('\n').length, 12);
  assert.deepEqual(reqStmt.split('\n'), [
    'gitbills-review-request/1',
    'valun-testnet-1',
    'gbrv_0123456789abcdef',
    'alice-dev',
    alice.pubkey,
    'octo/repo',
    '42',
    headSha,
    diffHash,
    '40000',
    '2026-12-09T12:00:00Z',
    '2027-01-08T12:00:00Z',
  ]);
  assert.equal(verifyReviewRequest(req).ok, true);
  assert.equal(verifyReviewRequest(JSON.stringify(req)).ok, true);
  assert.equal(verifyReviewPayload(req).ok, true);
  assert.equal(verifyReviewRequest({...req, reward_units: 1}).reason, 'invalid_signature');
  assert.equal(verifyReviewRequest(req, {nowMs: Date.parse('2027-02-01T00:00:00Z')}).reason, 'expired');

  // Dash defaults for repo / head_sha and 16384-byte UTF-8 diff_excerpt bound
  const dashReq = createReviewRequest({
    review_request_id: 'gbrv_fedcba9876543210',
    diff: CLEAN_WITH_TEST_DIFF,
    created_at: '2026-12-09T12:00:00Z',
    expires_at: '2026-12-19T12:00:00Z',
  }, alice, {deterministic: true});
  assert.equal(reviewRequestStatement(dashReq).split('\n')[5], '-');
  assert.equal(reviewRequestStatement(dashReq).split('\n')[6], '0');
  assert.equal(reviewRequestStatement(dashReq).split('\n')[7], '-');
  assert.equal(verifyReviewRequest(dashReq).ok, true);
  assert.equal(Buffer.byteLength(boundDiffExcerpt('x'.repeat(20_000)), 'utf8'), 16_384);

  // 2. Canonical findings normalization & findings_sha256
  const emptyHash = computeFindingsSha256([]);
  assert.equal(emptyHash, '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945');
  const unsortedFindings = [
    {summary: 'Missing tests', code: 'missing_regression_tests', severity: 'medium'},
    {line: 14, file: 'src/a.js', summary: 'Dangerous eval', severity: 'high', code: 'dangerous_eval'},
    {file: 'src/a.js', line: 3, severity: 'critical', code: 'secret_leak', summary: 'Key exposed'},
    {severity: 'high', code: 'dangerous_eval', file: 'src/a.js', line: 4, summary: 'Earlier line'},
  ];
  const normFindings = normalizeFindings(unsortedFindings);
  assert.deepEqual(normFindings.map(f => Object.keys(f)), [
    ['severity', 'code', 'summary', 'file', 'line'],
    ['severity', 'code', 'summary', 'file', 'line'],
    ['severity', 'code', 'summary', 'file', 'line'],
    ['severity', 'code', 'summary'],
  ]);
  assert.deepEqual(normFindings.map(f => [f.severity, f.code, f.line ?? null]), [
    ['critical', 'secret_leak', 3],
    ['high', 'dangerous_eval', 4],
    ['high', 'dangerous_eval', 14],
    ['medium', 'missing_regression_tests', null],
  ]);
  const fHash = computeFindingsSha256(unsortedFindings);
  assert.equal(fHash, computeFindingsSha256([...unsortedFindings].reverse()));

  // 3. Peer Review (gitbills-review/1) 12-line statement & anti-self-review
  const revFields = {
    network: 'valun-testnet-1',
    review_id: 'gbrr_1122334455667788',
    review_request_id: req.review_request_id,
    reviewer_handle: 'bob-reviewer',
    repo: 'Octo/Repo',
    pr_number: 42,
    diff_sha256: diffHash,
    verdict: 'block',
    findings: unsortedFindings,
    created_at: '2026-12-09T12:05:00Z',
  };
  const rev = createPeerReview(revFields, bob, {deterministic: true});
  assert.equal(rev.protocol, PEER_REVIEW_PROTOCOL);
  assert.equal(rev.findings_sha256, fHash);
  const revStmt = peerReviewStatement(rev);
  assert.equal(revStmt.split('\n').length, 12);
  assert.deepEqual(revStmt.split('\n'), [
    'gitbills-review/1',
    'valun-testnet-1',
    'gbrr_1122334455667788',
    'gbrv_0123456789abcdef',
    'bob-reviewer',
    bob.pubkey,
    'octo/repo',
    '42',
    diffHash,
    'block',
    fHash,
    '2026-12-09T12:05:00Z',
  ]);
  assert.equal(verifyPeerReview(rev).ok, true);
  assert.equal(verifyReviewPayload(rev).ok, true);
  assert.equal(verifyPeerReview({...rev, verdict: 'approve'}).reason, 'invalid_signature');
  assert.equal(verifyPeerReview({...rev, findings: []}).reason, 'findings_sha256_mismatch');
  assert.equal(verifyPeerReview(rev, {reviewRequest: req}).ok, true);

  // Anti-self-review invariant (same handle OR same pubkey)
  assert.throws(() => createPeerReview({...revFields, reviewer_handle: 'alice-dev', review_request: req}, alice),
    /cannot review their own/);
  assert.equal(verifyPeerReview(rev, {requesterHandle: 'bob-reviewer'}).reason, 'self_review_forbidden');
  assert.equal(verifyPeerReview(rev, {requesterPubkey: bob.pubkey}).reason, 'self_review_forbidden');

  // Cross-runtime Node <-> Python byte-for-byte parity
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import (create_review_request, review_request_statement, verify_review_request,',
      '  create_peer_review, peer_review_statement, verify_peer_review, compute_findings_sha256)',
      'rf = json.loads(sys.argv[2]); vf = json.loads(sys.argv[3])',
      'r = create_review_request(rf, sys.argv[4], deterministic=True)',
      'v = create_peer_review(vf, sys.argv[5], deterministic=True)',
      'print(json.dumps({',
      '  "req": r, "req_stmt": review_request_statement(r), "req_ok": verify_review_request(r)["ok"],',
      '  "rev": v, "rev_stmt": peer_review_statement(v), "rev_ok": verify_peer_review(v)["ok"],',
      '  "fhash": compute_findings_sha256(vf["findings"]),',
      '}))',
    ].join('\n');
    const out = execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'),
      JSON.stringify(reqFields), JSON.stringify(revFields), alice.secret_key, bob.secret_key], {encoding: 'utf8'});
    const pyRes = JSON.parse(out);
    assert.equal(pyRes.req_stmt, reqStmt);
    assert.deepEqual(pyRes.req, req);
    assert.equal(pyRes.req_ok, true);
    assert.equal(pyRes.rev_stmt, revStmt);
    assert.deepEqual(pyRes.rev, rev);
    assert.equal(pyRes.rev_ok, true);
    assert.equal(pyRes.fhash, fHash);
  }
});

test('gitbills v0.11.0: deterministic runAdversarialDiffReview (X-Ray, Ronny ^G, missing tests, oversized diff, linked issue) + Python parity', () => {
  const clean = runAdversarialDiffReview({diff: CLEAN_WITH_TEST_DIFF, title: 'fix: math (#12)', body: 'Fixes #12'});
  assert.equal(clean.verdict, 'approve');
  assert.equal(clean.finding_count, 0);
  assert.equal(clean.findings_sha256, computeFindingsSha256([]));

  const noTest = runAdversarialDiffReview({diff: CODE_ONLY_DIFF, title: 'fix: math'});
  assert.equal(noTest.verdict, 'changes_requested');
  assert.ok(noTest.findings.some(f => f.code === 'missing_regression_tests' && f.severity === 'medium'));

  const bell = '\x07';
  const ronny = runAdversarialDiffReview({diff: CLEAN_WITH_TEST_DIFF, title: `fix: shell ${bell}backtick`});
  assert.equal(ronny.verdict, 'changes_requested');
  assert.ok(ronny.findings.some(f => f.code === 'pipeline_control_char_artifact' && f.summary.includes('0x07(BEL/^G)')));

  // Security finding triggers block (assembled dynamically so repo dogfood scan stays clean)
  const badSink = 'ev' + 'al(userInput);';
  const secDiff = [
    'diff --git a/src/run.js b/src/run.js',
    '--- a/src/run.js',
    '+++ b/src/run.js',
    '@@ -1,2 +1,2 @@',
    ' // runner',
    '-export const run = x => x;',
    `+export const run = userInput => ${badSink}`,
    'diff --git a/test/run.test.js b/test/run.test.js',
    '--- a/test/run.test.js',
    '+++ b/test/run.test.js',
    '@@ -1,1 +1,2 @@',
    ' import {run} from "../src/run.js";',
    '+console.log(run("1"));',
    '',
  ].join('\n');
  const sec = runAdversarialDiffReview({diff: secDiff, title: 'feat: dynamic runner'});
  assert.equal(sec.verdict, 'block');
  assert.ok(sec.findings.some(f => f.code === 'dangerous_eval' && f.severity === 'high' && f.file === 'src/run.js' && f.line === 2));

  // Linked issue requirement
  const noIssue = runAdversarialDiffReview({diff: CLEAN_WITH_TEST_DIFF, title: 'fix: math', requireLinkedIssue: true});
  assert.equal(noIssue.verdict, 'block');
  assert.ok(noIssue.findings.some(f => f.code === 'missing_linked_issue' && f.severity === 'high'));

  // Oversized diff (> 800 lines)
  const bigLines = Array.from({length: 805}, (_, i) => `+export const v${i} = ${i};`).join('\n');
  const bigDiff = [
    'diff --git a/src/big.js b/src/big.js',
    'new file mode 100644',
    '--- /dev/null',
    '+++ b/src/big.js',
    '@@ -0,0 +1,805 @@',
    bigLines,
    'diff --git a/test/big.test.js b/test/big.test.js',
    'new file mode 100644',
    '--- /dev/null',
    '+++ b/test/big.test.js',
    '@@ -0,0 +1,1 @@',
    '+import "../src/big.js";',
    '',
  ].join('\n');
  const bigRes = runAdversarialDiffReview({diff: bigDiff, title: 'feat: big module'});
  assert.equal(bigRes.verdict, 'changes_requested');
  assert.ok(bigRes.findings.some(f => f.code === 'oversized_diff' && f.severity === 'medium'));

  // Byte-for-byte parity with Python across all 6 cases
  const py = pythonCmd();
  if (py) {
    const cases = [
      {diff: CLEAN_WITH_TEST_DIFF, title: 'fix: math (#12)', body: 'Fixes #12', requireLinkedIssue: false},
      {diff: CODE_ONLY_DIFF, title: 'fix: math', body: '', requireLinkedIssue: false},
      {diff: CLEAN_WITH_TEST_DIFF, title: `fix: shell ${bell}backtick`, body: '', requireLinkedIssue: false},
      {diff: secDiff, title: 'feat: dynamic runner', body: '', requireLinkedIssue: false},
      {diff: CLEAN_WITH_TEST_DIFF, title: 'fix: math', body: '', requireLinkedIssue: true},
      {diff: bigDiff, title: 'feat: big module', body: '', requireLinkedIssue: false},
    ];
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import run_adversarial_diff_review',
      'cases = json.loads(sys.stdin.read())',
      'print(json.dumps([run_adversarial_diff_review(c) for c in cases]))',
    ].join('\n');
    const pyOut = execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python')],
      {input: JSON.stringify(cases), encoding: 'utf8'});
    const pyResults = JSON.parse(pyOut);
    assert.deepEqual(pyResults, [clean, noTest, ronny, sec, noIssue, bigRes]);
  }
});

test('gitbills v0.11.0: cross-service verify_request + peer_review Suffolk par clearing to 0 & worker feed review_requests', () => {
  assert.deepEqual(OBLIGATION_KINDS, ['issue_bill', 'scout_bill', 'endorsement', 'verify_request', 'peer_review']);

  const alice = generateIdentity({handle: 'alice-dev'});
  const bob = generateIdentity({handle: 'bob-peer'});
  const carol = generateIdentity({handle: 'carol-auditor'});
  const head = 'c'.repeat(40);
  const diffHash = 'd'.repeat(64);

  // 3-party cross-service cycle:
  // alice -> bob (verify_request, 40k)
  // bob -> carol (peer_review, 40k)
  // carol -> alice (peer_review, 40k)
  const vrAlice = {
    ...createVerifyRequest({
      request_id: 'gbrq_1111111111111111',
      repo: 'octo/repo',
      pr_number: 10,
      target_head_sha: head,
      target_diff_sha256: diffHash,
      reward_units: 40_000,
      created_at: '2026-12-09T12:00:00Z',
      expires_at: '2027-01-08T12:00:00Z',
    }, alice, {deterministic: true}),
    status: 'fulfilled',
    fulfilled_by_handle: 'bob-peer',
  };
  const rrBob = {
    ...createReviewRequest({
      review_request_id: 'gbrv_2222222222222222',
      repo: 'octo/repo',
      pr_number: 11,
      diff_sha256: diffHash,
      reward_units: 40_000,
      created_at: '2026-12-09T12:01:00Z',
      expires_at: '2027-01-08T12:01:00Z',
    }, bob, {deterministic: true}),
    status: 'fulfilled',
    fulfilled_by_handle: 'carol-auditor',
    fulfilled_by_pubkey: carol.pubkey,
  };
  const rrCarol = {
    ...createReviewRequest({
      review_request_id: 'gbrv_3333333333333333',
      repo: 'octo/repo',
      pr_number: 12,
      diff_sha256: diffHash,
      reward_units: 40_000,
      created_at: '2026-12-09T12:02:00Z',
      expires_at: '2027-01-08T12:02:00Z',
    }, carol, {deterministic: true}),
    status: 'fulfilled',
    fulfilled_by_handle: 'alice-dev',
    fulfilled_by_pubkey: alice.pubkey,
  };
  // Open or self-fulfilled requests emit no obligation
  const rrOpen = {...rrBob, review_request_id: 'gbrv_4444444444444444', status: 'open'};
  assert.equal(reviewRequestToObligation(rrOpen), null);
  assert.equal(reviewRequestToObligation({...rrBob, fulfilled_by_handle: 'bob-peer'}), null);

  const verifyObs = collectVerifyRequestObligations([vrAlice]);
  const reviewObs = collectReviewRequestObligations([rrBob, rrCarol, rrOpen]);
  assert.equal(verifyObs.length, 1);
  assert.equal(reviewObs.length, 2);
  assert.deepEqual(reviewObs[0], {
    obligation_id: 'rev_gbrv_2222222222222222',
    kind: 'peer_review',
    debtor_handle: 'bob-peer',
    creditor_handle: 'carol-auditor',
    amount_units: 40_000,
    ref: 'gbrv_2222222222222222',
  });

  const batch = solveMultilateralClearing([...verifyObs, ...reviewObs]);
  assert.equal(batch.gross_obligations_units, 120_000);
  assert.equal(batch.total_extinguished_units, 120_000);
  assert.equal(batch.net_residual_units, 0);
  assert.equal(batch.clearing_efficiency_bps, 10000);
  assert.equal(batch.cycle_count, 1);
  assert.equal(batch.residual_count, 0);
  assert.equal(verifyClearingBatch(batch).ok, true);

  // Worker feed preserves review_requests, excludes self, sorts reciprocal_peer first
  const rrOpenA = {
    ...createReviewRequest({
      review_request_id: 'gbrv_aaaa111122223333',
      repo: 'octo/repo',
      pr_number: 20,
      diff_sha256: diffHash,
      reward_units: 40_000,
      created_at: '2026-12-09T12:00:00Z',
      expires_at: '2027-01-08T12:00:00Z',
    }, alice, {deterministic: true}),
    status: 'open',
    reciprocity_tier: 'cold_start',
  };
  const rrOpenB = {
    ...createReviewRequest({
      review_request_id: 'gbrv_bbbb111122223333',
      repo: 'octo/repo',
      pr_number: 21,
      diff_sha256: diffHash,
      reward_units: 30_000,
      created_at: '2026-12-09T12:00:00Z',
      expires_at: '2027-01-08T12:00:00Z',
    }, bob, {deterministic: true}),
    status: 'open',
    reciprocity_tier: 'reciprocal_peer',
  };
  const feed = normalizeWorkerFeed({
    open_scout_bills: [],
    unchallenged_attestations: [],
    verification_requests: [],
    review_requests: [rrOpenA, rrOpenB],
  }, {viewerHandle: 'carol-auditor', viewerPubkey: carol.pubkey});
  assert.equal(feed.review_requests.length, 2);
  assert.equal(feed.review_requests[0].review_request_id, 'gbrv_bbbb111122223333');
  assert.equal(feed.summary.review_request_count, 2);
  assert.equal(feed.summary.total_review_reward_units, 70_000);

  const feedAlice = normalizeWorkerFeed({
    review_requests: [rrOpenA, rrOpenB],
  }, {viewerHandle: 'alice-dev', viewerPubkey: alice.pubkey});
  assert.deepEqual(feedAlice.review_requests.map(r => r.review_request_id), ['gbrv_bbbb111122223333']);

  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import (collect_verify_request_obligations, collect_review_request_obligations,',
      '  solve_multilateral_clearing, normalize_worker_feed)',
      'd = json.loads(sys.stdin.read())',
      'obs = collect_verify_request_obligations(d["vrs"]) + collect_review_request_obligations(d["rrs"])',
      'batch = solve_multilateral_clearing(obs)',
      'feed = normalize_worker_feed({"review_requests": d["open_rrs"]}, viewer_handle="carol-auditor", viewer_pubkey=d["carol_pk"])',
      'print(json.dumps({"batch": batch, "feed": feed}))',
    ].join('\n');
    const pyOut = execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python')], {
      input: JSON.stringify({vrs: [vrAlice], rrs: [rrBob, rrCarol, rrOpen], open_rrs: [rrOpenA, rrOpenB], carol_pk: carol.pubkey}),
      encoding: 'utf8',
    });
    const pyRes = JSON.parse(pyOut);
    assert.deepEqual(pyRes.batch, batch);
    assert.deepEqual(pyRes.feed, feed);
  }
});

test('gitbills v0.11.0 E2E: CLI review request/submit/list/verify, HTTP 409 self-review guard, worker fallback, and 20-tool MCP parity', async () => {
  const tmpDir = makeTempDir('gitbills-w100-');
  const alice = generateIdentity({handle: 'alice-dev'});
  const bob = generateIdentity({handle: 'bob-reviewer'});
  const idAlice = writeIdentityFile(tmpDir, 'alice.json', alice);
  const idBob = writeIdentityFile(tmpDir, 'bob.json', bob);
  const diffPath = path.join(tmpDir, 'pr.diff');
  fs.writeFileSync(diffPath, CODE_ONLY_DIFF);

  const storedReqs = [];
  const storedReviews = [];
  let workerFeed404 = false;

  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const body = bodyStr ? JSON.parse(bodyStr) : null;
      const send = (status, obj) => {
        res.writeHead(status, {'content-type': 'application/json'});
        res.end(JSON.stringify(obj));
      };
      if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/review-requests') {
        const row = {...body, status: 'open', reciprocity_tier: 'reciprocal_peer'};
        storedReqs.push(row);
        return send(201, {ok: true, review_request_id: body.review_request_id, status: 'open'});
      }
      if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/review-requests') {
        const st = u.searchParams.get('status');
        const list = st ? storedReqs.filter(r => r.status === st) : storedReqs;
        return send(200, {protocol: REVIEW_REQUEST_PROTOCOL, review_requests: list});
      }
      if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/reviews') {
        const match = storedReqs.find(r => r.review_request_id === body.review_request_id);
        if (match && (match.requester_handle === body.reviewer_handle || match.requester_pubkey === body.reviewer_pubkey)) {
          return send(409, {error: 'self_review_forbidden'});
        }
        storedReviews.push(body);
        if (match) {
          match.status = 'fulfilled';
          match.fulfilled_by_handle = body.reviewer_handle;
          match.fulfilled_by_pubkey = body.reviewer_pubkey;
          match.fulfillment_review_id = body.review_id;
          match.fulfillment_verdict = body.verdict;
        }
        return send(201, {ok: true, review_id: body.review_id, fulfilled: Boolean(match)});
      }
      if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/reviews') {
        return send(200, {protocol: PEER_REVIEW_PROTOCOL, reviews: storedReviews});
      }
      if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/worker-feed') {
        if (workerFeed404) return send(404, {error: 'not_found'});
        return send(200, {
          protocol: 'gitbills-worker-feed/1',
          open_scout_bills: [],
          unchallenged_attestations: [],
          verification_requests: [],
          review_requests: storedReqs.filter(r => r.status === 'open'),
          clearing_window: {},
        });
      }
      return send(404, {error: 'not_found'});
    });
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  try {
    // 1. CLI: review request --post
    const r1 = await runCli([
      'review', 'request', '--diff', diffPath, '--repo', 'octo/repo', '--pr', '77',
      '--head', 'e'.repeat(40), '--title', 'Fix add helper', '--reward', '45000',
      '--focus', 'security,tests', '--id', idAlice, '--origin', origin, '--post', '--json',
    ]);
    assert.equal(r1.code, 0, r1.err);
    const reqOut = JSON.parse(r1.out);
    assert.equal(reqOut.posted, true);
    assert.match(reqOut.review_request.review_request_id, /^gbrv_[0-9a-f]{16}$/);
    assert.equal(reqOut.review_request.reward_units, 45_000);
    assert.deepEqual(reqOut.review_request.focus, ['security', 'tests']);
    const reqId = reqOut.review_request.review_request_id;

    // 2. CLI: review verify (request)
    const reqFile = path.join(tmpDir, 'req.json');
    fs.writeFileSync(reqFile, JSON.stringify(reqOut.review_request));
    const vReq = await runCli(['review', 'verify', reqFile, '--json']);
    assert.equal(vReq.code, 0, vReq.err);
    assert.equal(JSON.parse(vReq.out).ok, true);

    // 3. CLI: review list --status open
    const listOpen = await runCli(['review', 'list', '--status', 'open', '--origin', origin, '--json']);
    assert.equal(listOpen.code, 0, listOpen.err);
    assert.equal(JSON.parse(listOpen.out).summary.open_count, 1);

    // Worker feed fallback synthesizes review_requests when /worker-feed returns 404
    workerFeed404 = true;
    const fbFeed = await fetchWorkerFeed({viewer: 'bob-reviewer', origin});
    assert.equal(fbFeed.source, 'synthesized_fallback');
    assert.equal(fbFeed.review_requests.length, 1);
    assert.equal(fbFeed.review_requests[0].review_request_id, reqId);
    workerFeed404 = false;

    // 4. CLI: self-review rejected with HTTP 409 (exit code 1)
    const selfSub = await runCli([
      'review', 'submit', '--request-id', reqId, '--diff', diffPath, '--repo', 'octo/repo', '--pr', '77',
      '--id', idAlice, '--origin', origin, '--post', '--json',
    ]);
    assert.equal(selfSub.code, 1);
    assert.match(selfSub.err, /self_review_forbidden/);

    // 5. CLI: independent peer Bob submits review -> fulfills request!
    const r2 = await runCli([
      'review', 'submit', '--request-id', reqId, '--diff', diffPath, '--repo', 'octo/repo', '--pr', '77',
      '--title', 'Fix add helper', '--body', 'Updated add', '--id', idBob, '--origin', origin, '--post', '--json',
    ]);
    assert.equal(r2.code, 0, r2.err);
    const revOut = JSON.parse(r2.out);
    assert.equal(revOut.posted, true);
    assert.equal(revOut.review.verdict, 'changes_requested');
    assert.equal(revOut.review.findings[0].code, 'missing_regression_tests');

    // 6. CLI: review verify (signed review via stdin)
    const vRev = await runCli(['review', 'verify', '-', '--json'], {stdinText: JSON.stringify(revOut.review)});
    assert.equal(vRev.code, 0, vRev.err);
    assert.equal(JSON.parse(vRev.out).ok, true);

    // 7. CLI: review list --status fulfilled
    const listFul = await runCli(['review', 'list', '--status', 'fulfilled', '--origin', origin, '--json']);
    assert.equal(listFul.code, 0, listFul.err);
    const fulJson = JSON.parse(listFul.out);
    assert.equal(fulJson.summary.fulfilled_count, 1);
    assert.equal(fulJson.review_requests[0].fulfilled_by_handle, 'bob-reviewer');

    // 8. 20-Tool MCP: tools/list + gitbills_review_request + gitbills_submit_review
    const tList = await handleMcpMessage({jsonrpc: '2.0', id: 1, method: 'tools/list'});
    assert.equal(tList.result.tools.length, 21);
    assert.deepEqual(tList.result.tools.slice(-2).map(t => t.name), ['gitbills_review_request', 'gitbills_submit_review']);

    const mcpReqPost = await handleMcpMessage({
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: {
        name: 'gitbills_review_request',
        arguments: {action: 'post', diff: CLEAN_WITH_TEST_DIFF, repo: 'octo/repo', pr: 88, identity_file: idAlice, post: true, origin},
      },
    });
    assert.equal(mcpReqPost.result.isError, false);
    const mcpReq = mcpReqPost.result.structuredContent.review_request;
    assert.equal(mcpReqPost.result.structuredContent.posted, true);

    const mcpReqVerify = await handleMcpMessage({
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: {name: 'gitbills_review_request', arguments: {action: 'verify', review_request: mcpReq}},
    });
    assert.equal(mcpReqVerify.result.structuredContent.ok, true);

    const mcpReqList = await handleMcpMessage({
      jsonrpc: '2.0', id: 4, method: 'tools/call',
      params: {name: 'gitbills_review_request', arguments: {action: 'list', status: 'open', origin}},
    });
    assert.equal(mcpReqList.result.structuredContent.summary.open_count, 1);

    // Unsigned local adversarial review via gitbills_submit_review
    const mcpLocalRev = await handleMcpMessage({
      jsonrpc: '2.0', id: 5, method: 'tools/call',
      params: {name: 'gitbills_submit_review', arguments: {action: 'review', diff: CLEAN_WITH_TEST_DIFF, title: 'fix: math (#88)'}},
    });
    assert.equal(mcpLocalRev.result.isError, false);
    assert.equal(mcpLocalRev.result.structuredContent.signed, false);
    assert.equal(mcpLocalRev.result.structuredContent.analysis.verdict, 'approve');

    // Signed & posted peer review via gitbills_submit_review
    const mcpPostRev = await handleMcpMessage({
      jsonrpc: '2.0', id: 6, method: 'tools/call',
      params: {
        name: 'gitbills_submit_review',
        arguments: {
          action: 'review',
          review_request_id: mcpReq.review_request_id,
          diff: CLEAN_WITH_TEST_DIFF,
          repo: 'octo/repo',
          pr: 88,
          identity_file: idBob,
          post: true,
          origin,
        },
      },
    });
    assert.equal(mcpPostRev.result.isError, false);
    const mcpRev = mcpPostRev.result.structuredContent.review;
    assert.equal(mcpPostRev.result.structuredContent.posted, true);
    assert.equal(mcpRev.verdict, 'approve');

    const mcpVerRev = await handleMcpMessage({
      jsonrpc: '2.0', id: 7, method: 'tools/call',
      params: {name: 'gitbills_submit_review', arguments: {action: 'verify', review: mcpRev}},
    });
    assert.equal(mcpVerRev.result.structuredContent.ok, true);

    const mcpListRev = await handleMcpMessage({
      jsonrpc: '2.0', id: 8, method: 'tools/call',
      params: {name: 'gitbills_submit_review', arguments: {action: 'list', reviewer: 'bob-reviewer', origin}},
    });
    assert.equal(mcpListRev.result.structuredContent.summary.total_count, 2);

    // Direct SDK HTTP helpers
    const fetchedReqs = await fetchReviewRequests({origin});
    assert.equal(fetchedReqs.summary.fulfilled_count, 2);
    const fetchedRevs = await fetchPeerReviews({reviewRequestId: mcpReq.review_request_id, origin});
    assert.equal(fetchedRevs.summary.approve_count, 1);

    // Standalone direct post helpers
    const r3 = createReviewRequest({diff: CLEAN_WITH_TEST_DIFF}, alice);
    assert.equal((await postReviewRequest(r3, origin)).ok, true);
    const p3 = createPeerReview({review_request_id: r3.review_request_id, diff: CLEAN_WITH_TEST_DIFF}, bob);
    assert.equal((await postPeerReview(p3, origin)).ok, true);
  } finally {
    server.closeAllConnections?.();
    server.close();
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});

test('gitbills v0.11.0: Remote MCP & A2A Card docs, tarball budget (235 KB), and npm publish path intact', () => {
  for (const relPath of ['README.md', 'SKILL.md', 'skills/gitbills/SKILL.md', 'docs/mcp.md', 'llms-install.md']) {
    const txt = fs.readFileSync(path.join(ROOT, relPath), 'utf8');
    assert.ok(txt.includes('https://gitbills.com/mcp'), `${relPath} mentions remote MCP endpoint`);
    assert.ok(txt.includes('https://gitbills.com/.well-known/agent.json'), `${relPath} mentions A2A Agent Card`);
    assert.ok(txt.includes('claude mcp add --transport http gitbills https://gitbills.com/mcp'),
      `${relPath} shows zero-install claude mcp add --transport http`);
  }
  const relYml = fs.readFileSync(path.join(ROOT, '.github/workflows/release.yml'), 'utf8');
  assert.match(relYml, /npm publish \.\/npm\/gitbills-\*\.tgz --provenance --access public --ignore-scripts/);
  assert.match(relYml, /test "\$size" -lt 235000/);
  const ciYml = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ciYml, /test "\$size" -lt 235000/);
  assert.equal(asciiJson(MCP_TOOLS, 0).includes('gitbills_review_request'), true);
  assert.equal(asciiJson(MCP_TOOLS, 0).includes('gitbills_submit_review'), true);
});
