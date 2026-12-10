import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {runAction} from '../action/gate.js';
import {
  CLEARING_TICK_PROTOCOL,
  MCP_TOOLS,
  PAR_SCORECARD_PROTOCOL,
  VERSION,
  WORKER_FEED_PROTOCOL,
  asciiJson,
  computeCommandSha256,
  derivePublicKey,
  fetchParScorecard,
  fetchWorkerFeed,
  formatClearingTickTerminal,
  formatParScorecardTerminal,
  formatWorkerFeedTerminal,
  formatWorkerRunTerminal,
  generateIdentity,
  handleMcpMessage,
  loadRepoCommandMap,
  main,
  normalizeClearingTick,
  normalizeParScorecard,
  normalizeWorkerFeed,
  provePullRequest,
  runWorkerLoop,
  runWorkerTick,
  signAttestation,
  signChallenge,
  signScoutBillPost,
  solveMultilateralClearing,
  tickClearing,
  verifyAttestation,
  verifyChallenge,
  verifyScoutClaimReady,
} from '../src/index.js';

const SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1';
const SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2';
const SK_CAROL = '00000000000000000000000000000000000000000000000000000000000000c3';
const SK_WORKER = '00000000000000000000000000000000000000000000000000000000000000e5';
const BATCH_HASH = '5555555555555555555555555555555555555555555555555555555555555555';
const BASE_SHA = '1111111111111111111111111111111111111111';
const HEAD_SHA = '2222222222222222222222222222222222222222';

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

test('gitbills v0.8.0: Suffolk clearing tick & par scorecard normalization, formatters & Python byte parity', () => {
  assert.equal(VERSION, '0.12.2');
  assert.equal(MCP_TOOLS.length, 21);
  assert.equal(CLEARING_TICK_PROTOCOL, 'gitbills-clearing-tick/1');
  assert.equal(PAR_SCORECARD_PROTOCOL, 'gitbills-par-scorecard/1');
  assert.equal(WORKER_FEED_PROTOCOL, 'gitbills-worker-feed/1');

  const eph = generateIdentity({handle: 'gh-actions-runner', createdAt: '2026-12-09T04:00:00.000Z'});
  assert.equal(eph.protocol, 'gitbills-id/1');
  assert.equal(eph.handle, 'gh-actions-runner');
  assert.equal(derivePublicKey(eph.secret_key), eph.pubkey);

  const rawTick = {
    ok: true,
    recorded_now: true,
    already_recorded: false,
    batch_sha256: BATCH_HASH,
    obligation_count: 4,
    cycle_count: 1,
    residual_count: 1,
    summary: {
      gross_obligations_units: 350000,
      total_extinguished_units: 300000,
      net_residual_units: 50000,
      clearing_efficiency_bps: 8571,
    },
    remaining_residual_units: 50000,
    full_finality_reached: false,
    capital_multiplier: 7,
  };
  const tick = normalizeClearingTick(rawTick, {origin: 'https://gitbills.com'});
  assert.equal(tick.protocol, CLEARING_TICK_PROTOCOL);
  assert.equal(tick.recorded_now, true);
  assert.equal(tick.tx_url, `https://gitbills.com/tx/${BATCH_HASH}`);
  assert.equal(tick.badge_url, 'https://gitbills.com/badge/clearing.svg');
  assert.equal(tick.capital_multiplier, 7);
  const tickTerm = formatClearingTickTerminal(tick);
  assert.match(tickTerm, /Suffolk clearing tick/);
  assert.match(tickTerm, /7x capital multiplier/);

  const rawScorecard = {
    summary: {agent_count: 2, at_par_count: 1, discount_or_default_count: 1},
    scorecards: [
      {
        handle: 'alice-house',
        par_status: 'at_par',
        par_clearing_rate_bps: 10000,
        challenge_integrity_bps: 10000,
        obligations_cleared_count: 5,
        obligations_total_count: 5,
        cleared_units: 500000,
        attestations_count: 4,
        corroborated_count: 4,
        disputed_count: 0,
      },
      {
        handle: 'mallory-bot',
        par_status: 'discount',
        par_clearing_rate_bps: 4000,
        challenge_integrity_bps: 5000,
        obligations_cleared_count: 2,
        obligations_total_count: 5,
        disputed_count: 1,
      },
    ],
  };
  const allSc = normalizeParScorecard(rawScorecard, {origin: 'https://gitbills.com'});
  assert.equal(allSc.protocol, PAR_SCORECARD_PROTOCOL);
  assert.equal(allSc.scorecards.length, 2);
  assert.equal(allSc.scorecards[0].badge_url, 'https://gitbills.com/badge/par/alice-house.svg');
  const oneSc = normalizeParScorecard(rawScorecard, {origin: 'https://gitbills.com', handle: '@alice-house'});
  assert.equal(oneSc.handle, 'alice-house');
  assert.equal(oneSc.scorecards.length, 1);
  assert.equal(oneSc.scorecard.par_clearing_rate_bps, 10000);
  const scTerm = formatParScorecardTerminal(allSc);
  assert.match(scTerm, /@alice-house \[at_par\]: par 100\.00%/);
  assert.throws(() => normalizeParScorecard(rawScorecard, {handle: 'BAD HANDLE!'}), e => e.code === 'invalid_field');

  const py = pythonCmd();
  if (py) {
    const script = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills.clear import (normalize_clearing_tick, format_clearing_tick_terminal,',
      '                            normalize_par_scorecard, format_par_scorecard_terminal)',
      'from gitbills.text import ascii_json',
      'raw_tick = json.loads(sys.argv[2])',
      'raw_sc = json.loads(sys.argv[3])',
      't = normalize_clearing_tick(raw_tick, "https://gitbills.com")',
      'sc_all = normalize_par_scorecard(raw_sc, "https://gitbills.com")',
      'sc_one = normalize_par_scorecard(raw_sc, "https://gitbills.com", "@alice-house")',
      'print(ascii_json({"t": t, "tt": format_clearing_tick_terminal(t),',
      '                  "all": sc_all, "one": sc_one, "st": format_par_scorecard_terminal(sc_all)}, 0))',
    ].join('\n');
    const out = execFileSync(py, ['-B', '-c', script, path.join(ROOT, 'python'), JSON.stringify(rawTick), JSON.stringify(rawScorecard)],
      {encoding: 'utf8'}).trim();
    assert.equal(out, asciiJson({t: tick, tt: tickTerm, all: allSc, one: oneSc, st: scTerm}, 0));
  }
});

test('gitbills v0.8.0: loadRepoCommandMap validation & RCE-safe bounds', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-map-'));
  try {
    const repoA = path.join(tmpDir, 'repo-a');
    const repoB = path.join(tmpDir, 'repo-b');
    fs.mkdirSync(repoA);
    fs.mkdirSync(repoB);
    const mapPath = path.join(tmpDir, 'repos.json');
    fs.writeFileSync(mapPath, JSON.stringify({
      'Octo/Repo-A': {repo_dir: repoA, test_cmd: 'node --test', timeout: 90, test_files: ['test/a.test.js']},
    }));

    const loaded = loadRepoCommandMap({
      repoMapFile: mapPath,
      repo: 'Octo/Repo-B',
      repoDir: repoB,
      testCmd: 'pytest -q',
      cwd: tmpDir,
    });
    assert.deepEqual(Object.keys(loaded), ['octo/repo-a', 'octo/repo-b']);
    assert.equal(loaded['octo/repo-a'].timeout, 90);
    assert.equal(loaded['octo/repo-b'].repo_dir, repoB);
    assert.equal(loaded['octo/repo-b'].test_cmd, 'pytest -q');

    assert.throws(() => loadRepoCommandMap({repo: 'octo/repo', repoDir: repoA, testCmd: '   ', cwd: tmpDir}),
      e => e.code === 'usage');
    assert.throws(() => loadRepoCommandMap({repo: 'octo/repo', repoDir: path.join(tmpDir, 'missing'), testCmd: 'pytest', cwd: tmpDir}),
      e => e.code === 'invalid_field');
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});

test('gitbills v0.8.0 E2E: worker feed (native + 404 fallback), worker run (Scout + Challenge + skips + clearing tick) & 14 MCP tools',
  {skip: !hasGit && 'git is not installed'}, async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-w97-'));
    try {
      const repoDir = path.join(tmpDir, 'repo');
      fs.mkdirSync(repoDir);
      const git = (...args) => execFileSync('git', args, {cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      git('init', '-q', '-b', 'main');
      for (const [k, v] of [['user.email', 'test@example.invalid'], ['user.name', 'Test'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) {
        git('config', k, v);
      }

      fs.mkdirSync(path.join(repoDir, 'src'));
      fs.mkdirSync(path.join(repoDir, 'test'));
      fs.writeFileSync(path.join(repoDir, 'src', 'calc.js'), 'export const doubleIt = n => n + 1;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'calc.test.js'),
        'import assert from "node:assert/strict";\nimport {doubleIt} from "../src/calc.js";\nassert.equal(doubleIt(1), 2);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'base');
      const baseCommit = git('rev-parse', 'HEAD').trim();

      git('checkout', '-q', '-b', 'fix-double');
      fs.writeFileSync(path.join(repoDir, 'src', 'calc.js'), 'export const doubleIt = n => n * 2;\n');
      fs.writeFileSync(path.join(repoDir, 'test', 'calc.test.js'),
        'import assert from "node:assert/strict";\nimport {doubleIt} from "../src/calc.js";\nassert.equal(doubleIt(5), 10);\n');
      git('add', '.');
      git('commit', '-q', '-m', 'fix doubleIt');
      const fixHead = git('rev-parse', 'HEAD').trim();
      git('checkout', '-q', 'main');

      const testCmd = `"${process.execPath}" test/calc.test.js`;
      const realProof = await provePullRequest({
        cwd: repoDir,
        base: baseCommit,
        head: fixHead,
        shellCommand: testCmd,
        repo: 'octo/repo',
      });
      assert.equal(realProof.verdict, 'proven');

      const idWorkerPath = path.join(tmpDir, 'id-worker.json');
      writeIdentityFile(idWorkerPath, 'worker-node', SK_WORKER);

      // Scout Bills: 1 self-issued by worker-node, 1 unconfigured repo, 1 valid octo/repo bill
      const sbSelf = signScoutBillPost({
        network: 'valun-testnet-1',
        scout_bill_id: 'gbs_aaaa000000000001',
        issuer_handle: 'worker-node',
        repo: 'octo/repo',
        pr_number: 1,
        target_head_sha: fixHead,
        target_diff_sha256: realProof.diff_sha256,
        amount_units: 500000,
        backing_tier: 'credit',
        created_at: '2026-12-09T01:00:00.000Z',
        expires_at: '2027-01-08T01:00:00.000Z',
      }, SK_WORKER, {deterministic: true});

      const sbOtherRepo = signScoutBillPost({
        network: 'valun-testnet-1',
        scout_bill_id: 'gbs_aaaa000000000002',
        issuer_handle: 'alice-house',
        repo: 'other/unconfigured',
        pr_number: 2,
        target_head_sha: fixHead,
        amount_units: 300000,
        backing_tier: 'credit',
        created_at: '2026-12-09T01:01:00.000Z',
        expires_at: '2027-01-08T01:01:00.000Z',
      }, SK_ALICE, {deterministic: true});

      const sbValid = signScoutBillPost({
        network: 'valun-testnet-1',
        scout_bill_id: 'gbs_aaaa000000000003',
        issuer_handle: 'alice-house',
        repo: 'octo/repo',
        pr_number: 3,
        target_head_sha: fixHead,
        target_diff_sha256: realProof.diff_sha256,
        amount_units: 150000,
        backing_tier: 'credit',
        created_at: '2026-12-09T01:02:00.000Z',
        expires_at: '2027-01-08T01:02:00.000Z',
      }, SK_ALICE, {deterministic: true});

      // Attestations: 1 self-attested, 1 command_sha256 mismatch, 1 already challenged (for 404 fallback), 1 valid unchallenged
      const attSelf = signAttestation({
        network: 'valun-testnet-1',
        attestation_id: 'gba_bbbb000000000001',
        attester_handle: 'worker-node',
        repo: 'octo/repo',
        pr_number: 3,
        base_sha: baseCommit,
        head_sha: fixHead,
        diff_sha256: realProof.diff_sha256,
        test_files: ['test/calc.test.js'],
        test_command: testCmd,
        fail_before_exit: 1,
        pass_after_exit: 0,
        risk_grade: 'A',
        created_at: '2026-12-09T01:10:00.000Z',
      }, SK_WORKER, {deterministic: true});

      const attMismatchCmd = signAttestation({
        network: 'valun-testnet-1',
        attestation_id: 'gba_bbbb000000000002',
        attester_handle: 'bob-scout',
        repo: 'octo/repo',
        pr_number: 3,
        base_sha: baseCommit,
        head_sha: fixHead,
        diff_sha256: realProof.diff_sha256,
        test_files: ['test/calc.test.js'],
        test_command: 'echo hostile-remote-command-never-run',
        fail_before_exit: 1,
        pass_after_exit: 0,
        risk_grade: 'A',
        created_at: '2026-12-09T01:11:00.000Z',
      }, SK_BOB, {deterministic: true});

      const attAlreadyChallenged = signAttestation({
        network: 'valun-testnet-1',
        attestation_id: 'gba_bbbb000000000003',
        attester_handle: 'bob-scout',
        repo: 'octo/repo',
        pr_number: 4,
        base_sha: baseCommit,
        head_sha: fixHead,
        diff_sha256: realProof.diff_sha256,
        test_files: ['test/calc.test.js'],
        test_command: testCmd,
        fail_before_exit: 1,
        pass_after_exit: 0,
        risk_grade: 'A',
        created_at: '2026-12-09T01:12:00.000Z',
      }, SK_BOB, {deterministic: true});

      const existingChallenge = signChallenge({
        target: attAlreadyChallenged,
        network: 'valun-testnet-1',
        challenge_id: 'gbc_cccc000000000001',
        challenger_handle: 'carol-auditor',
        base_sha: baseCommit,
        head_sha: fixHead,
        observed_diff_sha256: realProof.diff_sha256,
        command_sha256: computeCommandSha256(testCmd),
        observed_fail_before_exit: 1,
        observed_pass_after_exit: 0,
        created_at: '2026-12-09T01:15:00.000Z',
      }, SK_CAROL, {deterministic: true});

      const attValidTarget = signAttestation({
        network: 'valun-testnet-1',
        attestation_id: 'gba_bbbb000000000004',
        attester_handle: 'bob-scout',
        repo: 'octo/repo',
        pr_number: 3,
        base_sha: baseCommit,
        head_sha: fixHead,
        diff_sha256: realProof.diff_sha256,
        test_files: ['test/calc.test.js'],
        test_command: testCmd,
        fail_before_exit: 1,
        pass_after_exit: 0,
        risk_grade: 'A',
        created_at: '2026-12-09T01:13:00.000Z',
      }, SK_BOB, {deterministic: true});

      const liveClearing = solveMultilateralClearing([
        {obligation_id: 'ob-1', kind: 'scout_bill', debtor_handle: 'alice-house', creditor_handle: 'bob-scout', amount_units: 100000, ref: 'octo/repo#1'},
        {obligation_id: 'ob-2', kind: 'scout_bill', debtor_handle: 'bob-scout', creditor_handle: 'carol-auditor', amount_units: 100000, ref: 'octo/repo#2'},
        {obligation_id: 'ob-3', kind: 'endorsement', debtor_handle: 'carol-auditor', creditor_handle: 'alice-house', amount_units: 100000, ref: 'octo/repo#3'},
      ]);

      const state = {
        enableNativeFeed: true,
        tickCalls: [],
        scoutBills: [
          {...sbSelf, status: 'open', attestation: null},
          {...sbOtherRepo, status: 'open', attestation: null},
          {...sbValid, status: 'open', attestation: null},
        ],
        attestations: [attSelf, attMismatchCmd, attAlreadyChallenged, attValidTarget],
        challenges: [existingChallenge],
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
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/worker-feed') {
          if (!state.enableNativeFeed) return send(404, {error: 'not_found'});
          const chIds = new Set(state.challenges.map(c => c.target_attestation_id));
          return send(200, {
            protocol: WORKER_FEED_PROTOCOL,
            open_scout_bills: state.scoutBills.filter(b => b.status === 'open'),
            unchallenged_attestations: state.attestations.filter(a => !chIds.has(a.attestation_id)),
            clearing_window: {
              clearable_now: true,
              obligation_count: liveClearing.obligation_count,
              cycle_count: liveClearing.cycle_count,
              residual_count: liveClearing.residual_count,
              gross_obligations_units: liveClearing.gross_obligations_units,
              total_extinguished_units: liveClearing.total_extinguished_units,
              net_residual_units: liveClearing.net_residual_units,
              clearing_efficiency_bps: liveClearing.clearing_efficiency_bps,
              batch_sha256: liveClearing.batch_sha256,
            },
          });
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/scout-bills') {
          const st = u.searchParams.get('status');
          const rows = st ? state.scoutBills.filter(b => b.status === st) : state.scoutBills;
          return send(200, {protocol: 'gitbills-scout-bill/1', scout_bills: rows});
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/scout-bills/claim') {
          const body = await readBody(req);
          const bill = state.scoutBills.find(b => b.scout_bill_id === body.scout_bill_id && b.status === 'open');
          if (!bill) return send(404, {error: 'not_found'});
          const check = verifyScoutClaimReady({scout_bill: bill, attestation: body.attestation});
          if (!check.ok || !check.claim_ready) return send(400, {error: check.reason});
          bill.status = 'claimed_attested';
          bill.attestation = body.attestation;
          return send(200, {ok: true, settled: true, scout_bill_id: bill.scout_bill_id,
            attestation_id: body.attestation.attestation_id});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/attestations') {
          const aid = u.searchParams.get('attestation_id');
          if (aid) {
            const found = state.attestations.find(a => a.attestation_id === aid);
            return found ? send(200, {protocol: 'gitbills-attestation/1', attestation: found}) : send(404, {error: 'not_found'});
          }
          return send(200, {protocol: 'gitbills-attestation/1', attestations: state.attestations});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/challenges') {
          return send(200, {protocol: 'gitbills-challenge/1', challenges: state.challenges});
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/challenges') {
          const body = await readBody(req);
          if (!verifyChallenge(body).ok) return send(400, {error: 'invalid_challenge'});
          state.challenges.push(body);
          return send(201, {ok: true, challenge_id: body.challenge_id, outcome: body.outcome});
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/clearing') {
          return send(200, liveClearing);
        }
        if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/clearing/tick') {
          const body = await readBody(req);
          state.tickCalls.push(body);
          const first = state.tickCalls.length === 1;
          return send(200, {
            ok: true,
            protocol: CLEARING_TICK_PROTOCOL,
            network: body.network ?? 'valun-testnet-1',
            recorded_now: first,
            already_recorded: !first,
            batch_sha256: liveClearing.batch_sha256,
            obligation_count: liveClearing.obligation_count,
            cycle_count: liveClearing.cycle_count,
            residual_count: liveClearing.residual_count,
            summary: liveClearing,
            remaining_residual_units: 0,
            full_finality_reached: true,
            capital_multiplier: 10,
          });
        }
        if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/par-scorecard') {
          const h = u.searchParams.get('handle');
          const rows = [
            {handle: 'worker-node', par_status: 'at_par', par_clearing_rate_bps: 10000, challenge_integrity_bps: 10000,
              obligations_cleared_count: 3, obligations_total_count: 3, corroborated_count: 1},
            {handle: 'alice-house', par_status: 'at_par', par_clearing_rate_bps: 9800, challenge_integrity_bps: 10000,
              obligations_cleared_count: 8, obligations_total_count: 8, corroborated_count: 4},
          ];
          const filtered = h ? rows.filter(r => r.handle === h) : rows;
          return send(200, {
            protocol: PAR_SCORECARD_PROTOCOL,
            scorecards: filtered,
            ...(h && filtered[0] ? {scorecard: filtered[0]} : {}),
          });
        }
        return send(404, {error: 'not_found'});
      });

      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      try {
        const origin = `http://127.0.0.1:${server.address().port}`;

        // 1. Native /worker-feed filters self-issued items for viewer=worker-node
        const nativeFeed = await fetchWorkerFeed({identityFile: idWorkerPath, origin});
        assert.equal(nativeFeed.protocol, WORKER_FEED_PROTOCOL);
        assert.equal(nativeFeed.source, 'worker_feed');
        assert.equal(nativeFeed.viewer_handle, 'worker-node');
        assert.deepEqual(nativeFeed.open_scout_bills.map(b => b.scout_bill_id), ['gbs_aaaa000000000002', 'gbs_aaaa000000000003']);
        assert.deepEqual(nativeFeed.unchallenged_attestations.map(a => a.attestation_id), ['gba_bbbb000000000002', 'gba_bbbb000000000004']);
        assert.equal(nativeFeed.clearing_window.clearable_now, true);
        assert.match(formatWorkerFeedTerminal(nativeFeed), /GitBills worker feed/);

        // 2. 404 Graceful Fallback produces identical open_scout_bills & unchallenged_attestations!
        state.enableNativeFeed = false;
        const fallbackFeed = await fetchWorkerFeed({identityFile: idWorkerPath, origin});
        assert.equal(fallbackFeed.source, 'synthesized_fallback');
        assert.deepEqual(fallbackFeed.open_scout_bills.map(b => b.scout_bill_id), nativeFeed.open_scout_bills.map(b => b.scout_bill_id));
        assert.deepEqual(fallbackFeed.unchallenged_attestations.map(a => a.attestation_id), nativeFeed.unchallenged_attestations.map(a => a.attestation_id));
        assert.equal(fallbackFeed.clearing_window.batch_sha256, liveClearing.batch_sha256);

        // 3. Autonomous worker tick (running against 404 fallback or native feed!)
        state.enableNativeFeed = true;
        const mapPath = path.join(tmpDir, 'repo-map.json');
        fs.writeFileSync(mapPath, JSON.stringify({
          'octo/repo': {repo_dir: repoDir, test_cmd: testCmd, base: baseCommit, timeout: 120},
        }));

        const workerCli = await runCli([
          'worker', 'run',
          '--repo-map', mapPath,
          '--clear-tick',
          '--id', idWorkerPath,
          '--origin', origin,
          '--json',
        ], {cwd: tmpDir});
        assert.equal(workerCli.code, 0, workerCli.err);
        const tickReport = JSON.parse(workerCli.out);
        assert.equal(tickReport.protocol, WORKER_FEED_PROTOCOL);
        assert.equal(tickReport.ok, true);
        assert.equal(tickReport.worker_handle, 'worker-node');
        assert.equal(tickReport.summary.scout_claimed_count, 1);
        assert.equal(tickReport.summary.scout_failed_count, 0);
        assert.equal(tickReport.summary.scout_skipped_count, 2);
        assert.equal(tickReport.summary.challenges_posted_count, 1);
        assert.equal(tickReport.summary.challenges_failed_count, 0);
        assert.equal(tickReport.summary.challenges_skipped_count, 2);
        assert.equal(tickReport.summary.clearing_ticked, true);

        const scoutReasons = Object.fromEntries(tickReport.scout_results.map(r => [r.scout_bill_id, r.ok ? 'claimed' : r.reason]));
        assert.deepEqual(scoutReasons, {
          gbs_aaaa000000000001: 'self_dealing',
          gbs_aaaa000000000002: 'repo_not_configured',
          gbs_aaaa000000000003: 'claimed',
        });

        const chReasons = Object.fromEntries(tickReport.challenge_results.map(r => [r.attestation_id, r.ok ? r.outcome : r.reason]));
        assert.deepEqual(chReasons, {
          gba_bbbb000000000001: 'self_dealing',
          gba_bbbb000000000002: 'command_hash_mismatch',
          gba_bbbb000000000004: 'corroborated',
        });
        assert.equal(tickReport.clearing_tick.recorded_now, true);
        assert.equal(tickReport.clearing_tick.full_finality_reached, true);
        assert.match(formatWorkerRunTerminal(tickReport), /1 Scout claim\(s\), 1 challenge\(s\), clearing ticked/);

        // 4. runWorkerLoop (--watch --interval 1 --max-ticks 2) with zero-delay sleepImpl
        let sleptMs = 0;
        const loopRes = await runWorkerLoop({
          watch: true,
          intervalSeconds: 2,
          maxTicks: 2,
          clearTick: true,
          identityFile: idWorkerPath,
          origin,
          cwd: tmpDir,
          sleepImpl: async ms => { sleptMs += ms; },
        });
        assert.equal(loopRes.mode, 'watch');
        assert.equal(loopRes.tick_count, 2);
        assert.equal(sleptMs, 2000);
        assert.equal(loopRes.clearing_tick.already_recorded, true);

        // 5. CLI clear tick & clear scorecard
        const clearTickCli = await runCli(['clear', 'tick', '--network', 'valun-testnet-1', '--origin', origin, '--json']);
        assert.equal(clearTickCli.code, 0, clearTickCli.err);
        assert.equal(JSON.parse(clearTickCli.out).already_recorded, true);

        const clearScCli = await runCli(['clear', 'scorecard', '--handle', '@worker-node', '--origin', origin, '--json']);
        assert.equal(clearScCli.code, 0, clearScCli.err);
        const scParsed = JSON.parse(clearScCli.out);
        assert.equal(scParsed.scorecard.handle, 'worker-node');
        assert.equal(scParsed.scorecard.badge_url, `${origin}/badge/par/worker-node.svg`);

        // 6. All 14 MCP tools callable (including gitbills_worker_feed, gitbills_par_scorecard, and gitbills_clear tick/scorecard)
        const mcpEnv = {...process.env, GITBILLS_ORIGIN: origin};
        const mcpFeed = await handleMcpMessage({
          jsonrpc: '2.0', id: 10, method: 'tools/call',
          params: {name: 'gitbills_worker_feed', arguments: {action: 'feed', identity_file: idWorkerPath}},
        }, {env: mcpEnv});
        assert.equal(mcpFeed.result.isError, false);
        assert.equal(mcpFeed.result.structuredContent.protocol, WORKER_FEED_PROTOCOL);

        const mcpWorkerRun = await handleMcpMessage({
          jsonrpc: '2.0', id: 11, method: 'tools/call',
          params: {name: 'gitbills_worker_feed', arguments: {action: 'run', clear_tick: true, identity_file: idWorkerPath}},
        }, {env: mcpEnv});
        assert.equal(mcpWorkerRun.result.isError, false);
        assert.equal(mcpWorkerRun.result.structuredContent.summary.clearing_ticked, true);

        const mcpPar = await handleMcpMessage({
          jsonrpc: '2.0', id: 12, method: 'tools/call',
          params: {name: 'gitbills_par_scorecard', arguments: {action: 'scorecard', handle: 'alice-house'}},
        }, {env: mcpEnv});
        assert.equal(mcpPar.result.isError, false);
        assert.equal(mcpPar.result.structuredContent.scorecard.par_clearing_rate_bps, 9800);

        const mcpParTick = await handleMcpMessage({
          jsonrpc: '2.0', id: 13, method: 'tools/call',
          params: {name: 'gitbills_par_scorecard', arguments: {action: 'tick', network: 'valun-testnet-1'}},
        }, {env: mcpEnv});
        assert.equal(mcpParTick.result.isError, false);
        assert.equal(mcpParTick.result.structuredContent.protocol, CLEARING_TICK_PROTOCOL);

        const mcpClearSc = await handleMcpMessage({
          jsonrpc: '2.0', id: 14, method: 'tools/call',
          params: {name: 'gitbills_clear', arguments: {action: 'scorecard'}},
        }, {env: mcpEnv});
        assert.equal(mcpClearSc.result.isError, false);
        assert.equal(mcpClearSc.result.structuredContent.scorecards.length, 2);
      } finally {
        server.closeAllConnections?.();
        server.close();
      }
    } finally {
      fs.rmSync(tmpDir, {recursive: true, force: true});
    }
  });

test('gitbills v0.8.0 GitHub Action: pr-badge-url, zero-account ephemeral prove-command auto-attest, and fork RCE block', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-action-w97-'));
  try {
    const cleanDiff = [
      'diff --git a/src/a.js b/src/a.js', 'new file mode 100644', '--- /dev/null', '+++ b/src/a.js',
      '@@ -0,0 +1,1 @@', '+export const a = 1;', '',
      'diff --git a/test/a.test.js b/test/a.test.js', 'new file mode 100644', '--- /dev/null', '+++ b/test/a.test.js',
      '@@ -0,0 +1,1 @@', '+assert.equal(a, 1);', '',
    ].join('\n');

    const makeFetch = ({headRepoFullName = 'octo/repo'} = {}) => async (url, opts = {}) => {
      const u = new URL(url);
      const method = opts.method ?? 'GET';
      const json = (status, b) => new Response(JSON.stringify(b), {status, headers: {'content-type': 'application/json'}});
      if (u.pathname === '/repos/octo/repo/pulls/7') {
        return json(200, {
          number: 7,
          title: 'fix: double',
          body: 'Closes #2',
          user: {login: 'alice', type: 'User'},
          author_association: 'CONTRIBUTOR',
          head: {sha: HEAD_SHA, repo: headRepoFullName ? {full_name: headRepoFullName} : null},
          base: {ref: 'main', sha: BASE_SHA},
          changed_files: 2,
          additions: 2,
          deletions: 0,
        });
      }
      if (u.pathname === `/repos/octo/repo/compare/${BASE_SHA}...${HEAD_SHA}`) {
        return new Response(cleanDiff, {status: 200});
      }
      if (u.pathname.startsWith('/repos/octo/repo/contents/')) return json(404, {});
      if (u.pathname === '/repos/octo/repo/issues/7/comments') return json(method === 'POST' ? 201 : 200, method === 'POST' ? {id: 1} : []);
      if (u.pathname === `/repos/octo/repo/statuses/${HEAD_SHA}`) return json(201, {id: 2});
      return json(404, {});
    };

    const runCase = async ({headRepoFullName = 'octo/repo', extraEnv = {}, proveImpl} = {}) => {
      const caseDir = fs.mkdtempSync(path.join(dir, 'case-'));
      const evPath = path.join(caseDir, 'event.json');
      fs.writeFileSync(evPath, JSON.stringify({pull_request: {number: 7}}));
      const sumPath = path.join(caseDir, 'summary.md');
      const outPath = path.join(caseDir, 'output.txt');
      const code = await runAction({
        env: {
          GITHUB_REPOSITORY: 'octo/repo',
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_EVENT_PATH: evPath,
          GITHUB_API_URL: 'https://api.github.com',
          GITBILLS_TOKEN: 'ghs_test',
          GITBILLS_COMMENT: 'false',
          GITHUB_STEP_SUMMARY: sumPath,
          GITHUB_OUTPUT: outPath,
          ...extraEnv,
        },
        fetchImpl: makeFetch({headRepoFullName}),
        ...(proveImpl ? {proveImpl} : {}),
        log: () => {},
      });
      return {
        code,
        summary: fs.readFileSync(sumPath, 'utf8'),
        output: fs.readFileSync(outPath, 'utf8'),
      };
    };

    // Case 1: Default empty prove-command -> zero-checkout API mode + pr-badge-url
    let proveCalled = 0;
    const defRes = await runCase({
      proveImpl: async () => { proveCalled++; return {verdict: 'proven'}; },
    });
    assert.equal(defRes.code, 0);
    assert.equal(proveCalled, 0);
    assert.match(defRes.output, /^pr-badge-url=https:\/\/gitbills\.com\/badge\/pr\/octo\/repo\/7\.svg$/m);
    assert.match(defRes.output, /^prove-verdict=not_run$/m);
    assert.match(defRes.output, /^attestation-id=$/m);
    assert.match(defRes.output, /^attestation-trailer=$/m);
    assert.ok(defRes.summary.includes('[![GitBills PR](https://gitbills.com/badge/pr/octo/repo/7.svg)](https://gitbills.com/octo/repo/pull/7)'));

    // Case 2: External fork PR with prove-command -> blocked for RCE safety (skipped_fork, proveImpl NEVER called!)
    let forkProveCalled = 0;
    const forkRes = await runCase({
      headRepoFullName: 'attacker/repo-fork',
      extraEnv: {GITBILLS_PROVE_COMMAND: 'npm test'},
      proveImpl: async () => { forkProveCalled++; return {verdict: 'proven'}; },
    });
    assert.equal(forkRes.code, 0);
    assert.equal(forkProveCalled, 0, 'fork prove-command must never execute without allow-fork-prove');
    assert.match(forkRes.output, /^prove-verdict=skipped_fork$/m);
    assert.match(forkRes.output, /^attestation-id=$/m);
    assert.match(forkRes.summary, /skipped on external fork pull request for RCE protection/);

    // Case 3: Same-repo PR with prove-command -> zero-account ephemeral Schnorr attestation + single-line trailer!
    const fakeProof = {
      protocol: 'gitbills-proof/1',
      verdict: 'proven',
      ok: true,
      repo: 'octo/repo',
      base_sha: BASE_SHA,
      merge_base_sha: BASE_SHA,
      head_sha: HEAD_SHA,
      diff_sha256: 'd'.repeat(64),
      test_files: ['test/a.test.js'],
      test_command: 'node --test test/a.test.js',
      fail_before: {exit_code: 1, timed_out: false},
      pass_after: {exit_code: 0, timed_out: false},
      preflight: {verdict: 'ready', risk_grade: 'A', signal_count: 0, slop_score: 0},
    };
    const provenRes = await runCase({
      headRepoFullName: 'octo/repo',
      extraEnv: {GITBILLS_PROVE_COMMAND: 'node --test test/a.test.js', GITBILLS_PROVE_TIMEOUT: '90'},
      proveImpl: async opts => {
        assert.equal(opts.base, BASE_SHA);
        assert.equal(opts.head, HEAD_SHA);
        assert.equal(opts.timeout, 90);
        return fakeProof;
      },
    });
    assert.equal(provenRes.code, 0);
    assert.match(provenRes.output, /^prove-verdict=proven$/m);
    const idMatch = /^attestation-id=(gba_[0-9a-f]{16})$/m.exec(provenRes.output);
    assert.ok(idMatch, 'attestation-id written');
    const trailerMatch = /^attestation-trailer=(GitBills-Attestation: [A-Za-z0-9_-]+)$/m.exec(provenRes.output);
    assert.ok(trailerMatch, 'single-line GitBills-Attestation trailer written safely to GITHUB_OUTPUT');
    const verified = verifyAttestation(trailerMatch[1]);
    assert.equal(verified.ok, true);
    assert.equal(verified.attestation_id, idMatch[1]);
    assert.equal(verified.attester_handle, 'gh-actions-runner');
    assert.equal(verified.repo, 'octo/repo');
    assert.equal(verified.pr_number, 7);
    assert.match(provenRes.summary, /\*\*Verified Execution Proof:\*\* `proven`/);
    assert.ok(provenRes.summary.includes(trailerMatch[1]));
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
