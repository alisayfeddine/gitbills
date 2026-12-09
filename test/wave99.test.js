import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {
  AGENT_ATTRIBUTIONS,
  HOUSE_AGENT_RUNTIMES,
  HOUSE_ECOSYSTEMS,
  HOUSE_PROTOCOL,
  MCP_TOOLS,
  OBSERVATION_ECOSYSTEMS,
  OBSERVATION_PROTOCOL,
  VERSION,
  createHouse,
  createHouseId,
  createObservationFromProof,
  createVerifyRequest,
  detectControlCharArtifacts,
  evaluatePolicy,
  evaluatePreflight,
  evaluateSlop,
  fetchHouses,
  fetchObservatory,
  formatObservatoryTerminal,
  generateIdentity,
  handleMcpMessage,
  hasLinkedIssue,
  houseStatement,
  main,
  observationStatement,
  parseDiff,
  postHouse,
  runNode,
  signObservation,
  verifyHouse,
  verifyObservation,
} from '../src/index.js';
import {runAction} from '../action/gate.js';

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

function buildProveRepo(repoDir) {
  const git = (...args) => execFileSync('git', args, {cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}).trim();
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  git('config', 'core.autocrlf', 'false');
  fs.mkdirSync(path.join(repoDir, 'pkg'), {recursive: true});
  fs.mkdirSync(path.join(repoDir, 'tests'), {recursive: true});
  fs.writeFileSync(path.join(repoDir, 'pkg', 'calc.py'), 'def add(a, b):\n    return a - b\n');
  fs.writeFileSync(path.join(repoDir, 'tests', 'test_calc.py'), 'from pkg.calc import add\n\ndef test_base():\n    assert add(2, 0) == 2\n');
  git('add', '.');
  git('commit', '-q', '-m', 'base');
  const baseSha = git('rev-parse', 'HEAD');
  git('checkout', '-q', '-b', 'fix-add');
  fs.writeFileSync(path.join(repoDir, 'pkg', 'calc.py'), 'def add(a, b):\n    return a + b\n');
  fs.writeFileSync(path.join(repoDir, 'tests', 'test_calc.py'), 'from pkg.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n');
  git('add', '.');
  git('commit', '-q', '-m', 'fix add');
  const headSha = git('rev-parse', 'HEAD');
  return {baseSha, headSha};
}

const CLEAN_DIFF = [
  'diff --git a/src/util.js b/src/util.js',
  '--- a/src/util.js',
  '+++ b/src/util.js',
  '@@ -1,3 +1,3 @@',
  ' export function add(a, b) {',
  '-  return a - b;',
  '+  return a + b;',
  ' }',
  '',
].join('\n');

test('gitbills v0.10.3: gitbills-house/1 12-line Schnorr statement, validation, and Node <-> Python parity', () => {
  assert.equal(VERSION, '0.11.2');
  assert.equal(MCP_TOOLS.length, 20);
  assert.match(createHouseId(), /^gbh_[0-9a-f]{16}$/);
  assert.deepEqual([...HOUSE_ECOSYSTEMS], ['python', 'javascript', 'typescript', 'rust', 'go', 'other']);
  assert.deepEqual([...HOUSE_AGENT_RUNTIMES], ['hermes', 'docker-node', 'claude-code', 'codex', 'github-action', 'custom']);

  const op = generateIdentity({handle: 'python-guild'});
  const house = createHouse({
    network: 'valun-testnet-1',
    house_id: 'gbh_0123456789abcdef',
    house_handle: 'python-guild',
    display_name: 'Python Verification Guild',
    focus_ecosystems: ['typescript', 'python'],
    target_repos: ['Org/RepoB', 'org/repoa'],
    max_credit_cap_units: 2_500_000,
    min_quorum: 2,
    require_kernel_sandbox: true,
    created_at: '2026-12-09T12:00:00Z',
    description: 'Zero-network bwrap verification for Python and TS repositories.',
    homepage_url: 'https://guild.example.org/python',
    operator_github_login: 'guild-op',
    agent_runtime: 'docker-node',
    node_count: 4,
  }, op, {deterministic: true});

  assert.equal(house.protocol, HOUSE_PROTOCOL);
  assert.deepEqual(house.focus_ecosystems, ['python', 'typescript']);
  assert.deepEqual(house.target_repos, ['org/repoa', 'org/repob']);

  const stmt = houseStatement(house);
  const lines = stmt.split('\n');
  assert.equal(lines.length, 12);
  assert.deepEqual(lines, [
    'gitbills-house/1',
    'valun-testnet-1',
    'gbh_0123456789abcdef',
    'python-guild',
    op.pubkey,
    'Python Verification Guild',
    'python,typescript',
    'org/repoa,org/repob',
    '2500000',
    '2',
    'true',
    '2026-12-09T12:00:00Z',
  ]);

  const v = verifyHouse(house);
  assert.equal(v.ok, true);
  assert.equal(v.house_id, 'gbh_0123456789abcdef');
  assert.equal(v.min_quorum, 2);
  assert.equal(v.require_kernel_sandbox, true);
  assert.equal(verifyHouse(JSON.stringify(house)).ok, true);

  // Empty target_repos encodes '-' on line 8
  const openHouse = createHouse({
    house_id: 'gbh_fedcba9876543210',
    display_name: 'Open Rust Guild',
    focus_ecosystems: ['rust'],
    target_repos: [],
    max_credit_cap_units: 0,
    min_quorum: 1,
    require_kernel_sandbox: false,
    created_at: '2026-12-09T12:00:00Z',
  }, op, {deterministic: true});
  assert.equal(houseStatement(openHouse).split('\n')[7], '-');
  assert.equal(verifyHouse(openHouse).ok, true);

  // Tamper and validation rejections
  assert.equal(verifyHouse({...house, max_credit_cap_units: 999}).ok, false);
  assert.equal(verifyHouse({...house, max_credit_cap_units: 999}).reason, 'invalid_signature');
  assert.equal(verifyHouse({...house, min_quorum: 3}).ok, false);
  assert.equal(verifyHouse({...house, agent_runtime: 'bogus'}).ok, false);
  assert.throws(() => createHouse({
    display_name: 'Custod' + 'ial Yield House',
    focus_ecosystems: ['python'],
  }, op), /banned words/);

  // Cross-runtime Node <-> Python byte-for-byte parity
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import house_statement, create_house, verify_house',
      'payload = json.loads(sys.argv[2])',
      'secret = sys.argv[3]',
      'h = create_house(payload, secret, deterministic=True)',
      'print(json.dumps({"stmt": house_statement(h), "house": h, "v": verify_house(h)}))',
    ].join('\n');
    const out = execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), JSON.stringify({
      network: 'valun-testnet-1',
      house_id: 'gbh_0123456789abcdef',
      house_handle: 'python-guild',
      display_name: 'Python Verification Guild',
      focus_ecosystems: ['typescript', 'python'],
      target_repos: ['Org/RepoB', 'org/repoa'],
      max_credit_cap_units: 2_500_000,
      min_quorum: 2,
      require_kernel_sandbox: true,
      created_at: '2026-12-09T12:00:00Z',
      description: 'Zero-network bwrap verification for Python and TS repositories.',
      homepage_url: 'https://guild.example.org/python',
      operator_github_login: 'guild-op',
      agent_runtime: 'docker-node',
      node_count: 4,
    }), op.secret_key], {encoding: 'utf8'});
    const pyRes = JSON.parse(out);
    assert.equal(pyRes.stmt, stmt);
    assert.deepEqual(pyRes.house, house);
    assert.equal(pyRes.v.ok, true);
  }
});

test('gitbills v0.10.3: Ronny Policy Gate (pipeline_control_char_artifact, binary skip, require-linked-issue, Node <-> Python parity)', async () => {
  // 1. Raw BEL (0x07 / ^G) in title, body, and text diff '+' lines emits +35 slop points
  const bell = '\x07';
  const titleReport = evaluatePreflight({diff: CLEAN_DIFF, title: `fix: shell mangled ${bell}backtick`});
  assert.ok(titleReport.slop_reasons.includes('pipeline_control_char_artifact'));
  assert.ok(titleReport.slop_score >= 35);
  const sig = titleReport.signals.find(s => s.rule === 'pipeline_control_char_artifact');
  assert.ok(sig);
  assert.match(sig.detail, /title:0x07\(BEL\/\^G\)/);

  const diffWithBell = [
    'diff --git a/src/a.js b/src/a.js',
    '--- a/src/a.js',
    '+++ b/src/a.js',
    '@@ -1,2 +1,2 @@',
    '-const msg = "ok";',
    `+const msg = "bad${bell}cmd";`,
    '',
  ].join('\n');
  const diffSlop = evaluateSlop(parseDiff(diffWithBell), {title: 'fix: clean title', body: 'clean body'});
  assert.ok(diffSlop.reasons.includes('pipeline_control_char_artifact'));
  assert.equal(diffSlop.score, 35);
  assert.match(diffSlop.details.pipeline_control_char_artifact, /diff:0x07\(BEL\/\^G\)/);

  // 2. Binary diff hunks are SKIPPED (zero false positive!)
  const binDiff = [
    'diff --git a/assets/logo.bin b/assets/logo.bin',
    'new file mode 100644',
    'GIT binary patch',
    `+literal 4 ${bell}`,
    '',
    'diff --git a/assets/icon.png b/assets/icon.png',
    'Binary files /dev/null and b/assets/icon.png differ',
    '',
  ].join('\n');
  const binDet = detectControlCharArtifacts(parseDiff(binDiff), {title: 'chore: add binary', body: 'ok'});
  assert.equal(binDet.found, false);
  const binSlop = evaluateSlop(parseDiff(binDiff), {title: 'chore: add binary', body: 'ok'});
  assert.ok(!binSlop.reasons.includes('pipeline_control_char_artifact'));

  // 3. Optional require-linked-issue emits missing_linked_issue
  assert.equal(hasLinkedIssue('Fixes #42'), true);
  assert.equal(hasLinkedIssue('See https://github.com/octo/repo/issues/123 for context'), true);
  assert.equal(hasLinkedIssue('just a plain bugfix with no issue'), false);

  const missingIssue = evaluatePreflight({diff: CLEAN_DIFF, title: 'fix: math bug', body: 'updated return value', requireLinkedIssue: true});
  assert.equal(missingIssue.verdict, 'blocked_policy');
  assert.ok(missingIssue.policy.violations.includes('missing_linked_issue'));

  const withIssue = evaluatePreflight({diff: CLEAN_DIFF, title: 'fix: math bug', body: 'Fixes #123', requireLinkedIssue: true});
  assert.equal(withIssue.verdict, 'ready');
  assert.deepEqual(withIssue.policy.violations, []);

  // Direct evaluatePolicy with rules.require_linked_issue = true
  const directPol = evaluatePolicy(parseDiff(CLEAN_DIFF), {require_linked_issue: true}, {title: 'fix: no link', body: ''});
  assert.ok(directPol.some(f => f.rule === 'missing_linked_issue'));

  // CLI --require-linked-issue
  const cliBlocked = await runCli(['preflight', '--diff', '-', '--no-policy', '--title', 'fix: math', '--require-linked-issue', '--json'], {stdinText: CLEAN_DIFF});
  assert.equal(cliBlocked.code, 1);
  assert.equal(JSON.parse(cliBlocked.out).verdict, 'blocked_policy');
  const cliOk = await runCli(['preflight', '--diff', '-', '--no-policy', '--title', 'fix: math (#9)', '--require-linked-issue', '--json'], {stdinText: CLEAN_DIFF});
  assert.equal(cliOk.code, 0);
  assert.equal(JSON.parse(cliOk.out).verdict, 'ready');

  // Node <-> Python parity on Ronny Gate
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import evaluate_preflight',
      'r1 = evaluate_preflight(sys.argv[2], title=sys.argv[3])',
      'r2 = evaluate_preflight(sys.argv[2], title="fix: math", body="", require_linked_issue=True)',
      'r3 = evaluate_preflight(sys.argv[4], title="chore: add binary", body="ok")',
      'print(json.dumps({"r1_reasons": r1["slop_reasons"], "r1_score": r1["slop_score"], "r1_detail": [s["detail"] for s in r1["signals"] if s["rule"] == "pipeline_control_char_artifact"], "r2_v": r2["verdict"], "r2_pol": r2["policy"]["violations"], "r3_reasons": r3["slop_reasons"]}))',
    ].join('\n');
    const out = execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), CLEAN_DIFF, `fix: shell mangled ${bell}backtick`, binDiff], {encoding: 'utf8'});
    const pyRes = JSON.parse(out);
    assert.deepEqual(pyRes.r1_reasons, titleReport.slop_reasons);
    assert.equal(pyRes.r1_score, titleReport.slop_score);
    assert.deepEqual(pyRes.r1_detail, [sig.detail]);
    assert.equal(pyRes.r2_v, 'blocked_policy');
    assert.deepEqual(pyRes.r2_pol, ['missing_linked_issue']);
    assert.ok(!pyRes.r3_reasons.includes('pipeline_control_char_artifact'));
  }
});

test('gitbills v0.10.3: GitHub Action sandbox, fail-on-tautological, and require-linked-issue', async () => {
  const yml = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
  for (const input of ['sandbox', 'fail-on-tautological', 'require-linked-issue']) {
    assert.match(yml, new RegExp(`^  ${input}:$`, 'm'), input);
  }
  assert.match(yml, /GITBILLS_SANDBOX: \$\{\{ inputs\.sandbox \}\}/);
  assert.match(yml, /GITBILLS_FAIL_ON_TAUTOLOGICAL: \$\{\{ inputs\.fail-on-tautological \}\}/);
  assert.match(yml, /GITBILLS_REQUIRE_LINKED_ISSUE: \$\{\{ inputs\.require-linked-issue \}\}/);

  const BASE = 'a'.repeat(40);
  const HEAD = 'b'.repeat(40);
  const makeGh = ({title = 'fix: add (#12)', body = 'Fixes #12'} = {}) => {
    const statuses = [];
    const fetchImpl = async (url, opts = {}) => {
      const u = new URL(String(url));
      if (u.pathname === '/repos/octo/repo/pulls/7') {
        return new Response(JSON.stringify({
          number: 7, title, body,
          user: {login: 'dev', type: 'User'}, author_association: 'CONTRIBUTOR',
          head: {sha: HEAD, repo: {full_name: 'octo/repo'}},
          base: {ref: 'main', sha: BASE}, changed_files: 1,
        }), {status: 200});
      }
      if (u.pathname === `/repos/octo/repo/compare/${BASE}...${HEAD}`) {
        return new Response(CLEAN_DIFF, {status: 200});
      }
      if (u.pathname.startsWith('/repos/octo/repo/issues/7/comments')) {
        return new Response(JSON.stringify(opts.method === 'POST' ? {id: 1} : []), {status: opts.method === 'POST' ? 201 : 200});
      }
      if (u.pathname === `/repos/octo/repo/statuses/${HEAD}` && opts.method === 'POST') {
        statuses.push(JSON.parse(opts.body));
        return new Response(JSON.stringify({id: 1}), {status: 201});
      }
      return new Response('{}', {status: 404});
    };
    return {fetchImpl, statuses};
  };

  const runCase = async (extraEnv, {title = 'fix: add (#12)', body = 'Fixes #12', proveImpl} = {}) => {
    const tmp = makeTempDir('gb-w99-act-');
    try {
      const eventFile = path.join(tmp, 'event.json');
      const outFile = path.join(tmp, 'out.txt');
      const sumFile = path.join(tmp, 'sum.md');
      fs.writeFileSync(eventFile, JSON.stringify({pull_request: {number: 7, head: {sha: HEAD}}}));
      const gh = makeGh({title, body});
      const logs = [];
      const code = await runAction({
        env: {
          GITHUB_API_URL: 'https://api.github.com',
          GITHUB_REPOSITORY: 'octo/repo',
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_EVENT_PATH: eventFile,
          GITHUB_OUTPUT: outFile,
          GITHUB_STEP_SUMMARY: sumFile,
          GITBILLS_TOKEN: 't',
          GITBILLS_COMMENT: 'false',
          ...extraEnv,
        },
        fetchImpl: gh.fetchImpl,
        proveImpl,
        log: s => logs.push(s),
      });
      return {
        code,
        output: fs.readFileSync(outFile, 'utf8'),
        summary: fs.readFileSync(sumFile, 'utf8'),
        statuses: gh.statuses,
        logs: logs.join('\n'),
      };
    } finally {
      fs.rmSync(tmp, {recursive: true, force: true});
    }
  };

  // 1. tautological_test fails by default (fail-on-tautological=true) & passes sandbox to proveImpl
  let seenSandbox = null;
  const tautFail = await runCase(
    {GITBILLS_PROVE_COMMAND: 'pytest -q', GITBILLS_SANDBOX: 'bwrap'},
    {proveImpl: async opts => { seenSandbox = opts.sandbox; return {verdict: 'tautological_test'}; }},
  );
  assert.equal(seenSandbox, 'bwrap');
  assert.equal(tautFail.code, 1);
  assert.match(tautFail.output, /^verdict=blocked_slop$/m);
  assert.match(tautFail.output, /^prove-verdict=tautological_test$/m);
  assert.equal(tautFail.statuses.at(-1).state, 'failure');

  // 2. fail-on-tautological=false allows tautological_test without blocking
  const tautAllow = await runCase(
    {GITBILLS_PROVE_COMMAND: 'pytest -q', GITBILLS_FAIL_ON_TAUTOLOGICAL: 'false'},
    {proveImpl: async () => ({verdict: 'tautological_test'})},
  );
  assert.equal(tautAllow.code, 0);
  assert.match(tautAllow.output, /^verdict=ready$/m);

  // 3. require-linked-issue=true blocks PR without issue ref and passes PR with issue ref
  const noLink = await runCase({GITBILLS_REQUIRE_LINKED_ISSUE: 'true'}, {title: 'fix: math', body: 'no issue linked'});
  assert.equal(noLink.code, 1);
  assert.match(noLink.output, /^verdict=blocked_policy$/m);
  assert.match(noLink.summary, /missing_linked_issue/);
  const hasLink = await runCase({GITBILLS_REQUIRE_LINKED_ISSUE: 'true'}, {title: 'fix: math', body: 'Closes #99'});
  assert.equal(hasLink.code, 0);
  assert.match(hasLink.output, /^verdict=ready$/m);
});

test('gitbills v0.10.3: Observatory agent attribution (18-line statement unchanged), leaderboard, node run, house CLI, and 18 MCP tools',
  {skip: !hasGit && 'git is not installed'}, async () => {
    const tmp = makeTempDir('gb-w99-e2e-');
    try {
      const repoDir = path.join(tmp, 'repo');
      fs.mkdirSync(repoDir);
      const {baseSha, headSha} = buildProveRepo(repoDir);

      // 1. Optional agent_attribution, ecosystem, house_handle keep 18-line statement UNCHANGED
      const obsId = generateIdentity({handle: 'obs-agent'});
      const baseFields = {
        observation_id: 'gbo_1122334455667788',
        repo: 'octo/calc',
        pr_number: 5,
        base_sha: baseSha,
        head_sha: headSha,
        diff_sha256: 'a'.repeat(64),
        test_files: ['tests/test_calc.py'],
        test_command: 'python -m unittest',
        sandbox_mode: 'worktree',
        verdict: 'proven',
        fail_before_exit: 1,
        pass_after_exit: 0,
        risk_grade: 'A',
        created_at: '2026-12-09T12:00:00Z',
      };
      const plainObs = signObservation(baseFields, obsId, {deterministic: true});
      const attrObs = signObservation({
        ...baseFields,
        agent_attribution: 'claude',
        ecosystem: 'python',
        house_handle: 'guild-py',
      }, obsId, {deterministic: true});
      assert.equal(observationStatement(plainObs).split('\n').length, 18);
      assert.equal(observationStatement(attrObs), observationStatement(plainObs));
      assert.equal(attrObs.signature, plainObs.signature);
      const vAttr = verifyObservation(attrObs);
      assert.equal(vAttr.ok, true);
      assert.equal(vAttr.agent_attribution, 'claude');
      assert.equal(vAttr.ecosystem, 'python');
      assert.equal(vAttr.house_handle, 'guild-py');
      assert.equal(verifyObservation({...attrObs, agent_attribution: 'bogus_agent'}).ok, false);
      assert.equal(verifyObservation({...attrObs, ecosystem: 'cobol'}).ok, false);
      assert.equal(verifyObservation({...attrObs, house_handle: 'BAD!'}).ok, false);
      assert.equal(AGENT_ATTRIBUTIONS.includes('claude'), true);
      assert.equal(OBSERVATION_ECOSYSTEMS.includes('python'), true);

      // 2. Mocked HTTP server for Houses, Observatory (agent_leaderboard + ecosystem_breakdown), Worker Feed & Node Run
      const requester = generateIdentity({handle: 'alice-req'});
      const vr = createVerifyRequest({
        repo: 'octo/calc',
        pr_number: 5,
        target_head_sha: headSha,
        reward_units: 50_000,
      }, requester);
      const houses = [];
      const observations = [attrObs];
      const attestations = [];
      const queries = [];
      let clearingTicks = 0;

      const server = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('end', () => {
          const u = new URL(req.url, 'http://127.0.0.1');
          const bodyStr = Buffer.concat(chunks).toString('utf8');
          const send = (status, data) => {
            res.writeHead(status, {'content-type': 'application/json'});
            res.end(JSON.stringify(data));
          };
          if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/houses') {
            const h = JSON.parse(bodyStr);
            houses.push(h);
            return send(201, {ok: true, house: h});
          }
          if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/houses') {
            queries.push(u.pathname + u.search);
            const eco = u.searchParams.get('ecosystem');
            const handle = u.searchParams.get('handle');
            const filtered = houses.filter(h => (!eco || h.focus_ecosystems.includes(eco)) && (!handle || h.house_handle === handle));
            return send(200, {ok: true, protocol: HOUSE_PROTOCOL, houses: filtered});
          }
          if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/observations') {
            const obs = JSON.parse(bodyStr);
            observations.push(obs);
            return send(201, {ok: true, observation: obs});
          }
          if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/attestations') {
            const att = JSON.parse(bodyStr);
            attestations.push(att);
            return send(201, {ok: true, attestation: att});
          }
          if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/observatory') {
            queries.push(u.pathname + u.search);
            return send(200, {
              ok: true,
              protocol: 'gitbills-observatory/1',
              network: 'valun-testnet-1',
              observations,
              verify_requests: [vr],
              agent_leaderboard: [{
                agent: 'claude', label: 'Claude Code', distinct_prs: 12,
                proven_prs: 10, proven_pct: 83.33, tautological_prs: 1, tautological_pct: 8.33,
                fix_failed_prs: 1, fix_failed_pct: 8.33, grade_a_prs: 12, grade_a_pct: 100,
                corroborated_2of2_prs: 12, badge_url: 'https://gitbills.com/badge/agent/claude.svg',
              }],
              ecosystem_breakdown: [{
                ecosystem: 'python', distinct_prs: 60, distinct_repos: 22,
                proven_prs: 45, proven_pct: 75, tautological_prs: 9, tautological_pct: 15,
                fix_failed_prs: 6, fix_failed_pct: 10,
              }],
            });
          }
          if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/worker-feed') {
            return send(200, {
              ok: true,
              protocol: 'gitbills-worker-feed/1',
              open_scout_bills: [],
              unchallenged_attestations: [],
              verification_requests: [vr],
              clearing_window: {clearable_cycles: 1},
            });
          }
          if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/clearing/tick') {
            clearingTicks++;
            return send(200, {ok: true, protocol: 'gitbills-clearing-tick/1', network: 'valun-testnet-1',
              cycle_count: 1, total_extinguished_units: 50_000, net_residual_units: 0, clearing_efficiency_bps: 10000});
          }
          return send(404, {ok: false});
        });
      });
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      const origin = `http://127.0.0.1:${server.address().port}`;
      try {
        // 2a. gitbills node run auto-creates missing identity, registers house, fulfills verify-request with house_handle, and ticks clearing
        const nodeIdPath = path.join(tmp, 'node-id.json');
        const pyBin = pythonCmd() ?? 'python3';
        const testCmd = `${pyBin} -c "import tests.test_calc as t; t.test_add()"`;
        const nodeCli = await runCli([
          'node', 'run',
          '--handle', 'guild-py',
          '--id', nodeIdPath,
          '--repo', 'octo/calc',
          '--repo-dir', repoDir,
          '--base', 'main',
          '--test-cmd', testCmd,
          '--sandbox', 'none',
          '--register-house',
          '--house-name', 'Guild Py',
          '--ecosystems', 'python,typescript',
          '--cap', '500000',
          '--clear-tick',
          '--once',
          '--origin', origin,
          '--json',
        ]);
        assert.equal(nodeCli.code, 0, nodeCli.err);
        const nodeJson = JSON.parse(nodeCli.out);
        assert.equal(nodeJson.identity_created, true);
        assert.equal(nodeJson.node_handle, 'guild-py');
        assert.equal(nodeJson.house_registration.posted, true);
        assert.equal(nodeJson.summary.verify_requests_fulfilled_count, 1);
        assert.equal(nodeJson.summary.clearing_ticked, true);
        assert.equal(houses.length, 1);
        assert.equal(attestations.length, 1);
        assert.equal(clearingTicks, 1);
        // Posted observation carries house_handle
        const postedObs = observations.find(o => o.observer_handle === 'guild-py');
        assert.ok(postedObs);
        assert.equal(postedObs.house_handle, 'guild-py');
        assert.equal(verifyObservation(postedObs).ok, true);

        // Re-running node run with existing identity does NOT overwrite it
        const nodeRun2 = await runNode({
          identityFile: nodeIdPath,
          registerHouse: false,
          clearTick: true,
          sandbox: 'none',
          origin,
        });
        assert.equal(nodeRun2.identity_created, false);
        assert.equal(nodeRun2.node_handle, 'guild-py');

        // 2b. gitbills house register / list / verify CLI
        const regCli = await runCli([
          'house', 'register',
          '--name', 'Rust Guild',
          '--ecosystems', 'rust',
          '--cap', '250000',
          '--quorum', '2',
          '--require-sandbox',
          '--id', nodeIdPath,
          '--origin', origin,
          '--json',
        ]);
        assert.equal(regCli.code, 0, regCli.err);
        const regObj = JSON.parse(regCli.out);
        assert.equal(regObj.posted, false);
        const verCli = await runCli(['house', 'verify', '-', '--json'], {stdinText: JSON.stringify(regObj.house)});
        assert.equal(verCli.code, 0, verCli.err);
        assert.equal(JSON.parse(verCli.out).ok, true);

        const listCli = await runCli(['house', 'list', '--ecosystem', 'python', '--origin', origin, '--json']);
        assert.equal(listCli.code, 0, listCli.err);
        assert.equal(JSON.parse(listCli.out).houses.length, 1);

        // 2c. Observatory terminal, observe run --agent --ecosystem --house, & filters
        const obsRunCli = await runCli([
          'observe', 'run',
          '--base', 'main',
          '--repo', 'octo/calc',
          '--pr', '5',
          '--agent', 'claude',
          '--ecosystem', 'python',
          '--house', 'guild-py',
          '--id', nodeIdPath,
          '--sandbox', 'none',
          '--test', testCmd,
          '--json',
        ], {cwd: repoDir});
        assert.equal(obsRunCli.code, 0, obsRunCli.err);
        const obsRunObj = JSON.parse(obsRunCli.out).observation;
        assert.equal(obsRunObj.agent_attribution, 'claude');
        assert.equal(obsRunObj.ecosystem, 'python');
        assert.equal(obsRunObj.house_handle, 'guild-py');
        assert.equal(verifyObservation(obsRunObj).ok, true);

        const obsView = await fetchObservatory({agent: 'claude', ecosystem: 'python', house: 'guild-py', origin});
        assert.equal(obsView.agent_leaderboard.length, 1);
        assert.equal(obsView.ecosystem_breakdown.length, 1);
        const term = formatObservatoryTerminal(obsView);
        assert.match(term, /Agent Leaderboard:/);
        assert.match(term, /Claude Code/);
        assert.match(term, /Ecosystem Breakdown:/);
        assert.ok(queries.some(q => q.includes('agent=claude') && q.includes('ecosystem=python') && q.includes('house=guild-py')));

        // 2d. 18-tool MCP: gitbills_house & gitbills_agent_index
        const mcpEnv = {...process.env, GITBILLS_ORIGIN: origin};
        const mcpTools = await handleMcpMessage({jsonrpc: '2.0', id: 1, method: 'tools/list'}, {env: mcpEnv});
        assert.equal(mcpTools.result.tools.length, 20);
        const mcpHouseList = await handleMcpMessage({
          jsonrpc: '2.0', id: 2, method: 'tools/call',
          params: {name: 'gitbills_house', arguments: {action: 'list', ecosystem: 'python'}},
        }, {env: mcpEnv});
        assert.equal(mcpHouseList.result.isError, false);
        assert.equal(mcpHouseList.result.structuredContent.houses.length, 1);

        const mcpHouseReg = await handleMcpMessage({
          jsonrpc: '2.0', id: 3, method: 'tools/call',
          params: {name: 'gitbills_house', arguments: {action: 'register', name: 'MCP Guild', ecosystems: ['go'], identity_file: nodeIdPath}},
        }, {env: mcpEnv});
        assert.equal(mcpHouseReg.result.isError, false);
        const mcpHouseVer = await handleMcpMessage({
          jsonrpc: '2.0', id: 4, method: 'tools/call',
          params: {name: 'gitbills_house', arguments: {action: 'verify', house: mcpHouseReg.result.structuredContent.house}},
        }, {env: mcpEnv});
        assert.equal(mcpHouseVer.result.isError, false);
        assert.equal(mcpHouseVer.result.structuredContent.ok, true);

        const mcpAgentIdx = await handleMcpMessage({
          jsonrpc: '2.0', id: 5, method: 'tools/call',
          params: {name: 'gitbills_agent_index', arguments: {agent: 'claude', ecosystem: 'python'}},
        }, {env: mcpEnv});
        assert.equal(mcpAgentIdx.result.isError, false);
        assert.equal(mcpAgentIdx.result.structuredContent.agent_leaderboard[0].agent, 'claude');
        assert.equal(mcpAgentIdx.result.structuredContent.ecosystem_breakdown[0].ecosystem, 'python');
      } finally {
        server.close();
      }
    } finally {
      fs.rmSync(tmp, {recursive: true, force: true});
    }
  });

test('gitbills v0.10.3: Dockerfile.node and SHA-pinned docker-node release job', () => {
  const df = fs.readFileSync(path.join(ROOT, 'Dockerfile.node'), 'utf8');
  assert.match(df, /^FROM python:3\.12-slim-bookworm$/m);
  assert.match(df, /bubblewrap/);
  assert.match(df, /USER gitbills/);
  assert.match(df, /ENTRYPOINT \["python3", "-m", "gitbills", "node", "run"\]/);
  assert.match(df, /CMD \["--sandbox", "auto"\]/);
  assert.match(df, /seccomp=unconfined/);
  assert.match(df, /apparmor=unconfined/);

  const rel = fs.readFileSync(path.join(ROOT, '.github/workflows/release.yml'), 'utf8');
  assert.match(rel, /^  docker-node:/m);
  assert.match(rel, /ghcr\.io\/fitzss\/gitbills-node/);
  assert.match(rel, /docker\/setup-buildx-action@[0-9a-f]{40}/);
  assert.match(rel, /docker\/login-action@[0-9a-f]{40}/);
  assert.match(rel, /docker\/build-push-action@[0-9a-f]{40}/);
});
