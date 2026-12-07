import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {runAction, cleanText, MARKER, STATUS_CONTEXT} from '../action/gate.js';

const HEAD = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00';
const NEWER = 'feed0000feed0000feed0000feed0000feed0000';
const BASE = 'ba5e0000ba5e0000ba5e0000ba5e0000ba5e0000';
const OLD = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
const LEGACY = String.fromCharCode(0x76) + 'alun';  // the older command name, spelled without writing it
const b64 = s => Buffer.from(s).toString('base64');
const fileDiff = (p, lines) => [`diff --git a/${p} b/${p}`, 'new file mode 100644', '--- /dev/null', `+++ b/${p}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n');

function fakeGithub({diff, author = 'newbie', assoc = 'FIRST_TIME_CONTRIBUTOR', files = {}, comments = [], post = 201, diffStatus = 200,
  title = 'feat: add thing', body = 'Closes #3', changedFiles = null, additions = 1, deletions = 0, listed = null, perms = {}, heads = [HEAD]}) {
  const calls = [];
  let prReads = 0;
  const fetch = async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push({method, path: `${u.pathname}${u.search}`, body: opts.body ?? null, auth: opts.headers?.authorization ?? null});
    const json = (status, b) => new Response(JSON.stringify(b), {status, headers: {'content-type': 'application/json'}});
    if (u.pathname === '/repos/octo/repo/pulls/7') {
      const head = heads[Math.min(prReads++, heads.length - 1)];
      return json(200, {number: 7, title, body, user: {login: author, type: author.endsWith('[bot]') ? 'Bot' : 'User'}, author_association: assoc,
        head: {sha: head}, base: {ref: 'main', sha: BASE}, changed_files: changedFiles ?? (diff.match(/^diff --git /gm) ?? []).length, additions, deletions});
    }
    const compare = /^\/repos\/octo\/repo\/compare\/([0-9a-f]{40})\.\.\.([0-9a-f]{40})$/.exec(u.pathname);
    if (compare) {
      assert.equal(opts.headers.accept, 'application/vnd.github.v3.diff');
      assert.equal(compare[1], BASE, 'the diff starts at the base commit');
      return new Response(diffStatus === 200 ? diff : '{}', {status: diffStatus});
    }
    if (u.pathname === '/repos/octo/repo/pulls/7/files') return json(200, listed ?? []);
    const perm = /^\/repos\/octo\/repo\/collaborators\/([^/]+)\/permission$/.exec(u.pathname);
    if (perm) return Object.hasOwn(perms, perm[1]) ? json(200, {permission: perms[perm[1]], role_name: perms[perm[1]]}) : json(403, {});
    const content = /^\/repos\/octo\/repo\/contents\/(.+)$/.exec(u.pathname);
    if (content) {
      assert.equal(u.searchParams.get('ref'), 'main', 'files come from the base branch');
      const name = decodeURIComponent(content[1]);
      if (!Object.hasOwn(files, name)) return json(404, {});
      return json(200, typeof files[name] === 'string' ? {type: 'file', encoding: 'base64', content: b64(files[name])} : files[name]);
    }
    if (u.pathname === '/repos/octo/repo/issues/7/comments' && method === 'GET') return json(200, comments);
    if (u.pathname === '/repos/octo/repo/issues/7/comments' && method === 'POST') return json(post, {id: 1});
    if (/^\/repos\/octo\/repo\/issues\/comments\/\d+$/.test(u.pathname) && method === 'PATCH') return json(200, {id: 2});
    if (/^\/repos\/octo\/repo\/statuses\/[0-9a-f]{40}$/.test(u.pathname) && method === 'POST') return json(201, {id: 3});
    return json(404, {});
  };
  return {fetch, calls};
}

function setup({event = null, extraEnv = {}} = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-action-'));
  const eventPath = path.join(dir, 'event.json');
  fs.writeFileSync(eventPath, JSON.stringify(event ?? {pull_request: {number: 7}}));
  const env = {GITHUB_REPOSITORY: 'octo/repo', GITHUB_EVENT_NAME: 'pull_request', GITHUB_EVENT_PATH: eventPath,
    GITHUB_API_URL: 'https://api.github.com', GITBILLS_TOKEN: 'ghs_test', GITHUB_STEP_SUMMARY: path.join(dir, 'summary.md'),
    GITHUB_OUTPUT: path.join(dir, 'output.txt'), ...extraEnv};
  const read = name => (fs.existsSync(path.join(dir, name)) ? fs.readFileSync(path.join(dir, name), 'utf8') : '');
  return {env, read};
}

async function go(gh, opts = {}) {
  const {env, read} = setup(opts);
  const logs = [];
  const code = await runAction({env, fetchImpl: gh.fetch, log: s => logs.push(s)});
  return {code, logs: logs.join('\n'), summary: read('summary.md'), output: read('output.txt')};
}
const commented = gh => gh.calls.some(c => c.method !== 'GET' && c.path.includes('/comments'));
const CLEAN = fileDiff('src/a.js', ['export const a = 1;']);

test('a clean newcomer pull request passes, asks for a commit-pinned vouch, comments and sets a commit status', async () => {
  const gh = fakeGithub({diff: CLEAN});
  const r = await go(gh);
  assert.equal(r.code, 0, r.logs);
  assert.match(r.output, /^verdict=ready$/m);
  assert.match(r.output, /^standing=newcomer$/m);
  assert.match(r.output, new RegExp(`^head-sha=${HEAD}$`, 'm'));
  assert.match(r.summary, new RegExp(`/gitbills vouch ${HEAD}`));
  assert.match(r.summary, new RegExp(`https://github\\.com/octo/repo/pull/7/commits/${HEAD}`), 'the vouch hint links the commit to read');
  assert.ok(r.summary.startsWith(MARKER));
  const post = gh.calls.find(c => c.method === 'POST' && c.path.endsWith('/comments'));
  assert.ok(post && JSON.parse(post.body).body.startsWith(MARKER));
  const status = gh.calls.find(c => c.path === `/repos/octo/repo/statuses/${HEAD}`);
  assert.deepEqual({...JSON.parse(status.body), target_url: undefined}, {state: 'success', context: STATUS_CONTEXT, description: 'ready (grade A, slop 0/100)', target_url: undefined});
  assert.ok(gh.calls.some(c => c.path === `/repos/octo/repo/compare/${BASE}...${HEAD}`), 'the diff is pinned to base...head');
  assert.equal(gh.calls.filter(c => c.path === '/repos/octo/repo/pulls/7').length, 2, 'the head is read again at the end');
  assert.ok(gh.calls.every(c => c.auth === 'Bearer ghs_test'));
  assert.ok(!gh.calls.some(c => /checkout|git\/trees|tarball|zipball/.test(c.path)), 'never downloads the pull request code');
});

test('a security finding fails the check, annotates the line and escapes workflow-command characters', async () => {
  const gh = fakeGithub({diff: fileDiff('src/a,b:c.js', ['const v = eval(input);'])});
  const r = await go(gh);
  assert.equal(r.code, 1);
  assert.match(r.output, /^verdict=blocked_security$/m);
  assert.match(r.logs, /^::error file=src\/a%2Cb%3Ac\.js,line=1,title=GitBills dangerous_eval::/m);
  assert.match(r.summary, /\| high \| `dangerous_eval\/eval_call` \| `src\/a,b:c\.js` line 1 \|/);
  assert.equal(JSON.parse(gh.calls.find(c => c.path.includes('/statuses/')).body).state, 'failure');
});

test('a read-only token (fork pull_request) still passes: the summary carries the report', async () => {
  const gh = fakeGithub({diff: CLEAN, post: 403});
  const r = await go(gh);
  assert.equal(r.code, 0);
  assert.match(r.logs, /Sticky comment not written \(HTTP 403\)/);
});

test('read-only zero-write mode (comment: false) renders the full Maintainer Cockpit in GITHUB_STEP_SUMMARY', async () => {
  const gh = fakeGithub({diff: [CLEAN, fileDiff('test/a.test.js', ['assert.equal(a, 1);'])].join(''),
    files: {'AGENTS.md': '## Pull requests from agents\n- Tests: required\n', '.github/VOUCHED.td': 'newbie\n'}});
  const r = await go(gh, {extraEnv: {GITBILLS_COMMENT: 'false'}});
  assert.equal(r.code, 0, r.logs);
  assert.ok(!commented(gh), 'comment: false makes zero comment writes');
  assert.match(r.summary, new RegExp(`^${MARKER}\\n### GitBills PR Gate: \`ready\``));
  assert.match(r.summary, new RegExp(`\\*\\*Commit\\*\\* \`${HEAD.slice(0, 12)}\` \\| \\*\\*14-Rule Security\\*\\* \`A\` \\(risk 0/100\\) \\| \\*\\*Layer 1 Diff Check\\*\\* \`0/100\` \\| \\*\\*AGENTS\\.md\\*\\* \`met\` \\| \\*\\*VOUCHED\\.td\\*\\* \`vouched\` \\(\`\\.github/VOUCHED\\.td\`\\)`));
  assert.ok(r.summary.includes('[Open PR Receipt on GitBills](https://gitbills.com/octo/repo/pull/7)'));
  assert.ok(r.summary.includes('[Triage octo/repo Open PR Queue](https://gitbills.com/octo/repo)'));
  assert.ok(r.summary.includes('`gh extension install fitzss/gh-bills`'));
});

test('hostile filenames in signals are confined inside code spans with backticks and pipes neutralized', async () => {
  const evilPath = 'src/`[pwn](https://evil.invalid)`|<img onerror=1>.js';
  const gh = fakeGithub({diff: fileDiff(evilPath, ['const v = eval(input);'])});
  const r = await go(gh, {extraEnv: {GITBILLS_COMMENT: 'false'}});
  assert.equal(r.code, 1);
  assert.ok(r.summary.includes("`src/'[pwn](https://evil.invalid)'/<img onerror=1>.js` line 1"));
  assert.ok(!r.summary.includes('`|'), 'a pipe inside a filename cannot split the Markdown table');
});

test('GITHUB_STEP_SUMMARY and GITHUB_OUTPUT refuse symlinks, junctions and non-regular files via lstatSync', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-action-link-'));
  const target = path.join(dir, 'victim.txt');
  fs.writeFileSync(target, 'untouched\n');
  const linkSummary = path.join(dir, 'summary-link.md');
  let madeFileSymlink = false;
  try { fs.symlinkSync(target, linkSummary); madeFileSymlink = true; } catch { /* unprivileged Windows */ }
  if (madeFileSymlink) {
    const gh = fakeGithub({diff: CLEAN});
    await assert.rejects(go(gh, {extraEnv: {GITHUB_STEP_SUMMARY: linkSummary}}), e => e.code === 'symlink_refused');
    assert.equal(gh.calls.length, 0, 'fails closed before any API call');
    assert.equal(fs.readFileSync(target, 'utf8'), 'untouched\n');
  }
  const subDir = path.join(dir, 'sub');
  fs.mkdirSync(subDir);
  const ghDir = fakeGithub({diff: CLEAN});
  await assert.rejects(go(ghDir, {extraEnv: {GITHUB_STEP_SUMMARY: subDir}}), e => e.code === 'symlink_refused');
  assert.equal(ghDir.calls.length, 0);
  if (process.platform === 'win32') {
    const junc = path.join(dir, 'summary-junc');
    fs.symlinkSync(subDir, junc, 'junction');
    const ghJunc = fakeGithub({diff: CLEAN});
    await assert.rejects(go(ghJunc, {extraEnv: {GITHUB_STEP_SUMMARY: junc}}), e => e.code === 'symlink_refused');
    assert.equal(ghJunc.calls.length, 0);
  }
});

test('an existing sticky comment from the bot is updated in place', async () => {
  const gh = fakeGithub({diff: CLEAN,
    comments: [{id: 41, user: {login: 'someone', type: 'User'}, body: `${MARKER} fake`}, {id: 42, user: {login: 'github-actions[bot]', type: 'Bot'}, body: `${MARKER}\nold`}]});
  await go(gh);
  assert.ok(gh.calls.some(c => c.method === 'PATCH' && c.path === '/repos/octo/repo/issues/comments/42'));
  assert.ok(!gh.calls.some(c => c.method === 'POST' && c.path.endsWith('/comments')));
});

test('VOUCHED.td from the base branch: a denounced author is blocked, a vouched one passes', async () => {
  const denied = await go(fakeGithub({diff: CLEAN, files: {'.github/VOUCHED.td': 'alice\n-newbie\n'}}));
  assert.equal(denied.code, 1);
  assert.match(denied.output, /^verdict=blocked_policy$/m);
  assert.match(denied.output, /^standing=denounced$/m);
  const vouched = await go(fakeGithub({diff: CLEAN, files: {'VOUCHED.td': 'newbie\n'}}));
  assert.equal(vouched.code, 0);
  assert.match(vouched.output, /^standing=vouched$/m);
});

test('bots are not exempt: an unlisted bot needs a vouch under require-vouch, a listed one passes, [bot] entries denounce', async () => {
  const env = {extraEnv: {GITBILLS_REQUIRE_VOUCH: 'true'}};
  const unlisted = await go(fakeGithub({diff: CLEAN, author: 'helper[bot]', assoc: 'NONE'}), env);
  assert.equal(unlisted.code, 1);
  assert.match(unlisted.output, /^standing=bot$/m);
  assert.match(unlisted.summary, /bot accounts VOUCHED\.td does not list/);
  const listedBot = await go(fakeGithub({diff: CLEAN, author: 'dependabot[bot]', assoc: 'NONE', files: {'VOUCHED.td': 'dependabot[bot]\n'}}), env);
  assert.equal(listedBot.code, 0, listedBot.logs);
  assert.match(listedBot.output, /^standing=vouched$/m);
  const evil = await go(fakeGithub({diff: CLEAN, author: 'evil[bot]', assoc: 'NONE', files: {'VOUCHED.td': '-evil[bot]\n'}}));
  assert.match(evil.output, /^standing=denounced$/m);
  assert.equal(evil.code, 1);
});

test('maintainer vouches count only for the current head commit, and only from someone GitHub lets write', async () => {
  const stale = [{id: 1, user: {login: 'boss', type: 'User'}, author_association: 'OWNER', body: `/gitbills vouch ${OLD}`}];
  const fresh = [{id: 2, user: {login: 'boss', type: 'User'}, author_association: 'MEMBER', body: `/gitbills vouch ${HEAD}`}];
  const self = [{id: 3, user: {login: 'newbie', type: 'User'}, author_association: 'OWNER', body: `/gitbills vouch ${HEAD}`}];
  const env = {extraEnv: {GITBILLS_REQUIRE_VOUCH: 'true'}};
  const a = await go(fakeGithub({diff: CLEAN, comments: stale}), env);
  assert.equal(a.code, 1);
  assert.match(a.output, /^verdict=blocked_policy$/m);
  const b = await go(fakeGithub({diff: CLEAN, comments: fresh, perms: {boss: 'maintain'}}), env);
  assert.equal(b.code, 0, b.logs);
  assert.match(b.output, /^standing=vouched_commit$/m);
  assert.match(b.summary, /Vouched for this commit by `boss`/);
  const readOnly = await go(fakeGithub({diff: CLEAN, comments: fresh, perms: {boss: 'read'}}), env);
  assert.equal(readOnly.code, 1, 'an org member or read-only collaborator cannot vouch');
  assert.match(readOnly.output, /^standing=newcomer$/m);
  const legacy = [{id: 5, user: {login: 'boss', type: 'User'}, author_association: 'OWNER', body: `/${LEGACY} vouch ${HEAD}`}];
  assert.match((await go(fakeGithub({diff: CLEAN, comments: legacy}), env)).output, /^standing=vouched_commit$/m, 'the older command name counts too');
  const c = await go(fakeGithub({diff: CLEAN, comments: self}), env);
  assert.match(c.output, /^standing=newcomer$/m, 'nobody vouches for their own pull request');
  const scouts = [{id: 4, user: {login: 'scout1', type: 'User'}, author_association: 'NONE', body: `/gitbills vouch ${HEAD} --scout`}];
  const d = await go(fakeGithub({diff: CLEAN, comments: scouts, files: {'.github/VOUCHED.td': 'scout1\n'}}), env);
  assert.match(d.output, /^standing=scout_vouched$/m);
  assert.match(d.summary, /Scout co-signs for this commit: `scout1`/);
  const member = await go(fakeGithub({diff: CLEAN, assoc: 'MEMBER', perms: {newbie: 'triage'}}), env);
  assert.match(member.output, /^standing=newcomer$/m, 'a MEMBER author without write access is no maintainer');
});

test('AGENTS.md comes from the base branch, so a pull request cannot relax its own policy, and editing it is flagged', async () => {
  const diff = [fileDiff('AGENTS.md', ['## Pull requests from agents', '- Tests: optional']), CLEAN].join('');
  const r = await go(fakeGithub({diff, files: {'AGENTS.md': '## Pull requests from agents\n- Tests: required\n- Vouch: required\n'}}));
  assert.equal(r.code, 1);
  assert.match(r.output, /^verdict=blocked_policy$/m);
  assert.match(r.summary, /tests_required/);
  assert.match(r.summary, /policy_file_modified/);
});

test('the gitbills.com AGENTS.md block is enforced: snake_case keys, its tests, issue link and disclosure rules', async () => {
  const site = {'AGENTS.md': ['## Pull requests from agents', '- agents: allowed_with_preflight', '- max_open_prs_per_author: 2',
    '- max_diff_lines: 800', '- require_linked_issue: true', '- require_disclosure: true', '- require_tests_for_code: true',
    '- commercial_vendor_prs: require_vouch', '- scout_vouches: allow', ''].join('\n')};
  const withTest = [CLEAN, fileDiff('test/a.test.js', ['assert.equal(a, 1);'])].join('');
  const met = await go(fakeGithub({diff: withTest, files: site, body: 'Closes #3. Written with an AI agent.'}));
  assert.equal(met.code, 0, met.logs);
  assert.match(met.output, /^verdict=ready$/m);
  const unmet = await go(fakeGithub({diff: CLEAN, files: site, body: 'Adds a thing.'}));
  assert.equal(unmet.code, 1);
  assert.match(unmet.output, /^verdict=blocked_policy$/m);
  for (const rule of ['tests_required', 'issue_link_missing', 'ai_disclosure_missing']) assert.ok(unmet.summary.includes(rule), rule);
});

test('agents: maintainers_only holds all but maintainers, VOUCHED.td logins and vouched commits; vouch_required asks for a vouch', async () => {
  const only = {'AGENTS.md': '## Pull requests from agents\nagents: maintainers_only\n'};
  const newcomer = await go(fakeGithub({diff: CLEAN, files: only}));
  assert.equal(newcomer.code, 1);
  assert.match(newcomer.output, /^verdict=blocked_policy$/m);
  assert.match(newcomer.summary, /agents_maintainers_only/);
  const owner = await go(fakeGithub({diff: CLEAN, files: only, author: 'boss', assoc: 'OWNER'}));
  assert.equal(owner.code, 0, owner.logs);
  assert.match(owner.output, /^verdict=ready$/m);
  assert.match(owner.output, /^standing=maintainer$/m);
  assert.ok(!owner.summary.includes('agents_maintainers_only'));
  const fresh = [{id: 2, user: {login: 'boss', type: 'User'}, author_association: 'OWNER', body: `/gitbills vouch ${HEAD}`}];
  const vouched = await go(fakeGithub({diff: CLEAN, files: only, comments: fresh}));
  assert.equal(vouched.code, 0, vouched.logs);
  assert.match(vouched.output, /^standing=vouched_commit$/m);
  assert.equal((await go(fakeGithub({diff: CLEAN, files: {...only, 'VOUCHED.td': 'newbie\n'}}))).code, 0, 'a VOUCHED.td login');
  const scouts = [{id: 4, user: {login: 'scout1', type: 'User'}, author_association: 'NONE', body: `/gitbills vouch ${HEAD} --scout`}];
  const scouted = await go(fakeGithub({diff: CLEAN, files: {...only, '.github/VOUCHED.td': 'scout1\n'}, comments: scouts}));
  assert.match(scouted.output, /^standing=scout_vouched$/m);
  assert.equal(scouted.code, 1, 'a Scout co-sign is no maintainer vouch');
  const ownerTests = await go(fakeGithub({diff: CLEAN, author: 'boss', assoc: 'OWNER',
    files: {'AGENTS.md': '## Pull requests from agents\nagents: maintainers_only\nrequire_tests_for_code: true\n'}}));
  assert.equal(ownerTests.code, 1, 'a maintainer still meets the other rules');
  assert.match(ownerTests.summary, /tests_required/);
  assert.ok(!ownerTests.summary.includes('agents_maintainers_only'));
  const vouchRequired = await go(fakeGithub({diff: CLEAN, files: {'AGENTS.md': '## Pull requests from agents\n- agents: vouch_required\n'}}));
  assert.equal(vouchRequired.code, 1);
  assert.match(vouchRequired.summary, /requires a maintainer vouch for first-time contributors/);
  // The file list a diff too large to read leaves is checked with the same exemption.
  const big = {diff: '', diffStatus: 406, changedFiles: 2, files: only, listed: [{filename: 'src/a.js', status: 'added'}]};
  const review = {extraEnv: {GITBILLS_ON_TOO_LARGE: 'review'}};
  const bigNewcomer = await go(fakeGithub(big), review);
  assert.equal(bigNewcomer.code, 1);
  assert.match(bigNewcomer.summary, /agents_maintainers_only/);
  const bigOwner = await go(fakeGithub({...big, author: 'boss', assoc: 'OWNER'}), review);
  assert.equal(bigOwner.code, 0, bigOwner.logs);
  assert.match(bigOwner.output, /^verdict=review_recommended$/m);
});

test('scout_vouches: disabled (maintainers_only) leaves a Scout co-sign uncounted: only a maintainer vouch lifts a vouch rule', async () => {
  const scouts = [{id: 4, user: {login: 'scout1', type: 'User'}, author_association: 'NONE', body: `/gitbills vouch ${HEAD} --scout`}];
  const boss = {id: 2, user: {login: 'boss', type: 'User'}, author_association: 'OWNER', body: `/gitbills vouch ${HEAD}`};
  const files = (...lines) => ({'AGENTS.md': [...lines, ''].join('\n'), '.github/VOUCHED.td': 'scout1\n'});
  const waiting = /AGENTS\.md disables Scout co-signs \(`scout_vouches`\): waiting for a maintainer vouch\./;
  // Either dialect's words, under gitbills.com's other headings.
  for (const policy of [files('## GitBills', 'agents: vouch_required', 'scout_vouches: disabled'),
    files('### GitBills policy', '- Vouch: required', '- Scout vouches: maintainers_only'),
    files('## Agent pull requests', '- agents: vouched_only', '- **scout_vouches**: Disabled')]) {
    const r = await go(fakeGithub({diff: CLEAN, files: policy, comments: scouts}));
    assert.equal(r.code, 1, policy['AGENTS.md']);
    assert.match(r.output, /^verdict=blocked_policy$/m);
    assert.match(r.output, /^standing=scout_vouched$/m, 'the standing output still reports the co-sign');
    assert.match(r.summary, /requires a maintainer vouch for first-time contributors/);
    assert.match(r.summary, waiting);
    assert.ok(r.summary.includes(`can fast-track it by commenting \`/gitbills vouch ${HEAD}\``), 'the maintainer gets the command');
    assert.match(r.summary, /Scout co-signs for this commit: `scout1`/);
  }
  const input = await go(fakeGithub({diff: CLEAN, files: files('## Pull requests from agents', 'scout_vouches: disabled'), comments: scouts}),
    {extraEnv: {GITBILLS_REQUIRE_VOUCH: 'true'}});
  assert.equal(input.code, 1, 'the require-vouch input is a vouch rule too');
  assert.match(input.summary, waiting);
  const disabled = files('## GitBills', 'agents: vouch_required', 'scout_vouches: disabled');
  const maintainer = await go(fakeGithub({diff: CLEAN, files: disabled, comments: [...scouts, boss]}));
  assert.equal(maintainer.code, 0, maintainer.logs);
  assert.match(maintainer.output, /^standing=vouched_commit$/m);
  assert.ok(!maintainer.summary.includes('disables Scout co-signs'));
  // allow (gitbills.com's default, and so no line at all) lets the co-sign count.
  for (const policy of [files('## GitBills', 'agents: vouch_required', 'scout_vouches: allow'), files('## GitBills', 'agents: vouch_required')]) {
    const r = await go(fakeGithub({diff: CLEAN, files: policy, comments: scouts}));
    assert.equal(r.code, 0, r.logs);
    assert.match(r.output, /^standing=scout_vouched$/m);
    assert.ok(!r.summary.includes('disables Scout co-signs') && !r.summary.includes('Not vouched for yet'));
  }
  // Without the co-sign a returning contributor meets the vouch rule, so the co-sign that does not count cannot hold them.
  const returning = await go(fakeGithub({diff: CLEAN, files: disabled, comments: scouts, assoc: 'CONTRIBUTOR'}));
  assert.equal(returning.code, 0, returning.logs);
  assert.match(returning.output, /^standing=scout_vouched$/m);
  assert.match(returning.summary, /AGENTS\.md disables Scout co-signs \(`scout_vouches`\), so they do not count\./);
  const bot = await go(fakeGithub({diff: CLEAN, files: disabled, comments: scouts, author: 'helper[bot]', assoc: 'NONE'}));
  assert.equal(bot.code, 1);
  assert.match(bot.summary, /bot accounts VOUCHED\.td does not list/);
  assert.match(bot.summary, waiting);
  const noRule = await go(fakeGithub({diff: CLEAN, files: files('### GitBills', 'scout_vouches: disabled'), comments: scouts}));
  assert.equal(noRule.code, 0, 'no vouch rule, nothing to wait for');
  assert.match(noRule.output, /^verdict=ready$/m);
  assert.match(noRule.summary, /so they do not count/);
  assert.match(noRule.summary, /Not vouched for yet/);
});

test('a base AGENTS.md or VOUCHED.td too large to read fails the run instead of being skipped', async () => {
  const big = `## Pull requests from agents\n- Tests: required\n${'x'.repeat(300_000)}\n`;
  await assert.rejects(go(fakeGithub({diff: CLEAN, files: {'AGENTS.md': big}})), e => e.code === 'base_file_too_large');
  await assert.rejects(go(fakeGithub({diff: CLEAN, files: {'VOUCHED.td': {type: 'file', encoding: 'none', content: ''}}})),
    e => e.code === 'base_file_too_large' && /VOUCHED\.td/.test(e.message));
});

test('issue_comment: only a vouch that could count starts a run, and a stranger costs no API call', async () => {
  const ic = (comment, extra = {}) => ({event: {issue: {number: 7, pull_request: {}}, comment}, extraEnv: {GITHUB_EVENT_NAME: 'issue_comment', ...extra}});
  const gh = fakeGithub({diff: CLEAN});
  const onIssue = await go(gh, {event: {issue: {number: 7}, comment: {body: `/gitbills vouch ${HEAD}`}}, extraEnv: {GITHUB_EVENT_NAME: 'issue_comment'}});
  assert.equal(onIssue.code, 0);
  assert.match(onIssue.logs, /not a pull request/);
  assert.match((await go(gh, ic({body: 'thanks!', user: {login: 'x'}}))).logs, /not a \/gitbills vouch comment/);
  const stranger = await go(gh, ic({body: `/gitbills vouch ${HEAD}`, user: {login: 'rando', type: 'User'}, author_association: 'NONE'}));
  assert.match(stranger.logs, /only a maintainer's vouch/);
  const bot = await go(gh, ic({body: `/gitbills vouch ${HEAD}`, user: {login: 'x[bot]', type: 'Bot'}, author_association: 'OWNER'}));
  assert.match(bot.logs, /only a maintainer's vouch/);
  assert.equal(gh.calls.length, 0, 'no API call for any of these');
  const wrong = fakeGithub({diff: CLEAN});
  const w = await go(wrong, ic({body: `/gitbills vouch ${OLD}`, user: {login: 'boss', type: 'User'}, author_association: 'OWNER'}));
  assert.match(w.logs, /but the head is c0ffee00c0ff; nothing to do/);
  assert.equal(wrong.calls.length, 1, 'one call: the pull request');
  const scout = fakeGithub({diff: CLEAN});
  assert.match((await go(scout, ic({body: `/gitbills vouch ${HEAD} --scout`, user: {login: 'scouty', type: 'User'}, author_association: 'NONE'}))).logs,
    /not listed in VOUCHED\.td/);
  const ok = fakeGithub({diff: CLEAN});
  const vouch = await go(ok, ic({body: `/${LEGACY} vouch ${HEAD}`, user: {login: 'boss', type: 'User'}, author_association: 'OWNER'}));
  assert.equal(vouch.code, 0, vouch.logs);
  assert.match(vouch.output, /^verdict=ready$/m);
  assert.ok(ok.calls.some(c => c.path === `/repos/octo/repo/statuses/${HEAD}`), 'the re-check sets the commit status on the head');
});

test('a diff too large to read fails closed; on-too-large: review still applies the caps and protected paths from the file list', async () => {
  const pol = {'AGENTS.md': '## Pull requests from agents\n- Max files changed: 25\n- Protected paths: .github/workflows/\n'};
  const big = fakeGithub({diff: '', diffStatus: 406, changedFiles: 400, additions: 90_000, files: pol, listed: [{filename: 'src/a.js', status: 'added'}]});
  const r = await go(big);
  assert.equal(r.code, 1, 'blocked by default');
  assert.match(r.output, /^verdict=blocked_policy$/m);
  assert.match(r.output, /^risk-grade=\?$/m);
  assert.match(r.summary, /too large to read in full/);
  assert.match(r.summary, /max_files_changed_exceeded/);
  assert.ok(big.calls.some(c => c.path.startsWith('/repos/octo/repo/pulls/7/files?per_page=100&page=1')));
  const review = {extraEnv: {GITBILLS_ON_TOO_LARGE: 'review'}};
  const small = await go(fakeGithub({diff: '', diffStatus: 422, changedFiles: 3, listed: [{filename: 'src/a.js', status: 'added'}]}), review);
  assert.equal(small.code, 0);
  assert.match(small.output, /^verdict=review_recommended$/m);
  const touched = await go(fakeGithub({diff: '', diffStatus: 406, changedFiles: 2, files: pol,
    listed: [{filename: 'src/a.js', status: 'added'}, {filename: '.github/workflows/ci.yml', status: 'renamed', previous_filename: 'ci.yml'}]}), review);
  assert.equal(touched.code, 1);
  assert.match(touched.summary, /protected_path_touched/);
  assert.equal((await go(fakeGithub({diff: '', diffStatus: 406}), {extraEnv: {GITBILLS_FAIL_ON: 'never'}})).code, 0);
  await assert.rejects(go(fakeGithub({diff: ''}), {extraEnv: {GITBILLS_ON_TOO_LARGE: 'ignore'}}), /on-too-large/);
  await assert.rejects(go(fakeGithub({diff: ''}), {extraEnv: {GITBILLS_FAIL_ON: 'sometimes'}}), /fail-on/);
  await assert.rejects(go(fakeGithub({diff: ''}), {extraEnv: {GITBILLS_POLICY_FILE: '../etc/passwd'}}), /repository-relative/);
});

test('a diff cut short, over 1 MiB, or swollen past it by bad bytes is "too large", never a throw or a pass', async () => {
  const cut = await go(fakeGithub({diff: CLEAN, changedFiles: 301}));
  assert.equal(cut.code, 1);
  assert.match(cut.summary, /too large to read in full/);
  const huge = await go(fakeGithub({diff: fileDiff('src/a.js', ['x'.repeat(1_100_000)])}));
  assert.equal(huge.code, 1);
  assert.match(huge.summary, /too large to read in full/);
  // 400 KB of Latin-1 bytes decode to U+FFFD (3 bytes each): the text passes the byte cap on the wire but not after.
  const latin = Buffer.concat([Buffer.from(['diff --git a/l.txt b/l.txt', 'new file mode 100644', '--- /dev/null', '+++ b/l.txt', '@@ -0,0 +1 @@', '+'].join('\n')),
    Buffer.alloc(400_000, 0xe9), Buffer.from('\n')]);
  const gh = fakeGithub({diff: ''});
  const inner = gh.fetch;
  gh.fetch = async (url, opts) => (String(url).includes('/compare/') ? new Response(latin, {status: 200}) : inner(url, opts));
  const r = await go(gh);
  assert.match(r.summary, /too large to read in full/);
});

test('the pull request moving during the run fails it without a comment; the event head is the commit read', async () => {
  const moved = fakeGithub({diff: CLEAN, heads: [HEAD, NEWER]});
  const r = await go(moved);
  assert.equal(r.code, 1);
  assert.match(r.logs, /moved from c0ffee.* to feed0000/);
  assert.match(r.summary, /this report is stale/);
  assert.ok(!commented(moved), 'no sticky comment for a stale commit');
  const queued = fakeGithub({diff: CLEAN, heads: [NEWER, NEWER]});
  const q = await go(queued, {event: {pull_request: {number: 7, head: {sha: HEAD}}}});
  assert.ok(queued.calls.some(c => c.path === `/repos/octo/repo/compare/${BASE}...${HEAD}`), 'the diff of the commit the event names');
  assert.equal(q.code, 1);
  assert.match(q.output, new RegExp(`^head-sha=${HEAD}$`, 'm'));
});

test('untrusted text that would make the engine throw is cleaned first (surrogates at the cut, lone surrogates)', async () => {
  const emoji = String.fromCodePoint(0x1f600);
  assert.equal(cleanText(`${'a'.repeat(65_535)}${emoji}`, 65_536).length, 65_535);
  assert.equal(cleanText(`x${String.fromCharCode(0xd800)}y`, 10), `x${String.fromCharCode(0xfffd)}y`);
  const r = await go(fakeGithub({diff: CLEAN, body: `${'a'.repeat(65_535)}${emoji}`, title: `t${String.fromCharCode(0xdc00)}`}));
  assert.equal(r.code, 0, r.logs);
});

test('action.yml runs the gate as a composite step with inputs passed through env, never interpolated into the script', () => {
  const yml = fs.readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
  assert.match(yml, /^name: "GitBills PR Gate"$/m);
  assert.match(yml, /using: "composite"/);
  assert.match(yml, /run: node "\$\{\{ github\.action_path \}\}\/bin\/gitbills-action\.js"/);
  const runLine = yml.split('\n').find(l => l.includes('run: node'));
  assert.ok(!runLine.includes('inputs.'), 'inputs never reach the shell line');
  for (const input of ['github-token', 'comment', 'fail-on', 'policy-file', 'vouch-file', 'require-vouch', 'on-too-large', 'pr-number']) {
    assert.match(yml, new RegExp(`^  ${input}:$`, 'm'), input);
  }
  assert.match(yml, /GITBILLS_ON_TOO_LARGE: \$\{\{ inputs\.on-too-large \}\}/);
});

test('bin/gitbills-action.js runs the gate as a process against an API server and fails a blocked pull request', async () => {
  const {spawn} = await import('node:child_process');
  const http = await import('node:http');
  const diff = fileDiff('src/a.js', ['const v = eval(input);']);
  const server = http.createServer((req, res) => {
    const json = (status, body) => { res.writeHead(status, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    if (req.url === `/repos/octo/repo/compare/${BASE}...${HEAD}`) { res.writeHead(200); res.end(diff); return; }
    if (req.url === '/repos/octo/repo/pulls/7') {
      json(200, {number: 7, title: 't', body: '', user: {login: 'newbie', type: 'User'}, author_association: 'NONE', head: {sha: HEAD},
        base: {ref: 'main', sha: BASE}, changed_files: 1});
      return;
    }
    if (req.url.startsWith('/repos/octo/repo/issues/7/comments')) { json(req.method === 'POST' ? 201 : 200, req.method === 'POST' ? {id: 1} : []); return; }
    json(404, {});
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const {env} = setup();
    env.GITHUB_API_URL = `http://127.0.0.1:${server.address().port}`;
    const entry = fileURLToPath(new URL('../bin/gitbills-action.js', import.meta.url));
    const child = spawn(process.execPath, [entry], {env: {...process.env, ...env}});
    let out = '';
    child.stdout.on('data', d => { out += d; });
    const code = await new Promise(resolve => child.on('close', resolve));
    assert.equal(code, 1, out);
    assert.match(out, /GitBills PR Gate: blocked_security/);
    assert.match(out, /::error file=src\/a\.js,line=1/);
  } finally {
    server.close();
  }
});
