import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {runAction, MARKER} from '../action/gate.js';

const HEAD = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00';
const OLD = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
const b64 = s => Buffer.from(s).toString('base64');
const fileDiff = (p, lines) => [`diff --git a/${p} b/${p}`, 'new file mode 100644', '--- /dev/null', `+++ b/${p}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n');

function fakeGithub({diff, author = 'newbie', assoc = 'FIRST_TIME_CONTRIBUTOR', files = {}, comments = [], post = 201, diffStatus = 200}) {
  const calls = [];
  const fetch = async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push({method, path: `${u.pathname}${u.search}`, body: opts.body ?? null, auth: opts.headers?.authorization ?? null});
    const json = (status, body) => new Response(JSON.stringify(body), {status, headers: {'content-type': 'application/json'}});
    if (u.pathname === '/repos/octo/repo/pulls/7') {
      if (opts.headers.accept === 'application/vnd.github.v3.diff') return new Response(diffStatus === 200 ? diff : '{}', {status: diffStatus});
      return json(200, {number: 7, title: 'feat: add thing', body: 'Closes #3', user: {login: author, type: author.endsWith('[bot]') ? 'Bot' : 'User'},
        author_association: assoc, head: {sha: HEAD}, base: {ref: 'main'}});
    }
    const content = /^\/repos\/octo\/repo\/contents\/(.+)$/.exec(u.pathname);
    if (content) {
      assert.equal(u.searchParams.get('ref'), 'main', 'files come from the base branch');
      const name = decodeURIComponent(content[1]);
      return Object.hasOwn(files, name) ? json(200, {type: 'file', encoding: 'base64', content: b64(files[name])}) : json(404, {});
    }
    if (u.pathname === '/repos/octo/repo/issues/7/comments' && method === 'GET') return json(200, comments);
    if (u.pathname === '/repos/octo/repo/issues/7/comments' && method === 'POST') return json(post, {id: 1});
    if (/^\/repos\/octo\/repo\/issues\/comments\/\d+$/.test(u.pathname) && method === 'PATCH') return json(200, {id: 2});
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

test('a clean newcomer pull request passes, asks for a commit-pinned vouch and writes a sticky comment', async () => {
  const gh = fakeGithub({diff: fileDiff('src/a.js', ['export const a = 1;'])});
  const r = await go(gh);
  assert.equal(r.code, 0, r.logs);
  assert.match(r.output, /^verdict=ready$/m);
  assert.match(r.output, /^standing=newcomer$/m);
  assert.match(r.output, new RegExp(`^head-sha=${HEAD}$`, 'm'));
  assert.match(r.summary, new RegExp(`/gitbills vouch ${HEAD}`));
  assert.ok(r.summary.startsWith(MARKER));
  const post = gh.calls.find(c => c.method === 'POST');
  assert.ok(post && JSON.parse(post.body).body.startsWith(MARKER));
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
});

test('a read-only token (fork pull_request) still passes: the summary carries the report', async () => {
  const gh = fakeGithub({diff: fileDiff('src/a.js', ['export const a = 1;']), post: 403});
  const r = await go(gh);
  assert.equal(r.code, 0);
  assert.match(r.logs, /Sticky comment not written \(HTTP 403\)/);
});

test('an existing sticky comment from the bot is updated in place', async () => {
  const gh = fakeGithub({diff: fileDiff('src/a.js', ['export const a = 1;']),
    comments: [{id: 41, user: {login: 'someone', type: 'User'}, body: `${MARKER} fake`}, {id: 42, user: {login: 'github-actions[bot]', type: 'Bot'}, body: `${MARKER}\nold`}]});
  await go(gh);
  assert.ok(gh.calls.some(c => c.method === 'PATCH' && c.path === '/repos/octo/repo/issues/comments/42'));
  assert.ok(!gh.calls.some(c => c.method === 'POST'));
});

test('VOUCHED.td from the base branch: a denounced author is blocked, a vouched one passes', async () => {
  const diff = fileDiff('src/a.js', ['export const a = 1;']);
  const denied = await go(fakeGithub({diff, files: {'.github/VOUCHED.td': 'alice\n-newbie\n'}}));
  assert.equal(denied.code, 1);
  assert.match(denied.output, /^verdict=blocked_policy$/m);
  assert.match(denied.output, /^standing=denounced$/m);
  const vouched = await go(fakeGithub({diff, files: {'VOUCHED.td': 'newbie\n'}}));
  assert.equal(vouched.code, 0);
  assert.match(vouched.output, /^standing=vouched$/m);
});

test('maintainer vouches count only for the current head commit; require-vouch blocks newcomers without one', async () => {
  const diff = fileDiff('src/a.js', ['export const a = 1;']);
  const stale = [{id: 1, user: {login: 'boss', type: 'User'}, author_association: 'OWNER', body: `/gitbills vouch ${OLD}`}];
  const fresh = [{id: 2, user: {login: 'boss', type: 'User'}, author_association: 'MEMBER', body: `/gitbills vouch ${HEAD}`}];
  const self = [{id: 3, user: {login: 'newbie', type: 'User'}, author_association: 'OWNER', body: `/gitbills vouch ${HEAD}`}];
  const env = {extraEnv: {GITBILLS_REQUIRE_VOUCH: 'true'}};
  const a = await go(fakeGithub({diff, comments: stale}), env);
  assert.equal(a.code, 1);
  assert.match(a.output, /^verdict=blocked_policy$/m);
  const b = await go(fakeGithub({diff, comments: fresh}), env);
  assert.equal(b.code, 0, b.logs);
  assert.match(b.output, /^standing=vouched_commit$/m);
  assert.match(b.summary, /Vouched for this commit by `boss`/);
  const c = await go(fakeGithub({diff, comments: self}), env);
  assert.match(c.output, /^standing=newcomer$/m, 'nobody vouches for their own pull request');
  const scouts = [{id: 4, user: {login: 'scout1', type: 'User'}, author_association: 'NONE', body: `/gitbills vouch ${HEAD} --scout`}];
  const d = await go(fakeGithub({diff, comments: scouts, files: {'.github/VOUCHED.td': 'scout1\n'}}), env);
  assert.match(d.output, /^standing=scout_vouched$/m);
  assert.match(d.summary, /Scout co-signs for this commit: `scout1`/);
});

test('AGENTS.md comes from the base branch, so a pull request cannot relax its own policy', async () => {
  const diff = [fileDiff('AGENTS.md', ['## Pull requests from agents', '- Tests: optional']), fileDiff('src/a.js', ['export const a = 1;'])].join('');
  const r = await go(fakeGithub({diff, files: {'AGENTS.md': '## Pull requests from agents\n- Tests: required\n- Vouch: required\n'}}));
  assert.equal(r.code, 1);
  assert.match(r.output, /^verdict=blocked_policy$/m);
  assert.match(r.summary, /tests_required/);
});

test('issue_comment events: only /gitbills vouch comments on pull requests re-run the gate', async () => {
  const gh = fakeGithub({diff: fileDiff('src/a.js', ['export const a = 1;'])});
  const onIssue = await go(gh, {event: {issue: {number: 7}, comment: {body: `/gitbills vouch ${HEAD}`}}, extraEnv: {GITHUB_EVENT_NAME: 'issue_comment'}});
  assert.equal(onIssue.code, 0);
  assert.match(onIssue.logs, /not a pull request/);
  const chatter = await go(gh, {event: {issue: {number: 7, pull_request: {}}, comment: {body: 'thanks!'}}, extraEnv: {GITHUB_EVENT_NAME: 'issue_comment'}});
  assert.match(chatter.logs, /not a \/gitbills vouch comment/);
  assert.equal(gh.calls.length, 0);
  const vouch = await go(gh, {event: {issue: {number: 7, pull_request: {}}, comment: {body: `/gitbills vouch ${HEAD}`}}, extraEnv: {GITHUB_EVENT_NAME: 'issue_comment'}});
  assert.equal(vouch.code, 0);
  assert.match(vouch.output, /^verdict=ready$/m);
});

test('fail-on: a too-large diff is review_recommended; review fails it, never passes everything', async () => {
  const big = fakeGithub({diff: '', diffStatus: 406});
  const r = await go(big);
  assert.equal(r.code, 0);
  assert.match(r.output, /^verdict=review_recommended$/m);
  assert.match(r.summary, /was not scanned: review it by hand/);
  assert.equal((await go(fakeGithub({diff: '', diffStatus: 406}), {extraEnv: {GITBILLS_FAIL_ON: 'review'}})).code, 1);
  assert.equal((await go(fakeGithub({diff: fileDiff('src/a.js', ['eval(x)'])}), {extraEnv: {GITBILLS_FAIL_ON: 'never'}})).code, 0);
  await assert.rejects(go(fakeGithub({diff: ''}), {extraEnv: {GITBILLS_FAIL_ON: 'sometimes'}}), /fail-on/);
  await assert.rejects(go(fakeGithub({diff: ''}), {extraEnv: {GITBILLS_POLICY_FILE: '../etc/passwd'}}), /repository-relative/);
});

test('action.yml runs the gate as a composite step with inputs passed through env, never interpolated into the script', () => {
  const yml = fs.readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
  assert.match(yml, /^name: "GitBills PR Gate"$/m);
  assert.match(yml, /using: "composite"/);
  assert.match(yml, /run: node "\$\{\{ github\.action_path \}\}\/bin\/gitbills-action\.js"/);
  const runLine = yml.split('\n').find(l => l.includes('run: node'));
  assert.ok(!runLine.includes('inputs.'), 'inputs never reach the shell line');
  for (const input of ['github-token', 'comment', 'fail-on', 'policy-file', 'vouch-file', 'require-vouch', 'pr-number']) {
    assert.match(yml, new RegExp(`^  ${input}:$`, 'm'), input);
  }
});

test('bin/gitbills-action.js runs the gate as a process against an API server and fails a blocked pull request', async () => {
  const {spawn} = await import('node:child_process');
  const http = await import('node:http');
  const diff = fileDiff('src/a.js', ['const v = eval(input);']);
  const server = http.createServer((req, res) => {
    const json = (status, body) => { res.writeHead(status, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    if (req.url === '/repos/octo/repo/pulls/7') {
      if (req.headers.accept === 'application/vnd.github.v3.diff') { res.writeHead(200); res.end(diff); return; }
      json(200, {number: 7, title: 't', body: '', user: {login: 'newbie', type: 'User'}, author_association: 'NONE', head: {sha: HEAD}, base: {ref: 'main'}});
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
