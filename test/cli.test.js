import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {main, findExecutable, POLICY_BLOCK} from '../src/index.js';

const SHA = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-'));
const fileDiff = (p, lines) => [`diff --git a/${p} b/${p}`, 'new file mode 100644', '--- /dev/null', `+++ b/${p}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n');

async function run(argv, {cwd = process.cwd(), env = {}, stdin = null, fetch = null, runImpl = null} = {}) {
  const out = [], err = [];
  const code = await main(argv, {
    out: s => out.push(s), err: s => err.push(s), cwd,
    env: {PATH: process.env.PATH ?? process.env.Path ?? '', SystemRoot: process.env.SystemRoot ?? '', ...env},
    readStdin: () => ({bytes: Buffer.from(stdin ?? '', 'utf8')}),
    fetch: fetch ?? (async () => { throw new Error('no network in tests'); }),
    run: runImpl ?? (() => ({ok: false, stdout: ''})),
  });
  return {code, out: out.join('\n'), err: err.join('\n')};
}
const jsonResponse = (status, body) => new Response(typeof body === 'string' ? body : JSON.stringify(body), {status, headers: {'content-type': 'application/json'}});
const canSymlink = (() => {
  const d = tmp();
  try { fs.writeFileSync(path.join(d, 't'), 'x'); fs.symlinkSync(path.join(d, 't'), path.join(d, 'l')); return true; } catch { return false; }
})();
const hasGit = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();

test('help, version and unknown commands', async () => {
  assert.equal((await run(['--version'])).out, '0.1.0');
  const help = await run([]);
  assert.equal(help.code, 0);
  for (const c of ['preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing']) assert.match(help.out, new RegExp(`gitbills ${c}`));
  const bad = await run(['frobnicate']);
  assert.equal(bad.code, 2);
  assert.match(bad.err, /unknown command/);
  for (const c of ['preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing']) assert.equal((await run([c, '--help'])).code, 0, c);
});

test('preflight --diff: ready exits 0, blocked exits 1, with terminal, JSON and Markdown views', async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'clean.diff'), fileDiff('README.md', ['Hello.']));
  fs.writeFileSync(path.join(dir, 'bad.diff'), fileDiff('src/x.js', ['const v = eval(input);']));
  const clean = await run(['preflight', '--diff', 'clean.diff', '--title', 'docs: hello', '--no-policy'], {cwd: dir});
  assert.equal(clean.code, 0, clean.err);
  assert.match(clean.out, /^GitBills preflight: ready \(gitbills-preflight\/1, [0-9.]+ ms, nothing sent\)/);
  assert.match(clean.out, /Diff: clean\.diff/);
  const bad = await run(['preflight', '--diff', 'bad.diff', '--json', '--no-policy'], {cwd: dir});
  assert.equal(bad.code, 1);
  const report = JSON.parse(bad.out);
  assert.equal(report.protocol, 'gitbills-preflight/1');
  assert.equal(report.verdict, 'blocked_security');
  assert.equal(report.exit_code, 1);
  const md = await run(['preflight', '--diff', 'clean.diff', '--markdown', '--repo', 'Octo/Repo', '--pr', '5', '--no-policy'], {cwd: dir});
  assert.equal(md.code, 0);
  assert.equal(md.out.split('\n').length, 2);
  assert.match(md.out, /\(https:\/\/gitbills\.com\/octo\/repo\/pull\/5\)$/);
});

test('preflight reads a diff and a body from standard input', async () => {
  const r = await run(['preflight', '--diff', '-', '--json', '--no-policy'], {stdin: fileDiff('src/a.js', ['export const a = 1;'])});
  assert.equal(r.code, 0);
  assert.equal(JSON.parse(r.out).files_changed, 1);
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'd.diff'), fileDiff('src/a.js', ['export const a = 1;']));
  const b = await run(['preflight', '--diff', 'd.diff', '--body-file', '-', '--json', '--no-policy'], {cwd: dir, stdin: 'Autonomous fix by x AI agent'});
  assert.equal(JSON.parse(b.out).verdict, 'blocked_slop');
});

test('preflight usage errors exit 2', async () => {
  const dir = tmp();
  for (const argv of [['--diff', 'a', '--base', 'main'], ['--pr', 'abc', '--diff', 'x'], ['--diff', 'missing.diff'],
    ['--bogus'], ['--json', '--markdown'], ['--diff'], ['--repo', 'not a repo', '--diff', 'x'], ['extra']]) {
    const r = await run(['preflight', ...argv], {cwd: dir});
    assert.equal(r.code, 2, argv.join(' '));
  }
});

test('the root AGENTS.md policy is enforced, and --no-policy skips it', async () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, '.git'));
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Agents\n\n## Pull requests from agents\n- Tests: required\n');
  fs.writeFileSync(path.join(dir, 'd.diff'), fileDiff('src/a.js', ['export const a = 1;']));
  fs.mkdirSync(path.join(dir, 'sub'));
  const r = await run(['preflight', '--diff', '../d.diff', '--json'], {cwd: path.join(dir, 'sub')});
  assert.equal(r.code, 1);
  const rep = JSON.parse(r.out);
  assert.equal(rep.verdict, 'blocked_policy');
  assert.deepEqual(rep.policy.violations, ['tests_required']);
  assert.equal(rep.policy.source, 'AGENTS.md');
  assert.equal((await run(['preflight', '--diff', 'd.diff', '--no-policy'], {cwd: dir})).code, 0);
});

test('symbolic links are never followed for --diff or AGENTS.md', {skip: !canSymlink && 'symlinks need privileges here'}, async () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, '.git'));
  fs.writeFileSync(path.join(dir, 'real.diff'), fileDiff('a.txt', ['x']));
  fs.symlinkSync(path.join(dir, 'real.diff'), path.join(dir, 'link.diff'));
  const r = await run(['preflight', '--diff', 'link.diff', '--no-policy'], {cwd: dir});
  assert.equal(r.code, 2);
  assert.match(r.err, /symbolic link/);
  fs.writeFileSync(path.join(dir, 'POLICY.md'), POLICY_BLOCK);
  fs.symlinkSync(path.join(dir, 'POLICY.md'), path.join(dir, 'AGENTS.md'));
  const p = await run(['preflight', '--diff', 'real.diff'], {cwd: dir});
  assert.equal(p.code, 2);
  assert.match(p.err, /AGENTS\.md: a symbolic link/);
  assert.equal((await run(['policy'], {cwd: dir})).code, 2);
});

test('junctions (Windows reparse points) are refused like symbolic links', {skip: process.platform !== 'win32' && 'Windows only'}, async () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, '.git'));
  fs.mkdirSync(path.join(dir, 'elsewhere'));
  fs.symlinkSync(path.join(dir, 'elsewhere'), path.join(dir, 'AGENTS.md'), 'junction');
  fs.symlinkSync(path.join(dir, 'elsewhere'), path.join(dir, 'd.diff'), 'junction');
  fs.writeFileSync(path.join(dir, 'real.diff'), fileDiff('a.txt', ['x']));
  const p = await run(['preflight', '--diff', 'real.diff'], {cwd: dir});
  assert.equal(p.code, 2);
  assert.match(p.err, /AGENTS\.md: a symbolic link or junction is not followed/);
  const d = await run(['preflight', '--diff', 'd.diff', '--no-policy'], {cwd: dir});
  assert.equal(d.code, 2);
  assert.match(d.err, /junction/);
});

test('policy --init prints the block; --init --write appends it once; policy reads it back', async () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, '.git'));
  const init = await run(['policy', '--init'], {cwd: dir});
  assert.equal(init.out, POLICY_BLOCK);
  assert.equal((await run(['policy'], {cwd: dir})).code, 1, 'no AGENTS.md yet');
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Agent notes\nUse tabs.\n');
  const w = await run(['policy', '--init', '--write'], {cwd: dir});
  assert.equal(w.code, 0, w.err);
  assert.equal(fs.readFileSync(path.join(dir, 'AGENTS.md'), 'utf8'), `# Agent notes\nUse tabs.\n\n${POLICY_BLOCK}\n`);
  const again = await run(['policy', '--init', '--write'], {cwd: dir});
  assert.equal(again.code, 1);
  assert.match(again.err, /already has/);
  const read = await run(['policy', '--json'], {cwd: dir});
  assert.equal(read.code, 0);
  assert.equal(JSON.parse(read.out).rules.max_files_changed, 25);
  const fresh = tmp();
  assert.equal((await run(['policy', '--init', '--write', fresh])).code, 0);
  assert.equal(fs.readFileSync(path.join(fresh, 'AGENTS.md'), 'utf8'), `${POLICY_BLOCK}\n`);
  assert.equal((await run(['policy', '--write'])).code, 2);
});

test('policy OWNER/REPO: gitbills.com first, then the default branch through the GitHub API', async () => {
  const calls = [];
  const fetch = async url => {
    calls.push(String(url));
    if (String(url).startsWith('https://gitbills.com/api/v1/policy/')) return jsonResponse(404, {error: 'not_found'});
    return jsonResponse(200, {type: 'file', encoding: 'base64', content: Buffer.from(POLICY_BLOCK).toString('base64')});
  };
  const r = await run(['policy', 'Octo/Repo'], {fetch, cwd: tmp()});
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /max_files_changed: 25/);
  assert.deepEqual(calls, ['https://gitbills.com/api/v1/policy/octo/repo', 'https://api.github.com/repos/octo/repo/contents/AGENTS.md']);
  const served = await run(['policy', 'octo/repo', '--json'], {cwd: tmp(), fetch: async () => jsonResponse(200, {agents_md: POLICY_BLOCK})});
  assert.equal(JSON.parse(served.out).source, 'https://gitbills.com/api/v1/policy/octo/repo');
});

test('git preflight in a real checkout: --base, the default working-tree diff, and hardened git', {skip: !hasGit && 'git is not installed'}, async () => {
  const dir = tmp();
  const git = (...args) => execFileSync('git', args, {cwd: dir, stdio: ['ignore', 'pipe', 'ignore']}).toString();
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  fs.writeFileSync(path.join(dir, 'README.md'), '# Demo\n');
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  git('checkout', '-q', '-b', 'feature');
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src', 'calc.js'), 'export const run = s => eval(s);\n');
  git('add', '.');
  git('commit', '-q', '-m', 'calc');
  const based = await run(['preflight', '--base', 'main', '--json', '--no-policy'], {cwd: dir});
  assert.equal(based.code, 1, based.err);
  assert.equal(JSON.parse(based.out).verdict, 'blocked_security');
  fs.appendFileSync(path.join(dir, 'README.md'), 'More.\n');
  const work = await run(['preflight', '--no-policy'], {cwd: dir});
  assert.match(work.out, /Diff: HEAD\.\.\.working tree/);
  assert.match(work.out, /1 file\(s\), \+1 -0/);
  for (const bad of ['-x', 'main..feature', 'nope-no-such-ref']) assert.equal((await run(['preflight', '--base', bad], {cwd: dir})).code, 2, bad);
  // A git planted in the checkout (or in node_modules/.bin) is never the one that runs.
  const planted = path.join(dir, 'tools');
  fs.mkdirSync(planted);
  const exe = process.platform === 'win32' ? 'git.exe' : 'git';
  fs.writeFileSync(path.join(planted, exe), '#!/bin/sh\nexit 0\n', {mode: 0o755});
  const nm = path.join(tmp(), 'node_modules', '.bin');
  fs.mkdirSync(nm, {recursive: true});
  fs.writeFileSync(path.join(nm, exe), '#!/bin/sh\nexit 0\n', {mode: 0o755});
  const realGit = findExecutable('git', process.env, []);
  assert.ok(realGit);
  const found = findExecutable('git', {PATH: [planted, nm, '.', path.dirname(realGit)].join(path.delimiter)}, [dir]);
  assert.equal(found, realGit);
});

test('vouch prints the command; --post checks the head and posts through gh on stdin', async () => {
  assert.equal((await run(['vouch', 'octo/repo#3', SHA])).out, `/gitbills vouch ${SHA}`);
  assert.equal((await run(['vouch', 'octo/repo#3', SHA, '--scout'])).out, `/gitbills vouch ${SHA} --scout`);
  assert.equal((await run(['vouch', 'octo/repo#3', SHA.slice(0, 7)])).code, 2);
  const bin = tmp();
  const ghName = process.platform === 'win32' ? 'gh.exe' : 'gh';
  fs.writeFileSync(path.join(bin, ghName), '#!/bin/sh\nexit 1\n', {mode: 0o755});
  const calls = [];
  const runImpl = head => (file, args, opts) => {
    calls.push({file, args, input: opts.input ?? null});
    return args[0] === 'api' ? {ok: true, stdout: `${head}\n`} : {ok: true, stdout: ''};
  };
  const stale = await run(['vouch', 'octo/repo#3', SHA, '--post'], {env: {PATH: bin}, cwd: tmp(), runImpl: runImpl('f'.repeat(40))});
  assert.equal(stale.code, 1);
  assert.match(stale.err, /not posted/);
  assert.equal(calls.length, 1);
  calls.length = 0;
  const ok = await run(['vouch', 'https://github.com/octo/repo/pull/3', SHA, '--post'], {env: {PATH: bin}, cwd: tmp(), runImpl: runImpl(SHA)});
  assert.equal(ok.code, 0, ok.err);
  assert.equal(calls[1].file, path.join(fs.realpathSync.native(bin), ghName));
  assert.deepEqual(calls[1].args, ['pr', 'comment', '3', '--repo', 'octo/repo', '--body-file', '-']);
  assert.equal(calls[1].input, `/gitbills vouch ${SHA}\n`);
  const noGh = await run(['vouch', 'octo/repo#3', SHA, '--post'], {env: {PATH: tmp()}, cwd: tmp()});
  assert.equal(noGh.code, 1);
  assert.equal(noGh.out, `/gitbills vouch ${SHA}`);
});

test('triage: server buckets become the four-bucket cockpit with commit-pinned vouch commands', async () => {
  const triage = {
    protocol: 'gitbills-triage/1', summary: {total_scanned: 5},
    buckets: {ready_for_review: [1], newcomers_awaiting_vouch: [2, 3], batch_triage_bursts_and_vendors: [4], attention_required: [5]},
    prs: [
      {pr_number: 1, title: 'feat: a', author: 'alice', bucket: 'ready_for_review', bucket_reasons: []},
      {pr_number: 2, title: 'fix: b', author: 'newbie', bucket: 'newcomers_awaiting_vouch', head_sha: SHA},
      {pr_number: 3, title: `docs: c${String.fromCharCode(0x202e)}`, author: 'newer', bucket: 'newcomers_awaiting_vouch'},
      {pr_number: 4, title: 'add provider', author: 'vendor', bucket: 'batch_triage_bursts_and_vendors', queue_flags: ['vendor_integration_listing']},
      {pr_number: 5, title: 'x', author: {login: 'mallory'}, bucket: 'attention_required', bucket_reasons: ['security_signal', 'slop']},
      {pr_number: 6, title: 'odd', bucket: 'constructor'},
    ],
    skipped_too_large: [{pr_number: 9}],
  };
  const calls = [];
  const fetch = async (url, opts) => {
    calls.push(`${opts?.method ?? 'GET'} ${url}`);
    if (String(url).endsWith('/pilot/v1/gate/triage-repo')) {
      assert.deepEqual(JSON.parse(opts.body), {repo: 'octo/repo', limit: 5});
      return jsonResponse(200, triage);
    }
    if (String(url).endsWith('/repos/octo/repo/pulls/3')) {
      assert.equal(opts.headers.authorization, 'Bearer t0k');
      return jsonResponse(200, {head: {sha: 'B'.repeat(40)}});
    }
    return jsonResponse(404, {});
  };
  const r = await run(['triage', 'octo/repo', '--limit', '5'], {fetch, env: {GITHUB_TOKEN: 't0k'}});
  assert.equal(r.code, 0, r.err);
  const order = ['Ready for review (1)', 'Needs vouch (2)', 'Batch / defer (1)', 'Attention required (1)'].map(s => r.out.indexOf(s));
  assert.ok(order.every((n, i) => n > 0 && (i === 0 || n > order[i - 1])), r.out);
  assert.match(r.out, new RegExp(`/gitbills vouch ${SHA}`));
  assert.match(r.out, new RegExp(`/gitbills vouch ${'b'.repeat(40)}`));
  assert.match(r.out, /\[U\+202E\]/);
  assert.match(r.out, /#5 x by @mallory \(security_signal, slop\)/);
  assert.match(r.out, /Too large to scan: #9/);
  assert.ok(!r.out.includes('odd'));
  const j = JSON.parse((await run(['triage', 'octo/repo', '--json', '--limit', '5'], {fetch, env: {GITHUB_TOKEN: 't0k'}})).out);
  assert.equal(j.protocol, 'gitbills-triage/1');
  assert.equal(j.buckets.needs_vouch[1].vouch_command, `/gitbills vouch ${'b'.repeat(40)}`);
  const md = await run(['triage', 'octo/repo', '--markdown', '--limit', '5'], {fetch, env: {GITHUB_TOKEN: 't0k'}});
  assert.match(md.out, /\| Needs vouch \(2\) \| \[#2\]\(https:\/\/github\.com\/octo\/repo\/pull\/2\), \[#3\]/);
  assert.equal((await run(['triage', 'octo/repo', '--limit', '50'])).code, 2);
  const limited = await run(['triage', 'octo/repo'], {fetch: async () => jsonResponse(429, {error: 'rate_limited'})});
  assert.equal(limited.code, 1);
  assert.match(limited.err, /rate limited/);
});

test('receipt and standing render checked fields only', async () => {
  const receipt = {verdict: 'awaiting_maintainer_vouch', verdict_label: 'Awaiting a maintainer vouch', state: 'open', merged: false,
    title: 'fix: thing', author: 'newbie', head_sha: SHA, security: {risk_grade: 'A', signal_count: 0}, layer1: {score: 0},
    standing: {label: 'First-time contributor'}, vouch_command: '/other vouch x', og_png_url: 'https://evil.example/x.png'};
  const fetch = async url => {
    if (String(url) === 'https://gitbills.com/octo/repo/pull/12?format=json') return jsonResponse(200, receipt);
    if (String(url) === 'https://gitbills.com/contributors/octo-cat?format=json') {
      return jsonResponse(200, {merge_receipts: [{repo: 'a/b', pr_number: 1}, {repo: 'bad repo', pr_number: 2}],
        scout: {cosigned: 30, merged: 24, faulted: 6}});
    }
    return jsonResponse(404, {});
  };
  const t = await run(['receipt', 'https://github.com/Octo/Repo/pull/12'], {fetch});
  assert.equal(t.code, 0, t.err);
  assert.match(t.out, new RegExp(`Vouch \\(maintainers, after reviewing this commit\\): /gitbills vouch ${SHA}`));
  assert.ok(!t.out.includes('/other vouch') && !t.out.includes('evil.example'));
  const md = await run(['receipt', 'octo/repo#12', '--markdown'], {fetch});
  assert.equal(md.out, [`**GitBills receipt:** [octo/repo#12](https://gitbills.com/octo/repo/pull/12) \`awaiting_maintainer_vouch\` at commit \`${SHA.slice(0, 12)}\`, security grade \`A\`, slop 0/100`,
    '[![GitBills receipt](https://gitbills.com/og/pr/octo/repo/12.svg)](https://gitbills.com/octo/repo/pull/12)'].join('\n'));
  assert.equal((await run(['receipt', 'octo/repo#13'], {fetch})).code, 1);
  const s = await run(['standing', '@octo-cat'], {fetch});
  assert.equal(s.code, 0, s.err);
  assert.match(s.out, /Verified merge receipts: 2 \(recent: a\/b#1\)/);
  assert.match(s.out, /30 co-signed, 24 merged, 6 faulted \(30 judged\)/);
  assert.match(s.out, /Circuit breaker: healthy \(20% faults; trips above 22% once 25 outcomes are judged\)/);
  assert.equal((await run(['standing', 'bad_login'])).code, 2);
  // An answer of another kind (the server's repository-page descriptor) is reported as not available, never as blanks.
  const page = async () => jsonResponse(200, {protocol: 'gitbills-triage/1', canonical_url: 'https://gitbills.com/contributors/x'});
  const na = await run(['standing', 'octo-cat'], {fetch: page});
  assert.equal(na.code, 1);
  assert.match(na.err, /has no contributor standing for @octo-cat yet/);
  assert.equal((await run(['receipt', 'octo/repo#1'], {fetch: page})).code, 1);
  assert.equal((await run(['triage', 'octo/repo'], {fetch: page})).code, 1);
});

test('GITBILLS_ORIGIN redirects the online commands only to a clean origin', async () => {
  const seen = [];
  const fetch = async url => { seen.push(String(url)); return jsonResponse(404, {}); };
  await run(['receipt', 'octo/repo#1'], {fetch, env: {GITBILLS_ORIGIN: 'http://127.0.0.1:9999'}});
  await run(['receipt', 'octo/repo#1'], {fetch, env: {GITBILLS_ORIGIN: 'http://evil.example'}});
  assert.deepEqual(seen, ['http://127.0.0.1:9999/octo/repo/pull/1?format=json', 'https://gitbills.com/octo/repo/pull/1?format=json']);
});
