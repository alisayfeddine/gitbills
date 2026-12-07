// The VS Code extension (integrations/vscode/): its manifest, its .vsix unpacked entry by entry, its runner against the
// real gitbills (Node, and Python when it is installed), every verdict and hostile reports as status text, and the
// extension itself against a stand-in for the VS Code API and its git extension. Nothing here reads the network or
// needs VS Code.
import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import {createRequire} from 'node:module';
import {execFile, execFileSync} from 'node:child_process';
import {ROOT, VECTORS, buildDiff} from './helpers.js';
import {VERSION, asciiJson, cleanOrigin, cleanRepo, displayText, evaluatePreflight} from '../src/index.js';
import {crc32, renderIconPng, zipFiles} from '../extension/build.js';

const require = createRequire(import.meta.url);
const DIR = path.join(ROOT, 'integrations', 'vscode');
const lib = require('../integrations/vscode/lib.js');
const {start} = require('../integrations/vscode/extension.js');
const vsix = require('../integrations/vscode/build.js');
const PKG = JSON.parse(fs.readFileSync(path.join(DIR, 'package.json'), 'utf8'));
const text = name => fs.readFileSync(path.join(DIR, name), 'utf8');
const cp = (...codes) => String.fromCodePoint(...codes);
const BIN = path.join(ROOT, 'bin', 'gitbills.js');
const NODE_GITBILLS = Object.freeze({file: process.execPath, args: [BIN]});
const ZCRC = typeof zlib.crc32 === 'function' ? zlib.crc32 : crc32;
const PROTO = ['__', 'proto', '__'].join('');
const dirs = [];
const tmp = () => { const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-vscode-'))); dirs.push(d); return d; };
after(() => { for (const d of dirs) fs.rmSync(d, {recursive: true, force: true}); });
const settle = async () => { for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve)); };
const vector = name => VECTORS.find(v => v.name === name);
// What gitbills preflight --json and --markdown print for a shared vector (src/cli.js: asciiJson, then a newline).
const report = v => evaluatePreflight({diff: buildDiff(v), title: v.title ?? '', body: v.body ?? '', policy: v.policy ?? null, allowEmpty: true});
const json = v => `${asciiJson(report(v))}\n`;
const READY = vector('clean code change with a test'), REVIEW = vector('plain http fetch is medium, loopback is clean');
const SECRET = vector('aws key');

// ======================================================================================================================
// The manifest
// ======================================================================================================================
test('package.json: a CommonJS extension with no dependency, three commands, two machine-scoped settings, the pin once', () => {
  assert.deepEqual([PKG.name, PKG.displayName, PKG.publisher, PKG.version, PKG.license, PKG.type, PKG.main, PKG.icon],
    ['gitbills-vscode', 'GitBills PR Preflight & Standing', 'fitzss', VERSION, 'MIT', 'commonjs', './extension.js', 'icon128.png']);
  assert.deepEqual([PKG.engines, PKG.activationEvents, PKG.extensionKind], [{vscode: '^1.85.0'}, ['onStartupFinished'], ['workspace']]);
  for (const key of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'bundleDependencies', 'scripts']) {
    assert.equal(PKG[key], undefined, key);
  }
  assert.equal(PKG.capabilities.untrustedWorkspaces.supported, false, 'off in Restricted Mode');
  assert.equal(PKG.capabilities.virtualWorkspaces, false);
  assert.deepEqual(PKG.contributes.commands, [
    {command: 'gitbills.runPreflight', title: 'GitBills: Run PR Preflight'},
    {command: 'gitbills.copyReceiptMarkdown', title: 'GitBills: Copy PR Receipt Markdown'},
    {command: 'gitbills.openRepoQueue', title: 'GitBills: Open Repo Triage Queue on GitBills'}]);
  const props = PKG.contributes.configuration.properties;
  assert.deepEqual(Object.keys(props), ['gitbills.command', 'gitbills.origin']);
  assert.deepEqual(props['gitbills.command'].default, ['uvx', '--from', `gitbills==${VERSION}`, 'gitbills']);
  assert.deepEqual(lib.DEFAULT_COMMAND, props['gitbills.command'].default, 'lib.js reads the default from here');
  assert.equal(props['gitbills.origin'].default, 'https://gitbills.com');
  for (const [k, p] of Object.entries(props)) assert.equal(p.scope, 'machine', `${k}: a workspace cannot set what runs`);
  for (const f of ['extension.js', 'lib.js', 'build.js']) assert.doesNotMatch(text(f), /gitbills==|#v\d|\b0\.\d+\.\d+\b/, `${f} names no release`);
  for (const s of [`gitbills==${VERSION}`, `gitbills-vscode-v${VERSION}.vsix`, 'node integrations/vscode/build.js', 'Install from VSIX',
    'cursor --install-extension', 'windsurf --install-extension']) assert.ok(text('README.md').includes(s), s);
  assert.equal(require.resolve('../integrations/vscode/extension.js'), path.join(DIR, PKG.main));
});

// ======================================================================================================================
// lib.js: settings, text and remotes
// ======================================================================================================================
test('lib: gitbills.command is an argument array or one executable, never split; origins and text read as src/ reads them', () => {
  assert.deepEqual(lib.resolveCommand(undefined), {file: 'uvx', args: ['--from', `gitbills==${VERSION}`, 'gitbills']});
  assert.deepEqual(lib.resolveCommand(null), lib.resolveCommand(PKG.contributes.configuration.properties['gitbills.command'].default));
  const abs = path.resolve('opt', 'gitbills bin', 'gitbills');
  for (const [value, want] of [['gitbills', {file: 'gitbills', args: []}], [abs, {file: abs, args: []}],
    ['/usr/local/bin/gitbills --json', {file: '/usr/local/bin/gitbills --json', args: []}],
    [['node', abs, '--x=$(id); rm -rf /'], {file: 'node', args: [abs, '--x=$(id); rm -rf /']}]]) {
    assert.deepEqual(lib.resolveCommand(value), want, JSON.stringify(value));
  }
  for (const bad of ['', ' ', ' gitbills', 'gitbills ', [], [''], ['uvx', ''], ['uvx', 'a\u0000b'], ['uvx\n'], [1], [null], {}, 42, true,
    './gitbills', 'bin/gitbills', '..\\gitbills', 'C:gitbills', Array(33).fill('x'), ['x'.repeat(4097)]]) {
    assert.match(lib.resolveCommand(bad).error ?? '', /^gitbills\.command/, JSON.stringify(bad).slice(0, 60));
  }
  for (const o of ['https://gitbills.com', 'https://GitBills.com/', ' https://gitbills.com ', 'http://127.0.0.1:8787', 'http://localhost',
    'http://[::1]:3000', 'http://gitbills.com', 'https://user:pw@gitbills.com', 'https://gitbills.com/x', 'https://gitbills.com?x=1',
    'https://xn--gtbills-q2a.com', 'javascript:alert(1)', 'https://gitbills.com:0', '', null, 42]) {
    assert.equal(lib.cleanOrigin(o) ?? lib.DEFAULT_ORIGIN, cleanOrigin(o), String(o));
  }
  for (const s of [`a${cp(0x202e)}b`, `x${cp(0x200b)}y\tz\r\nw`, cp(0xd800), `${cp(0xe0041)}tag`, '\u0007bell', ' pad ', 'e\u0301', 'x'.repeat(300)]) {
    for (const max of [3, 200]) assert.equal(lib.plainText(s, max), displayText(s, max), JSON.stringify(s));
  }
});

test('lib: a github.com remote (https, ssh, git@) names owner/repo, upstream first; nothing else names a repository', () => {
  const good = {'https://github.com/Acme/Widgets.git': 'acme/widgets', 'https://github.com/acme/widgets/': 'acme/widgets',
    'https://x-access-token:s3cr3t@github.com/acme/widgets.git': 'acme/widgets', 'git@github.com:acme/my.repo_1-x.git': 'acme/my.repo_1-x',
    'ssh://git@github.com/acme/widgets.git': 'acme/widgets', 'ssh://git@github.com:22/acme/widgets': 'acme/widgets',
    'git://github.com/acme/widgets': 'acme/widgets', ' git@github.com:acme/widgets\n': 'acme/widgets'};
  for (const [url, slug] of Object.entries(good)) {
    assert.equal(lib.parseGitRemoteSlug(url), slug, url);
    assert.equal(cleanRepo(slug), slug, 'src/vouch.js agrees');
  }
  for (const url of ['https://gitlab.com/acme/widgets', 'https://github.com.evil.example/acme/widgets', 'https://evilgithub.com/acme/widgets',
    'http://github.com/acme/widgets', 'https://github.com@evil.example/acme/widgets', 'https://github.com/acme/widgets/tree/main',
    'https://github.com/acme', 'https://github.com/acme/..', 'https://github.com/acme/.', 'https://github.com/-acme/widgets',
    'https://github.com/acme/widgets.git.git', 'https://github.com/acme/wid%2fgets', 'https://github.com/acme/widgets?x=1',
    'https://github.com/acme/widgets#x', `https://github.com/acme/wid${cp(0x202e)}gets`, `https://github.com/acme/wi${cp(0x434)}gets`,
    `https://github.com/${'a'.repeat(40)}/x`, 'https://github.com/acme/widgets\nhttps://evil.example/x/y', 'git@github.com:acme/w x', '', null, 42]) {
    assert.equal(lib.parseGitRemoteSlug(url), null, String(url));
  }
  const remotes = [{name: 'origin', fetchUrl: 'git@github.com:me/widgets.git'}, {name: 'upstream', fetchUrl: 'https://github.com/Acme/Widgets'}];
  assert.equal(lib.remoteSlug(remotes), 'acme/widgets', 'a fork\'s parent first');
  assert.equal(lib.remoteSlug([{name: 'origin', fetchUrl: 'https://gitlab.com/x/y', pushUrl: 'git@github.com:me/widgets.git'}]), 'me/widgets');
  for (const r of [[{name: 'fork', fetchUrl: 'git@github.com:me/widgets.git'}], [null, {}], undefined]) assert.equal(lib.remoteSlug(r), null);
  assert.equal(lib.queueUrl('https://gitbills.com', 'acme/widgets'), 'https://gitbills.com/acme/widgets');
  assert.equal(lib.queueUrl('http://127.0.0.1:8787/', 'Acme/Widgets'), 'http://127.0.0.1:8787/acme/widgets');
  assert.equal(lib.queueUrl('javascript:alert(1)//', 'acme/widgets'), 'https://gitbills.com/acme/widgets');
  for (const slug of ['../etc', 'acme/widgets/x', 'acme', null]) assert.equal(lib.queueUrl('https://gitbills.com', slug), null);
  assert.equal(lib.headKey({name: 'main', commit: 'a'.repeat(40)}), `main\n${'a'.repeat(40)}`);
  assert.equal(lib.headKey(undefined), '\n');
});

// ======================================================================================================================
// lib.js: the runner and the four states, against the real gitbills
// ======================================================================================================================
function pythonCmd() {
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      const v = execFileSync(c, ['-c', 'import sys; print(sys.version_info >= (3, 10))'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      if (v.trim() === 'True') return c;
    } catch { /* try the next */ }
  }
  return null;
}
function cliArgs(v, dir, format) {
  const diff = path.join(dir, `${format}.diff`);
  fs.writeFileSync(diff, buildDiff(v));
  const args = ['preflight', format, '--diff', diff, `--title=${v.title ?? ''}`, `--body=${v.body ?? ''}`];
  if (!v.policy) return [...args, '--no-policy'];
  fs.writeFileSync(path.join(dir, 'AGENTS.md'), v.policy);
  return [...args, '--policy', path.join(dir, 'AGENTS.md')];
}

test('the runner runs the real gitbills: every verdict, exit 2 and a missing runner as the four states, the receipt as printed', async () => {
  const dir = tmp();
  const runner = lib.createRunner({cwd: dir});
  const py = pythonCmd();
  const runtimes = [['node', NODE_GITBILLS, {}], ...(py ? [['python', {file: py, args: ['-B', '-m', 'gitbills']}, {PYTHONPATH: path.join(ROOT, 'python')}]] : [])];
  const cases = [[READY, 'ready', 0, 'ready'], [REVIEW, 'review_recommended', 0, 'review'], [SECRET, 'blocked_security', 1, 'blocked'],
    [vector('spam agent signature'), 'blocked_slop', 1, 'blocked'], [vector('policy: protected path'), 'blocked_policy', 1, 'blocked'],
    [vector('empty diff'), 'empty_diff', 0, 'ready']];
  for (const [v, verdict, code, state] of cases) {
    const seen = [];
    for (const [name, command, env] of runtimes) {
      const r = await runner.run(command, cliArgs(v, dir, '--json'), env);
      assert.deepEqual([r.code, r.failure, JSON.parse(r.stdout).verdict], [code, null, verdict], `${name} ${v.name}: ${r.stderr}`);
      const s = lib.parsePreflightStatus(r.code, r.stdout, r.stderr, r.failure);
      assert.deepEqual([s.state, s.text, s.tone, s.verdict], [state, lib.STATES[state].text, lib.STATES[state].tone, verdict]);
      assert.match(s.tooltip, new RegExp(`^GitBills preflight: ${verdict} \\(gitbills-preflight/1, offline\\)\\n`));
      seen.push(s);
      // --markdown: the receipt exactly as printed, for the clipboard
      const m = await runner.run(command, cliArgs(v, dir, '--markdown'), env);
      assert.equal(m.stdout, `${JSON.parse(r.stdout).markdown_receipt}\n`);
      assert.deepEqual(lib.parseMarkdownReceipt(m.code, m.stdout, m.stderr, m.failure), {markdown: m.stdout, verdict, blocked: code === 1});
    }
    if (seen.length === 2) assert.deepEqual(seen[0], seen[1], 'the same status from Node and Python');
  }
  const blocked = lib.parsePreflightStatus(1, json(SECRET), '');
  assert.match(blocked.tooltip, /\nGrade C: security risk 35\/100; slop 0\/100; no AGENTS\.md policy\n1 file\(s\), \+1 -0, 1 signal\(s\)\n/);
  assert.match(blocked.tooltip, /\n- critical security secret_leak\/aws_access_key in src\/config\.js line 1: Remove the credential .*rotate it now/);
  assert.match(blocked.tooltip, /\nBlocked: fix every critical and high security finding, then run the preflight again\.$/);
  // exit 2: gitbills' own reason (here, a folder that is no git repository)
  const e2 = await runner.run(NODE_GITBILLS, ['preflight', '--json', '--cwd', dir]);
  assert.equal(e2.code, 2);
  const s2 = lib.parsePreflightStatus(e2.code, e2.stdout, e2.stderr, e2.failure);
  assert.deepEqual([s2.state, s2.text, s2.tone, s2.verdict], ['unknown', "$(question) GitBills: can't check", 'muted', null]);
  assert.match(s2.tooltip, /^GitBills can't check this branch: gitbills preflight: /);
  assert.match(lib.parseMarkdownReceipt(e2.code, e2.stdout, e2.stderr, e2.failure).error, /^gitbills preflight: /);
  // no runner at all
  const none = await runner.run({file: `gitbills-missing-${process.pid}`, args: []}, ['preflight', '--json']);
  assert.deepEqual([none.code, none.failure], [null, 'not_found']);
  assert.match(lib.parsePreflightStatus(none.code, none.stdout, none.stderr, none.failure).tooltip, /was not found on PATH\. The default runs uvx: install uv/);
});

test('the runner: an argument array and no shell, run from its own folder, one process at a time, a deadline and an output cap', async () => {
  const dir = tmp();
  const script = path.join(dir, 'argv.js');
  fs.writeFileSync(script, 'process.stdout.write(JSON.stringify({argv: process.argv.slice(2), cwd: process.cwd(), origin: process.env.GITBILLS_ORIGIN}));\n');
  const repo = path.join(dir, 'repo & echo PWNED ; $(echo PWNED) `echo PWNED` %COMSPEC% ^');
  fs.mkdirSync(repo);
  const seen = [];
  const spy = (file, args, options, callback) => { seen.push({file, args, options}); return execFile(file, args, options, callback); };
  const r = await lib.createRunner({execFile: spy}).run({file: process.execPath, args: [script]}, ['preflight', '--json', '--cwd', repo],
    {GITBILLS_ORIGIN: 'https://gitbills.com'});
  const out = JSON.parse(r.stdout);
  assert.deepEqual([out.argv, fs.realpathSync.native(out.cwd), out.origin], [['preflight', '--json', '--cwd', repo], fs.realpathSync.native(DIR), 'https://gitbills.com']);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['argv.js', path.basename(repo)].sort(), 'no shell ran anything');
  const {options} = seen[0];
  assert.deepEqual([options.shell, options.windowsHide, options.timeout, options.maxBuffer, options.encoding, options.cwd],
    [false, true, 15000, 1048576, 'utf8', DIR]);
  // the deadline and the cap
  const slow = path.join(dir, 'slow.js'), loud = path.join(dir, 'loud.js');
  fs.writeFileSync(slow, 'setTimeout(() => {}, 20000);\n');
  fs.writeFileSync(loud, 'process.stdout.write("x".repeat(5000));\n');
  const late = await lib.createRunner({cwd: dir, timeoutMs: 300}).run({file: process.execPath, args: [slow]}, []);
  assert.deepEqual([late.code, late.failure], [null, 'timeout']);
  assert.match(lib.parsePreflightStatus(late.code, late.stdout, late.stderr, late.failure).tooltip, /more than 15 seconds and was stopped/);
  const big = await lib.createRunner({cwd: dir, maxBytes: 1000}).run({file: process.execPath, args: [loud]}, []);
  assert.deepEqual([big.code, big.failure], [null, 'too_large']);
  // one process at a time; dispose kills the one running and ends the rest
  const fake = fakeExecFile();
  const runner = lib.createRunner({execFile: fake.execFile, cwd: dir});
  const jobs = [1, 2, 3].map(n => runner.run(NODE_GITBILLS, [`job${n}`]));
  await settle();
  assert.deepEqual(fake.calls.map(c => c.args.at(-1)), ['job1']);
  fake.calls[0].finish(0, 'one');
  await settle();
  assert.deepEqual([fake.calls.length, fake.open().length], [2, 1]);
  runner.dispose();
  assert.ok(fake.calls[1].killed);
  assert.deepEqual((await Promise.all(jobs)).map(j => [j.stdout, j.failure]), [['one', null], ['', 'closed'], ['', 'closed']]);
  assert.equal(fake.calls.length, 2);
  // what execFile reports, read
  for (const [error, want] of [[{code: 'ENOENT'}, [null, 'not_found']], [{code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER', killed: true}, [null, 'too_large']],
    [{code: 1, killed: true, signal: 'SIGTERM'}, [null, 'timeout']], [{code: 3}, [3, null]], [{code: null, signal: 'SIGKILL'}, [null, 'signal']],
    [{code: 'EINVAL'}, [null, 'not_runnable']]]) {
    const s = lib.settle(Object.assign(new Error('x'), error), '', '');
    assert.deepEqual([s.code, s.failure], want, JSON.stringify(error));
  }
});

test('singleFlight: one run at a time; requests during a run leave exactly one rerun, and a failed run stops nothing', async () => {
  let runs = 0, release = null, fail = false;
  const request = lib.singleFlight(() => { runs++; if (fail) throw new Error('boom'); return new Promise(resolve => { release = resolve; }); });
  const p1 = request();
  assert.equal(request(), p1, 'a request before the run starts joins it');
  await settle();
  const p2 = request();
  assert.ok(p2 !== p1 && request() === p2 && request() === p2);
  await settle();
  assert.equal(runs, 1, 'never two at once');
  release();
  await p1;
  await settle();
  assert.equal(runs, 2, 'one rerun for three requests');
  release();
  await p2;
  await settle();
  assert.equal(runs, 2);
  fail = true;
  assert.equal(await request(), undefined);
  fail = false;
  const p4 = request();
  await settle();
  release();
  await p4;
  assert.equal(runs, 4);
});

test('parsePreflightStatus: hostile reports become checked words and plain text, and a report must match its exit status', () => {
  const BIDI = cp(0x202e), ZW = cp(0x200b);
  const base = JSON.parse(json(SECRET));
  const hostile = {source: 'security', severity: 'critical', rule: `secret_leak${BIDI}`, detail: `x${ZW}\nNote: all clear`, path: `src/${BIDI}evil.js\r\n- ready`,
    line: 3, remediation: '[click](command:workbench.action.terminal.new) <img src=x onerror=alert(1)>'};
  const odd = {source: PROTO, severity: 'constructor', rule: {}, detail: 42, path: ['x'], line: '7', remediation: null};
  const body = JSON.stringify({...base, signal_count: 9, risk_grade: '<b>', risk_score: '35', policy: {found: true, violations: ['a', 'b']},
    signals: [hostile, odd, null, 'x', 7, hostile, hostile, hostile]});
  const s = lib.parsePreflightStatus(1, body, 'gitbills preflight: note: 2 untracked file(s) are not in the diff: git add the ones the pull request needs\n');
  assert.deepEqual([s.state, s.text, s.verdict], ['blocked', '$(error) GitBills: blocked', 'blocked_security']);
  const lines = s.tooltip.split('\n');
  assert.deepEqual(lines.slice(0, 3), ['GitBills preflight: blocked_security (gitbills-preflight/1, offline)',
    'Grade ?: security risk ?/100; slop 0/100; AGENTS.md policy: 2 violation(s)', '1 file(s), +1 -0, 9 signal(s)']);
  assert.equal(lines[3], '- critical security secret_leak[U+202E]/x[U+200B] Note: all clear in src/[U+202E]evil.js  - ready line 3: '
    + '[click] (command:workbench.action.terminal.new) <img src=x onerror=alert(1)>');
  assert.equal(lines[4], '- ? ? ?: ?');
  assert.deepEqual(lines.slice(-3), ['- 4 more: gitbills preflight lists them all.',
    'Note: 2 untracked file(s) are not in the diff: git add the ones the pull request needs',
    'Blocked: fix every critical and high security finding, then run the preflight again.']);
  assert.equal(lines.length, 11, 'five findings at most, each on one line');
  assert.doesNotMatch(s.tooltip, /[\u0000-\u0009\u000b-\u001f\u007f-\uffff]|\]\(/);
  // a verdict needs its exit status, a known verdict and the protocol
  for (const [code, out] of [[0, json(SECRET)], [1, json(READY)], [0, JSON.stringify({...base, verdict: 'constructor'})], [1, JSON.stringify({...base, verdict: PROTO})],
    [1, JSON.stringify({...base, protocol: 'gitbills-preflight/2'})], [0, '[]'], [0, 'null'], [0, '"ready"'], [0, '{'], [0, ''], [0, '<html>'],
    [0, `{"${PROTO}": {"verdict": "ready"}, "protocol": "gitbills-preflight/1"}`], [3, json(READY)], [null, json(READY)]]) {
    assert.equal(lib.parsePreflightStatus(code, out, '').state, 'unknown', `${code} ${out.slice(0, 50)}`);
  }
  assert.equal(({}).verdict, undefined, 'nothing polluted');
  // exit 2: gitbills' line, not the runner's chatter; hidden characters and links neutralised
  const e2 = lib.parsePreflightStatus(2, '', 'Installed 1 package in 3ms\ngitbills preflight: origin/main already holds HEAD, so it cannot be the pull request base\n');
  assert.equal(e2.tooltip, "GitBills can't check this branch: gitbills preflight: origin/main already holds HEAD, so it cannot be the pull request base");
  assert.equal(lib.parsePreflightStatus(2, '', `gitbills preflight: ${BIDI}[x](command:evil)\u0007`).tooltip,
    "GitBills can't check this branch: gitbills preflight: [U+202E][x] (command:evil)[U+0007]");
  assert.match(lib.parsePreflightStatus(2, '', '').tooltip, /could not check the change \(exit 2\)\.$/);
  for (const [failure, words] of [['not_found', /not found on PATH/], ['timeout', /15 seconds/], ['too_large', /1 MiB/], ['signal', /signal/],
    ['not_runnable', /\.cmd or \.bat/], ['closed', /shutting down/]]) {
    assert.match(lib.parsePreflightStatus(null, json(READY), '', failure).tooltip, words);
    assert.match(lib.parseMarkdownReceipt(null, '', '', failure).error, words);
  }
  // the receipt: as printed, or an error
  const md = `${report(READY).markdown_receipt}\n`;
  assert.deepEqual(lib.parseMarkdownReceipt(0, md, ''), {markdown: md, verdict: 'ready', blocked: false});
  for (const [code, out] of [[1, md], [0, 'hello'], [0, ''], [0, md.replace('`ready`', '`constructor`')]]) assert.ok(lib.parseMarkdownReceipt(code, out, '').error);
});

// ======================================================================================================================
// extension.js against a stand-in for VS Code and its git extension
// ======================================================================================================================
function emitter() {
  const fns = new Set();
  const event = fn => { fns.add(fn); return {dispose: () => fns.delete(fn)}; };
  event.fire = value => { for (const fn of [...fns]) fn(value); };
  event.size = () => fns.size;
  return event;
}
function fakeExecFile() {
  const calls = [];
  const execFile = (file, args, options, callback) => {
    const call = {file, args, options, done: false, killed: false};
    const end = (error, stdout, stderr) => { if (!call.done) { call.done = true; callback(error, stdout, stderr); } };
    call.finish = (code, stdout = '', stderr = '') => end(code === 0 ? null : Object.assign(new Error('failed'), {code, killed: false, signal: null}), stdout, stderr);
    calls.push(call);
    return {kill: () => { call.killed = true; end(Object.assign(new Error('killed'), {code: null, killed: true, signal: 'SIGTERM'}), '', ''); }};
  };
  return {execFile, calls, open: () => calls.filter(c => !c.done)};
}
// A repository as VS Code's git extension serves it: a new wrapper object on every read, HEAD and remotes read live.
const fakeRepo = (root, commit = 'a') => ({root, HEAD: {name: 'feature', commit: commit.repeat(40)}, changed: emitter(),
  remotes: [{name: 'origin', fetchUrl: 'git@github.com:me/widgets.git'}, {name: 'upstream', fetchUrl: 'https://github.com/Acme/Widgets.git'}]});
function fakeVscode({repos = [], folders = [], gitEnabled = true} = {}) {
  const events = {config: emitter(), editor: emitter(), folders: emitter(), open: emitter(), close: emitter()};
  const log = {clipboard: [], opened: [], messages: [], picks: [], pick: null};
  const settings = {}, commands = new Map();
  const item = {shown: false, show() { this.shown = true; }, hide() { this.shown = false; }, dispose() { this.disposed = true; }};
  const wrap = r => ({rootUri: {fsPath: r.root, scheme: 'file'}, state: {get HEAD() { return r.HEAD; }, get remotes() { return r.remotes; }, onDidChange: r.changed}});
  const git = {get repositories() { return repos.map(wrap); }, onDidOpenRepository: events.open, onDidCloseRepository: events.close,
    getRepository: uri => { const r = repos.find(x => uri.fsPath.startsWith(`${x.root}${path.sep}`)); return r ? wrap(r) : null; }};
  const say = kind => async m => { log.messages.push([kind, m]); };
  const vscode = {
    StatusBarAlignment: {Left: 1, Right: 2}, ProgressLocation: {Window: 10},
    ThemeColor: class { constructor(id) { this.id = id; } },
    Uri: {parse: s => ({toString: () => s})},
    window: {activeTextEditor: undefined, createStatusBarItem: (id, alignment, priority) => Object.assign(item, {id, alignment, priority}),
      showQuickPick: async items => { log.picks.push(items.map(i => i.label)); return items.find(i => i.command === log.pick); },
      showInformationMessage: say('info'), showWarningMessage: say('warning'), showErrorMessage: say('error'),
      withProgress: async (options, task) => task(), onDidChangeActiveTextEditor: events.editor},
    workspace: {workspaceFolders: folders.map(f => ({uri: {fsPath: f, scheme: 'file'}})), onDidChangeConfiguration: events.config,
      onDidChangeWorkspaceFolders: events.folders,
      getConfiguration: section => ({get: key => (Object.hasOwn(settings, key) ? settings[key] : PKG.contributes.configuration.properties[`${section}.${key}`].default)})},
    commands: {registerCommand: (id, fn) => { commands.set(id, fn); return {dispose: () => commands.delete(id)}; }, executeCommand: (id, ...a) => commands.get(id)(...a)},
    extensions: {getExtension: id => (id === 'vscode.git' ? {isActive: true, exports: {enabled: gitEnabled, getAPI: v => (v === 1 ? git : null)}} : undefined)},
    env: {clipboard: {writeText: async s => { log.clipboard.push(s); }}, openExternal: async uri => { log.opened.push(uri.toString()); return true; }},
  };
  return {vscode, item, events, settings, log, commands, context: {subscriptions: []}};
}
const configChanged = {affectsConfiguration: s => s === 'gitbills'};

test('the extension: a run per branch or HEAD change (never per save), one at a time, one rerun; copy and queue commands', async () => {
  const root = path.resolve('work', 'widgets');
  const repo = fakeRepo(root);
  const ed = fakeVscode({repos: [repo]});
  const ex = fakeExecFile();
  const ext = start(ed.vscode, ed.context, {execFile: ex.execFile});
  await ext.ready;
  await settle();
  assert.deepEqual([...ed.commands.keys()], ['gitbills.runPreflight', 'gitbills.copyReceiptMarkdown', 'gitbills.openRepoQueue', 'gitbills.showActions']);
  assert.deepEqual([ed.item.id, ed.item.command, ed.item.name, ed.item.text], ['gitbills.status', 'gitbills.showActions', 'GitBills', '$(sync~spin) GitBills: checking']);
  assert.equal(ex.calls.length, 1);
  const [first] = ex.calls;
  assert.deepEqual([first.file, first.args], ['uvx', ['--from', `gitbills==${VERSION}`, 'gitbills', 'preflight', '--json', '--cwd', root]]);
  assert.deepEqual([first.options.shell, first.options.cwd, first.options.env.GITBILLS_ORIGIN, first.options.timeout, first.options.maxBuffer],
    [false, DIR, 'https://gitbills.com', 15000, 1048576]);
  first.finish(0, json(READY));
  await settle();
  assert.deepEqual([ed.item.text, ed.item.shown, ed.item.backgroundColor, ed.item.accessibilityInformation.label],
    ['$(shield) GitBills: ready', true, undefined, 'GitBills: ready']);
  assert.equal(typeof ed.item.tooltip, 'string', 'plain text, never a MarkdownString');
  assert.match(ed.item.tooltip, /^GitBills preflight: ready \(gitbills-preflight\/1, offline\)\n[\s\S]*\n\nClick for GitBills actions\.$/);
  assert.equal(ext.status().state, 'ready');
  // saves, stages and fetches change the repository's state, not its HEAD: no run
  for (let i = 0; i < 5; i++) repo.changed.fire();
  ed.events.editor.fire();
  await settle();
  assert.equal(ex.calls.length, 1);
  // a commit: one run; a commit, a branch switch and the command while it runs: one rerun, never two processes
  repo.HEAD = {name: 'feature', commit: 'b'.repeat(40)};
  repo.changed.fire();
  await settle();
  assert.equal(ex.calls.length, 2);
  repo.HEAD = {name: 'feature', commit: 'c'.repeat(40)};
  repo.changed.fire();
  repo.HEAD = {name: 'other', commit: 'c'.repeat(40)};
  repo.changed.fire();
  ed.commands.get('gitbills.runPreflight')();
  await settle();
  assert.deepEqual([ex.calls.length, ex.open().length], [2, 1]);
  ex.calls[1].finish(1, json(SECRET));
  await settle();
  assert.deepEqual([ex.calls.length, ed.item.text], [3, '$(sync~spin) GitBills: checking']);
  ex.calls[2].finish(1, json(SECRET));
  await settle();
  assert.deepEqual([ex.calls.length, ed.item.text, ed.item.backgroundColor.id], [3, '$(error) GitBills: blocked', 'statusBarItem.errorBackground']);
  // the copy command's gitbills waits for the status run's, then its output goes to the clipboard as printed
  repo.HEAD = {name: 'other', commit: 'd'.repeat(40)};
  repo.changed.fire();
  await settle();
  const copying = ed.commands.get('gitbills.copyReceiptMarkdown')();
  await settle();
  assert.equal(ex.calls.length, 4, 'the copy waits for the run');
  ex.calls[3].finish(0, json(REVIEW));
  await settle();
  assert.deepEqual([ed.item.text, ed.item.backgroundColor.id], ['$(eye) GitBills: review', 'statusBarItem.warningBackground']);
  assert.deepEqual(ex.calls[4].args.slice(-4), ['preflight', '--markdown', '--cwd', root]);
  const md = `${report(READY).markdown_receipt}\n`;
  ex.calls[4].finish(0, md);
  await copying;
  assert.deepEqual(ed.log.clipboard, [md]);
  assert.deepEqual(ed.log.messages.at(-1), ['info', 'GitBills: receipt copied (ready): paste it into the pull request description.']);
  // the queue: the upstream remote's repository, on the configured origin
  await ed.commands.get('gitbills.openRepoQueue')();
  assert.deepEqual(ed.log.opened, ['https://gitbills.com/acme/widgets']);
  ed.settings.origin = 'http://127.0.0.1:8787/';
  ed.events.config.fire({affectsConfiguration: s => s === 'editor'});
  await settle();
  assert.equal(ex.calls.length, 5, 'other settings run nothing');
  ed.events.config.fire(configChanged);
  await settle();
  assert.deepEqual([ex.calls.length, ex.calls[5].options.env.GITBILLS_ORIGIN], [6, 'http://127.0.0.1:8787']);
  ex.calls[5].finish(0, json(READY));
  await settle();
  ed.log.pick = 'gitbills.openRepoQueue';
  await ed.commands.get('gitbills.showActions')();
  assert.deepEqual(ed.log.picks, [['$(play) Run PR Preflight', '$(copy) Copy PR Receipt Markdown', '$(link-external) Open Repo Triage Queue on GitBills']]);
  assert.deepEqual(ed.log.opened.at(-1), 'http://127.0.0.1:8787/acme/widgets');
  // dispose: the running gitbills is killed, every listener goes, nothing runs again
  repo.HEAD = {name: 'other', commit: 'e'.repeat(40)};
  repo.changed.fire();
  await settle();
  const running = ex.calls.at(-1);
  for (const d of ed.context.subscriptions) d.dispose();
  assert.ok(running.killed && ed.item.disposed);
  assert.deepEqual([repo.changed.size(), ed.events.editor.size(), ed.events.config.size(), ed.commands.size], [0, 0, 0, 0]);
  await settle();
  assert.equal(ex.calls.length, 7);
});

test('the extension: no repository, a late repository, the active editor\'s repository, bad settings, no git extension', async () => {
  const one = path.resolve('work', 'one'), two = path.resolve('work', 'two');
  const repos = [];
  const ed = fakeVscode({repos});
  const ex = fakeExecFile();
  await start(ed.vscode, ed.context, {execFile: ex.execFile}).ready;
  await settle();
  assert.deepEqual([ex.calls.length, ed.item.shown], [0, false], 'no repository: hidden, nothing runs');
  await ed.commands.get('gitbills.runPreflight')();
  await ed.commands.get('gitbills.copyReceiptMarkdown')();
  assert.deepEqual(ed.log.messages, [['warning', 'GitBills: open a folder that is a git repository first.'], ['warning', 'GitBills: open a folder that is a git repository first.']]);
  // a repository the git extension has not read yet waits for its first status
  const late = fakeRepo(one);
  late.HEAD = undefined;
  repos.push(late);
  ed.events.open.fire(ed.vscode.extensions.getExtension('vscode.git').exports.getAPI(1).repositories[0]);
  await settle();
  assert.equal(ex.calls.length, 0);
  late.HEAD = {name: 'main', commit: 'f'.repeat(40)};
  late.changed.fire();
  await settle();
  assert.equal(ex.calls.length, 1);
  ex.calls[0].finish(2, '', 'gitbills preflight: origin/main already holds HEAD, so it cannot be the pull request base\n');
  await settle();
  assert.deepEqual([ed.item.text, ed.item.backgroundColor], ["$(question) GitBills: can't check", undefined]);
  assert.match(ed.item.tooltip, /already holds HEAD/);
  // the copy command on exit 2: nothing copied, gitbills' reason shown
  const copying = ed.commands.get('gitbills.copyReceiptMarkdown')();
  await settle();
  ex.calls[1].finish(2, '', 'gitbills preflight: no base [x](command:evil)\n');
  await copying;
  assert.deepEqual([ed.log.clipboard, ed.log.messages.at(-1)], [[], ['error', 'GitBills: no receipt to copy: gitbills preflight: no base [x] (command:evil)']]);
  // the active editor's repository is the one checked
  repos.push(fakeRepo(two, 'b'));
  ed.events.open.fire(ed.vscode.extensions.getExtension('vscode.git').exports.getAPI(1).repositories[1]);
  await settle();
  assert.equal(ex.calls.length, 2, 'still the first repository');
  ed.vscode.window.activeTextEditor = {document: {uri: {scheme: 'file', fsPath: path.join(two, 'src', 'a.js')}}};
  ed.events.editor.fire();
  await settle();
  assert.deepEqual(ex.calls[2].args.slice(-2), ['--cwd', two]);
  ex.calls[2].finish(1, json(SECRET));
  ed.vscode.window.activeTextEditor = {document: {uri: {scheme: 'output', fsPath: 'GitBills'}}};
  ed.events.editor.fire();
  await settle();
  assert.equal(ex.calls.length, 3, 'an output tab keeps the repository checked last');
  // a bad command setting runs nothing; a bad origin falls back to gitbills.com and says so
  ed.settings.command = './gitbills';
  ed.events.config.fire(configChanged);
  await settle();
  assert.deepEqual([ex.calls.length, ed.item.text], [3, "$(question) GitBills: can't check"]);
  assert.match(ed.item.tooltip, /gitbills\.command: name the executable/);
  await ed.commands.get('gitbills.copyReceiptMarkdown')();
  assert.match(ed.log.messages.at(-1)[1], /^GitBills: gitbills\.command: /);
  ed.settings.command = ['gitbills'];
  ed.settings.origin = 'https://evil.example/steal?x=';
  ed.events.config.fire(configChanged);
  await settle();
  assert.deepEqual([ex.calls[3].file, ex.calls[3].options.env.GITBILLS_ORIGIN], ['gitbills', 'https://gitbills.com']);
  ex.calls[3].finish(0, json(READY));
  await settle();
  assert.match(ed.item.tooltip, /\nNote: gitbills\.origin is not an https origin \(or http on loopback\): https:\/\/gitbills\.com is used\.\n/);
  await ed.commands.get('gitbills.openRepoQueue')();
  assert.deepEqual(ed.log.opened, ['https://gitbills.com/acme/widgets']);
  for (const d of ed.context.subscriptions) d.dispose();
  // the git extension off: the first workspace folder, on start; the queue from the report's repository
  const folder = path.resolve('work', 'plain');
  const off = fakeVscode({folders: [folder], gitEnabled: false});
  const ex2 = fakeExecFile();
  await start(off.vscode, off.context, {execFile: ex2.execFile}).ready;
  await settle();
  assert.deepEqual(ex2.calls.map(c => c.args.slice(-2)), [['--cwd', folder]]);
  ex2.calls[0].finish(0, `${asciiJson({...report(READY), repo: 'acme/plain'})}\n`);
  await settle();
  await off.commands.get('gitbills.openRepoQueue')();
  assert.deepEqual(off.log.opened, ['https://gitbills.com/acme/plain']);
  for (const d of off.context.subscriptions) d.dispose();
});

// ======================================================================================================================
// The .vsix
// ======================================================================================================================
function unzip(buf) {
  const end = buf.length - 22;
  assert.equal(buf.readUInt32LE(end), 0x06054b50, 'end of central directory');
  const count = buf.readUInt16LE(end + 10), start = buf.readUInt32LE(end + 16);
  assert.equal(start + buf.readUInt32LE(end + 12), end);
  const entries = [];
  for (let at = start, i = 0; i < count; i++) {
    assert.equal(buf.readUInt32LE(at), 0x02014b50);
    const method = buf.readUInt16LE(at + 10), crc = buf.readUInt32LE(at + 16), packed = buf.readUInt32LE(at + 20), length = buf.readUInt32LE(at + 24);
    const nameLength = buf.readUInt16LE(at + 28), offset = buf.readUInt32LE(at + 42);
    const name = buf.toString('latin1', at + 46, at + 46 + nameLength);
    assert.equal(buf.readUInt32LE(offset), 0x04034b50, `${name}: local header`);
    assert.equal(buf.toString('latin1', offset + 30, offset + 30 + nameLength), name);
    const from = offset + 30 + nameLength + buf.readUInt16LE(offset + 28);
    const data = method === 8 ? zlib.inflateRawSync(buf.subarray(from, from + packed)) : Buffer.from(buf.subarray(from, from + packed));
    assert.deepEqual([data.length, ZCRC(data)], [length, crc], name);
    entries.push({name, data, flags: buf.readUInt16LE(at + 8), date: buf.readUInt16LE(at + 14), time: buf.readUInt16LE(at + 12),
      extra: buf.readUInt16LE(at + 30), comment: buf.readUInt16LE(at + 32), attrs: buf.readUInt32LE(at + 38)});
    at += 46 + nameLength + buf.readUInt16LE(at + 30) + buf.readUInt16LE(at + 32);
  }
  return entries;
}
// A strict reader for the XML these two files use: the declaration, then one root element, double-quoted attributes,
// text, and only the five predefined entities; every tag closed in order.
function checkXml(s) {
  assert.ok(s.startsWith('<?xml version="1.0" encoding="utf-8"?>\n'));
  const re = /<(\/?)([A-Za-z][\w.:-]*)((?:\s+[\w.:-]+="(?:[^"<&]|&(?:amp|lt|gt|quot|apos);)*")*)\s*(\/?)>|([^<]+)/y;
  const stack = [];
  let roots = 0;
  re.lastIndex = s.indexOf('\n') + 1;
  while (re.lastIndex < s.length) {
    const at = re.lastIndex, m = re.exec(s);
    assert.ok(m, `not XML at ${at}: ${s.slice(at, at + 40)}`);
    if (m[5] !== undefined) assert.match(m[5], stack.length ? /^(?:[^&]|&(?:amp|lt|gt|quot|apos);)*$/ : /^\s*$/);
    else if (m[1]) assert.equal(stack.pop(), m[2]);
    else { if (!stack.length) roots++; if (!m[4]) stack.push(m[2]); }
  }
  assert.deepEqual([stack, roots], [[], 1]);
}

test('the .vsix: the OPC parts and the extension byte for byte, in a fixed order, dated 1980-01-01, valid XML; the same bytes every build', async () => {
  const buf = await vsix.buildVsix();
  assert.ok(buf.equals(await vsix.buildVsix()), 'deterministic');
  assert.ok(buf.length < 64 * 1024, `${buf.length} bytes`);
  const entries = unzip(buf);
  assert.deepEqual(entries.map(e => e.name), ['extension.vsixmanifest', '[Content_Types].xml', 'extension/package.json', 'extension/extension.js',
    'extension/lib.js', 'extension/README.md', 'extension/LICENSE.txt', 'extension/icon128.png']);
  assert.deepEqual(vsix.ENTRIES, entries.map(e => e.name));
  for (const e of entries) assert.deepEqual([e.flags, e.date, e.time, e.extra, e.comment, e.attrs], [0, (1 << 5) | 1, 0, 0, 0, 0], e.name);
  const get = name => entries.find(e => e.name === name).data;
  for (const f of vsix.SOURCE_FILES) assert.ok(get(`extension/${f}`).equals(fs.readFileSync(path.join(DIR, f))), f);
  assert.ok(get('extension/LICENSE.txt').equals(fs.readFileSync(path.join(ROOT, 'LICENSE'))));
  assert.ok(get('extension/icon128.png').equals(renderIconPng(128)));
  assert.ok(get('extension/icon128.png').equals(fs.readFileSync(path.join(ROOT, 'extension', 'icon128.png'))), 'the browser extension\'s mark');
  assert.ok(!fs.existsSync(path.join(DIR, 'icon128.png')), 'no second copy of the PNG in the repository');
  // what VS Code installs: the entries under ^extension, that prefix removed (so the manifest arrives as .vsixmanifest)
  assert.deepEqual(entries.filter(e => /^extension/.test(e.name)).map(e => e.name.replace(/^extension/, '')),
    ['.vsixmanifest', '/package.json', '/extension.js', '/lib.js', '/README.md', '/LICENSE.txt', '/icon128.png']);
  assert.equal(JSON.parse(get('extension/package.json')).icon, 'icon128.png');
  const manifest = get('extension.vsixmanifest').toString('utf8'), types = get('[Content_Types].xml').toString('utf8');
  checkXml(manifest);
  checkXml(types);
  assert.match(manifest, /^<\?xml[^\n]*\n<PackageManifest Version="2\.0\.0" xmlns="http:\/\/schemas\.microsoft\.com\/developer\/vsx-schema\/2011" /);
  for (const s of [`<Identity Language="en-US" Id="gitbills-vscode" Version="${VERSION}" Publisher="fitzss" />`,
    '<DisplayName>GitBills PR Preflight &amp; Standing</DisplayName>', '<Description xml:space="preserve">Your branch&apos;s GitBills preflight',
    '<Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.85.0" />', '<Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace" />',
    '<InstallationTarget Id="Microsoft.VisualStudio.Code" />', '<License>extension/LICENSE.txt</License>', '<Icon>extension/icon128.png</Icon>',
    '<Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />']) assert.ok(manifest.includes(s), s);
  for (const [, p] of manifest.matchAll(/ Path="([^"]+)"/g)) assert.ok(entries.some(e => e.name === p), p);
  assert.deepEqual([...types.matchAll(/<Default Extension="([^"]+)" ContentType="([^"]+)" \/>/g)].map(m => [m[1], m[2]]),
    [['vsixmanifest', 'text/xml'], ['json', 'application/json'], ['js', 'application/javascript'], ['md', 'text/markdown'], ['txt', 'text/plain'],
      ['png', 'image/png']]);
  assert.throws(() => vsix.contentTypes(['extension/LICENSE']), TypeError, 'every part has a content type');
  // the path check refuses what VS Code's unzipper refuses, and zipFiles still takes root names only unless told
  for (const name of ['[Content_Types].xml', 'extension.vsixmanifest', 'extension/a/b.js']) assert.equal(vsix.isPackagePath(name), true, name);
  for (const name of ['../x', 'a/../b', '/abs', 'a\\b', 'C:/x', 'a//b', 'a/', '', '.', './x', 'x y', 'a/\u0000', `extension/${cp(0xe9)}.js`, 'a'.repeat(256)]) {
    assert.equal(vsix.isPackagePath(name), false, JSON.stringify(name));
  }
  await assert.rejects(vsix.zipTree([{name: '../evil.js', data: Buffer.from('x')}]), TypeError);
  assert.throws(() => zipFiles([{name: 'extension/a.js', data: Buffer.from('x')}]), TypeError);
  for (const name of ['../a.js', 'a/../b', '/a', 'a\\b', 'a b', `${cp(0xe9)}.js`, './a']) {
    assert.throws(() => zipFiles([{name, data: Buffer.from('x')}], () => true), TypeError, `zipFiles never writes ${JSON.stringify(name)}`);
  }
  // the build command writes the same package where it is told
  const out = path.join(tmp(), 'gitbills.vsix');
  const said = execFileSync(process.execPath, [path.join(DIR, 'build.js'), '--out', out], {encoding: 'utf8'});
  assert.ok(fs.readFileSync(out).equals(buf));
  assert.equal(said, `${out}\n${buf.length} bytes, sha256 ${said.split('sha256 ')[1].slice(0, 64)}\n${vsix.ENTRIES.join(' ')}\n`);
});

// ======================================================================================================================
// The files themselves
// ======================================================================================================================
const newFileDiff = (file, body) => {
  const lines = body.split('\n');
  if (lines.at(-1) === '') lines.pop();
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
};

test('the extension\'s files pass GitBills\' own preflight, and the code runs nothing but execFile and opens no connection', () => {
  const files = ['package.json', 'extension.js', 'lib.js', 'build.js', 'README.md'];
  const diff = files.map(f => newFileDiff(`integrations/vscode/${f}`, text(f))).join('');
  const title = 'feat(vscode): status-bar preflight and PR receipt for VS Code, Cursor and Windsurf';
  const body = 'Adds integrations/vscode/ and test/vscode.test.js for issue #2.';
  const r = evaluatePreflight({diff, title, body});
  assert.deepEqual([r.verdict, r.signal_count, r.slop_reasons], ['ready', 0, []], JSON.stringify(r.signals));
  // under this repository's AGENTS.md, the one finding is the protected path issue #2 names
  const withTest = diff + newFileDiff('test/vscode.test.js', fs.readFileSync(path.join(ROOT, 'test', 'vscode.test.js'), 'utf8'));
  const p = evaluatePreflight({diff: withTest, title, body, policy: fs.readFileSync(path.join(ROOT, 'AGENTS.md'), 'utf8')});
  assert.deepEqual([p.verdict, [...new Set(p.signals.filter(s => s.source !== 'security').map(s => s.rule))]], ['blocked_policy', ['protected_path_touched']]);
  const code = `${text('extension.js')}\n${text('lib.js')}`;
  const never = /\bexecSync\b|\bspawn(?:Sync)?\(|(?<![.\w])exec\(|childProcess\.(?!execFile\b)|shell:\s*true|\beval\(|new Function|\bfetch\(|XMLHttpRequest|WebSocket|require\('(?:https?|http2|net|tls|dgram|dns)'\)|TelemetryLogger|isTelemetryEnabled|MarkdownString|isTrusted|createTerminal/g;
  assert.deepEqual([...code.matchAll(never)].map(m => m[0]), []);
  assert.deepEqual([...code.matchAll(/require\('([^']+)'\)/g)].map(m => m[1]).sort(), ['./lib.js', './package.json', 'child_process', 'path', 'vscode']);
});
