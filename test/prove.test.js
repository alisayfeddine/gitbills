import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync, spawn} from 'node:child_process';
import {ROOT} from './helpers.js';
import {main, proveCheckout, classifyProofFiles, handleMcpMessage, PROOF_PROTOCOL, UVX_COMMAND} from '../src/index.js';

const hasGit = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();
const skip = !hasGit && 'git is not installed';
const NODE = process.execPath;
const BUGGY = 'exports.add = (a, b) => a - b;\n';
const FIXED = 'exports.add = (a, b) => a + b;\n';
// Prints only to stdout, so Node and Python read the same output whatever the pipe timing.
const CHECK = 'const {add} = require("../src/calc.cjs");\nconsole.log("add(2, 3) is " + add(2, 3));\nprocess.exit(add(2, 3) === 5 ? 0 : 1);\n';
const env = (() => { const e = {...process.env}; delete e.NODE_TEST_CONTEXT; return e; })();
const made = [];
const tmpDir = prefix => { const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix)); made.push(d); return d; };
after(() => { for (const d of made) fs.rmSync(d, {recursive: true, force: true, maxRetries: 3, retryDelay: 100}); });

/** A scratch repository: main holds a buggy add(); `feature` holds `change`; then main moves on (`moved`, or a README line). */
function scratch(change, moved = {'README.md': 'calc, moved on\n'}) {
  const dir = tmpDir('gitbills-proof-repo-');
  const git = (...args) => execFileSync('git', args, {cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}).trim();
  const commit = (message, files) => {
    for (const [p, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, p)), {recursive: true});
      if (text === null) fs.rmSync(path.join(dir, p)); else fs.writeFileSync(path.join(dir, p), text);
    }
    git('add', '-A');
    git('commit', '-q', '--allow-empty', '-m', message);
  };
  git('init', '-q', '-b', 'main');
  for (const [k, v] of [['user.email', 'test@example.invalid'], ['user.name', 'Test'], ['commit.gpgsign', 'false'], ['core.autocrlf', 'false']]) git('config', k, v);
  commit('init', {'src/calc.cjs': BUGGY, 'README.md': 'calc\n'});
  git('checkout', '-q', '-b', 'feature');
  if (change) commit('change', change);
  git('checkout', '-q', 'main');
  if (moved) commit('moved', moved);
  git('checkout', '-q', 'feature');
  return {dir, git};
}
const prove = (dir, o = {}) => proveCheckout({cwd: dir, base: 'main', command: [NODE, 'test/calc.test.cjs'], env, ...o});
const worktrees = git => git('worktree', 'list', '--porcelain').split('\n').filter(l => l.startsWith('worktree ')).length;

test('classifyProofFiles: test folders and test names, or exactly the named files', () => {
  const paths = ['src/a.js', 'test/a.js', 'pkg/__tests__/b.js', 'Specs/c.rb', 'mdtest/d.md', 'e_test.go', 'test_f.py', 'g.spec.ts',
    'h-tests.js', 'tests', 'contest.js', 'latest_x.py', 'docs/testing.md'];
  assert.deepEqual(classifyProofFiles(paths), {test_files: paths.slice(1, 9), impl_files: [paths[0], ...paths.slice(9)]});
  assert.deepEqual(classifyProofFiles(['src/a.js', 'checks/v.js'], ['checks/v.js']), {test_files: ['checks/v.js'], impl_files: ['src/a.js']});
  assert.deepEqual(classifyProofFiles(['src/a.js', 'test/a.js'], []), {test_files: ['test/a.js'], impl_files: ['src/a.js']});
});

test('a genuine fix: fails on the merge base, passes merged onto the moved base; the checkout and worktree list are untouched', {skip}, async () => {
  const {dir, git} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': `console.log("cwd " + process.cwd());\n${CHECK}`});
  fs.writeFileSync(path.join(dir, 'scratch.txt'), 'uncommitted work\n');
  const head = git('rev-parse', 'HEAD'), status = git('status', '--porcelain');
  const r = await prove(dir);
  assert.equal(r.protocol, PROOF_PROTOCOL);
  assert.equal(r.verdict, 'proven');
  assert.equal(r.exit_code, 0);
  assert.deepEqual(Object.keys(r), ['protocol', 'verdict', 'exit_code', 'base_ref', 'base_sha', 'merge_base_sha', 'head_sha', 'diff_sha256',
    'repo', 'test_command', 'test_files', 'impl_files', 'fail_before', 'pass_after', 'preflight', 'sandbox_mode', 'markdown_receipt']);
  assert.equal(r.sandbox_mode, 'worktree');
  assert.equal(r.base_sha, git('rev-parse', 'main'));
  assert.equal(r.head_sha, head);
  assert.notEqual(r.merge_base_sha, r.base_sha, 'main moved on, so the change is merged onto it');
  assert.match(r.diff_sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual([r.test_files, r.impl_files], [['test/calc.test.cjs'], ['src/calc.cjs']]);
  assert.deepEqual([r.fail_before.exit_code, r.fail_before.timed_out, r.pass_after.exit_code], [1, false, 0]);
  assert.match(r.fail_before.excerpt, /add\(2, 3\) is -1$/);
  assert.match(r.pass_after.excerpt, /add\(2, 3\) is 5$/);
  const ran = /^cwd (.+)$/m.exec(r.fail_before.excerpt)[1];
  assert.ok(path.basename(ran).startsWith('gitbills-prove-') && !ran.startsWith(dir), ran);
  assert.ok(!fs.existsSync(ran), 'the temporary worktree is gone');
  assert.deepEqual(r.preflight, {verdict: 'ready', risk_grade: 'A', signal_count: 0, slop_score: 0});
  const secOf = ms => { const t = Math.floor((ms + 50) / 100); return `${Math.floor(t / 10)}.${t % 10}s`; };
  assert.equal(r.markdown_receipt, [
    `**GitBills Execution Proof (\`gitbills-proof/1\`):** \`PROVEN\` at commit \`${head.slice(0, 12)}\` on base \`${r.base_sha.slice(0, 12)}\` | Fail-before \`exit 1\` -> Pass-after \`exit 0\` | Security \`A\` (0 signals)`,
    '<details><summary>Execution details &amp; reproduction (gitbills-proof/1)</summary>',
    '',
    '- Test files (`1`): `test/calc.test.cjs`',
    '- Implementation files (`1`): `src/calc.cjs`',
    `- Reproduce: \`${UVX_COMMAND} prove --base main -- ${r.test_command}\``,
    '',
    '```text',
    `# fail-before (exit 1, ${secOf(r.fail_before.duration_ms)})`,
    ...r.fail_before.excerpt.split('\n').slice(-3),
    `# pass-after (exit 0, ${secOf(r.pass_after.duration_ms)})`,
    ...r.pass_after.excerpt.split('\n').slice(-3),
    '```',
    '',
    '</details>',
  ].join('\n'));
  const withRepo = await prove(dir, {repo: 'Octo/Repo'});
  assert.equal(withRepo.repo, 'octo/repo');
  assert.ok(withRepo.markdown_receipt.includes('- Queue & receipt: https://gitbills.com/octo/repo\n\n```text\n'));
  assert.ok(!withRepo.markdown_receipt.includes('- Queue &amp; receipt:'));
  assert.ok(withRepo.markdown_receipt.split('\n')[0].includes('gitbills-proof/1') && withRepo.markdown_receipt.split('\n')[0].includes('`PROVEN`'));
  const noisy = await proveCheckout({cwd: scratch({'src/calc.cjs': FIXED,
    'test/calc.test.cjs': 'for (let i = 1; i <= 5; i++) console.log("line " + i + " ```");\n' + CHECK}).dir,
    base: 'main', command: [NODE, 'test/calc.test.cjs'], env});
  assert.equal(noisy.verdict, 'proven');
  assert.ok(!noisy.markdown_receipt.includes('line 2 ```'), 'only the last 3 non-empty lines of each excerpt are included');
  assert.ok(noisy.markdown_receipt.includes('````text\n# fail-before'), 'fenced block widens when excerpt contains triple backticks');
  const hostile = await proveCheckout({cwd: scratch({'src/`[x](evil.invalid)`.cjs': FIXED,
    'test/`evil`.test.cjs': 'const {add} = require("../src/`[x](evil.invalid)`.cjs");\nprocess.exit(add(2, 3) === 5 ? 0 : 1);\n'}).dir,
    base: 'main', command: [NODE, 'test/`evil`.test.cjs'], env});
  assert.equal(hostile.verdict, 'proven');
  assert.match(hostile.markdown_receipt, /- Test files \(`1`\): `test\/'evil'\.test\.cjs`/);
  assert.match(hostile.markdown_receipt, /- Implementation files \(`1`\): `src\/'\[x\]\(evil\.invalid\)'\.cjs`/);
  assert.ok(hostile.markdown_receipt.includes(`- Reproduce: \`\`${UVX_COMMAND} prove --base main -- ${hostile.test_command}\`\`\n`));
  assert.ok(hostile.markdown_receipt.includes('# fail-before (exit 1,'));
  assert.equal(worktrees(git), 1);
  assert.deepEqual([git('rev-parse', 'HEAD'), git('status', '--porcelain')], [head, status]);
  assert.equal(fs.readFileSync(path.join(dir, 'scratch.txt'), 'utf8'), 'uncommitted work\n');
});

test('a tautological test passes without the change; a broken fix fails with it; a conflict with the moved base is reported', {skip}, async () => {
  const taut = await prove(scratch({'src/calc.cjs': `${BUGGY}// tidied\n`, 'test/calc.test.cjs': 'console.log("ok");\n'}).dir);
  assert.deepEqual([taut.verdict, taut.exit_code, taut.fail_before.exit_code, taut.pass_after], ['tautological_test', 1, 0, null]);
  assert.match(taut.markdown_receipt, /`TAUTOLOGICAL_TEST`.*Fail-before `exit 0` -> Pass-after `not run`/);
  const broken = await prove(scratch({'src/calc.cjs': 'exports.add = (a, b) => a * b;\n', 'test/calc.test.cjs': CHECK}).dir);
  assert.deepEqual([broken.verdict, broken.exit_code, broken.fail_before.exit_code, broken.pass_after.exit_code], ['fix_failed', 1, 1, 1]);
  assert.match(broken.pass_after.excerpt, /add\(2, 3\) is 6$/);
  const {dir, git} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': CHECK}, {'src/calc.cjs': 'exports.add = (a, b) => b - a;\n'});
  const conflict = await prove(dir);
  assert.deepEqual([conflict.verdict, conflict.exit_code, conflict.fail_before.exit_code, conflict.pass_after], ['merge_conflict', 1, 1, null]);
  assert.equal(worktrees(git), 1);
  assert.equal(git('status', '--porcelain'), '');
});

test('nothing to prove: no test change (unless named), only tests, no commit; named files must be in the change', {skip}, async () => {
  const {dir} = scratch({'src/calc.cjs': FIXED, 'checks/verify.cjs': CHECK});
  const none = await prove(dir, {command: [NODE, 'checks/verify.cjs']});
  assert.deepEqual([none.verdict, none.exit_code, none.test_files, none.fail_before, none.preflight], ['no_test_changes', 2, [], null, null]);
  const named = await prove(dir, {command: [NODE, 'checks/verify.cjs'], testFiles: ['.\\checks\\verify.cjs']});
  assert.deepEqual([named.verdict, named.test_files, named.impl_files], ['proven', ['checks/verify.cjs'], ['src/calc.cjs']]);
  await assert.rejects(prove(dir, {testFiles: ['test/missing.test.cjs']}), {code: 'invalid_field', message: /is not a file this change touches/});
  const onlyTests = await prove(scratch({'test/calc.test.cjs': CHECK}).dir);
  assert.deepEqual([onlyTests.verdict, onlyTests.exit_code, onlyTests.impl_files], ['no_impl_changes', 2, []]);
  const empty = await prove(scratch(null, null).dir);
  assert.deepEqual([empty.verdict, empty.exit_code, empty.merge_base_sha === empty.head_sha], ['empty_diff', 2, true]);
  assert.match(empty.markdown_receipt, /`EMPTY_DIFF`.*Security `not run`$/);
});

test('a deleted test file is gone in the fail-before run; a blocked preflight runs nothing', {skip}, async () => {
  const {dir} = scratch(null);
  const git = (...args) => execFileSync('git', args, {cwd: dir, stdio: 'ignore'});
  git('checkout', '-q', 'main');
  fs.mkdirSync(path.join(dir, 'test'));
  fs.writeFileSync(path.join(dir, 'test/legacy.test.cjs'), 'process.exit(0);\n');
  git('add', '-A');
  git('commit', '-q', '-m', 'legacy');
  git('checkout', '-q', '-b', 'swap');
  fs.rmSync(path.join(dir, 'test/legacy.test.cjs'));
  fs.writeFileSync(path.join(dir, 'test/calc.test.cjs'), `console.log("legacy " + require("fs").existsSync("test/legacy.test.cjs"));\n${CHECK}`);
  fs.writeFileSync(path.join(dir, 'src/calc.cjs'), FIXED);
  git('add', '-A');
  git('commit', '-q', '-m', 'swap');
  const r = await prove(dir, {base: 'main'});
  assert.deepEqual([r.verdict, r.test_files], ['proven', ['test/calc.test.cjs', 'test/legacy.test.cjs']]);
  assert.match(r.fail_before.excerpt, /^legacy false$/m);
  const blocked = await prove(scratch({'src/calc.cjs': `${FIXED}const v = ev${'al'}(process.argv[2]);\n`, 'test/calc.test.cjs': CHECK}).dir);
  assert.deepEqual([blocked.verdict, blocked.exit_code, blocked.fail_before, blocked.preflight.verdict], ['blocked_preflight', 1, null, 'blocked_security']);
});

test('credentials never reach the tests or the excerpt; ANSI codes, controls and non-ASCII are cleaned', {skip}, async () => {
  const token = `gh${'p_'}${'A1b2C3d4'.repeat(5)}`, key = `sk-${'proj-'}${'Zy9xW8'.repeat(7)}`;
  const script = ['const shown = ["GITHUB_TOKEN", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "MY_DB_PASSWORD", "DJANGO_SECRET_KEY", "PGPASSWD",',
    '  "GOOGLE_APPLICATION_CREDENTIALS", "GIT_DIR"].filter(k => k in process.env);', 'console.log("tokenizer " + process.env.TOKENIZER_PATH);',
    'console.log("env " + JSON.stringify(shown) + " ci=" + process.env.CI + " color=" + process.env.NO_COLOR + " prompt=" + process.env.GIT_TERMINAL_PROMPT);',
    'console.log("leak " + process.env.LEAKY);', 'console.log("pattern " + "gh" + "p_" + "Q7".repeat(18));',
    'console.log("\\x1b[31mred\\x1b[0m bell\\x07 caf" + String.fromCharCode(233));', CHECK].join('\n');
  const {dir} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': script});
  const secretEnv = {...env, GITHUB_TOKEN: token, OPENAI_API_KEY: key, AWS_SECRET_ACCESS_KEY: `aws-${'k'.repeat(30)}`, MY_DB_PASSWORD: `pw-${'x'.repeat(20)}`,
    DJANGO_SECRET_KEY: 'dj', PGPASSWD: 'pg', GOOGLE_APPLICATION_CREDENTIALS: 'creds.json', TOKENIZER_PATH: 'kept', LEAKY: token,
    GIT_DIR: path.join(dir, 'nowhere')};
  const r = await prove(dir, {env: secretEnv, command: [NODE, 'test/calc.test.cjs', key]});
  assert.equal(r.verdict, 'proven');
  for (const s of [r.fail_before, r.pass_after]) {
    assert.match(s.excerpt, /^env \[\] ci=1 color=1 prompt=0$/m);
    assert.match(s.excerpt, /^leak \[REDACTED\]$/m);
    assert.match(s.excerpt, /^tokenizer kept$/m, 'TOKENIZER_PATH only starts like a credential');
    assert.match(s.excerpt, /^pattern \[REDACTED\]$/m);
    assert.match(s.excerpt, /^red bell caf\[U\+00E9\]$/m);
    assert.ok(!s.excerpt.includes(token) && !s.excerpt.includes(key) && !/gh[p]_/.test(s.excerpt));
  }
  assert.equal(r.test_command, `${NODE} test/calc.test.cjs [REDACTED]`);
  assert.ok(!JSON.stringify(r).includes(token) && !JSON.stringify(r).includes(key));
});

test('the timeout kills the whole process tree, before or after the change', {skip}, async () => {
  const beat = path.join(tmpDir('gitbills-proof-beat-'), 'beat');
  const hang = ['const {spawn} = require("child_process");',
    'spawn(process.execPath, ["-e", "setInterval(() => require(\'fs\').appendFileSync(process.env.BEAT, \'x\'), 50)"], {stdio: "ignore"});',
    'setInterval(() => {}, 1000);'].join('\n');
  const {dir, git} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': hang});
  const r = await prove(dir, {timeout: 3, env: {...env, BEAT: beat}});
  assert.deepEqual([r.verdict, r.exit_code, r.fail_before.timed_out, r.fail_before.exit_code, r.pass_after], ['timeout_before', 1, true, null, null]);
  assert.match(r.markdown_receipt, /Fail-before `timeout`/);
  const size = fs.statSync(beat).size;
  assert.ok(size > 0, 'the grandchild ran');
  await new Promise(resolve => setTimeout(resolve, 500));
  assert.equal(fs.statSync(beat).size, size, 'and is dead');
  assert.equal(worktrees(git), 1);
  const after = await prove(scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': `${CHECK.replace('process.exit(add(2, 3) === 5 ? 0 : 1);',
    'if (add(2, 3) === 5) setInterval(() => {}, 1000); else process.exit(1);')}`}).dir, {timeout: 2});
  assert.deepEqual([after.verdict, after.fail_before.exit_code, after.pass_after.timed_out], ['timeout_after', 1, true]);
});

test('bad options are refused before anything runs', {skip}, async () => {
  const {dir} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': CHECK});
  for (const [o, re] of [[{command: 'node test/calc.test.cjs'}, /command must be/], [{command: []}, /command must be/],
    [{command: Array(33).fill('x')}, /command must be/], [{command: ['node', 'a\0b']}, /command must be/], [{timeout: 0}, /timeout/],
    [{timeout: 601}, /timeout/], [{timeout: 1.5}, /timeout/], [{testFiles: 'test/calc.test.cjs'}, /test_files/], [{base: '--all'}, /base/],
    [{base: 'a..b'}, /base/], [{base: 5}, /base/], [{command: ['no-such-program-gitbills']}, /was not found on PATH/],
    [{shellCommand: 'echo', command: [NODE]}, /command must be/]]) {
    await assert.rejects(prove(dir, o), {message: re}, JSON.stringify(o));
  }
  await assert.rejects(prove(dir, {base: 'nope'}), {code: 'git_failed', message: /nope is not a commit here/});
  await assert.rejects(prove(dir, {repo: 'not a repo'}), {code: 'invalid_repo'});
});

test('gitbills prove: argv after --, --test through the shell, repeatable --test-file, views and exit codes', {skip}, async () => {
  const {dir} = scratch({'src/calc.cjs': FIXED, 'checks/verify.cjs': CHECK, 'test/calc.test.cjs': CHECK});
  const run = async argv => {
    const out = [], err = [];
    const code = await main(argv, {out: s => out.push(s), err: s => err.push(s), cwd: dir, env});
    return {code, out: out.join('\n'), err: err.join('\n')};
  };
  const json = await run(['prove', '--base', 'main', '--json', '--test-file', 'checks/verify.cjs', '--test-file=test/calc.test.cjs', '--', NODE,
    'test/calc.test.cjs']);
  assert.equal(json.code, 0, json.err);
  assert.deepEqual(JSON.parse(json.out).test_files, ['checks/verify.cjs', 'test/calc.test.cjs']);
  const shellCmd = `"${NODE}" test/calc.test.cjs`;
  const md = await run(['prove', '--base=main', '--repo', 'octo/repo', '--markdown', '--test', shellCmd]);
  assert.equal(md.code, 0, md.err);
  assert.match(md.out, /^\*\*GitBills Execution Proof \(`gitbills-proof\/1`\):\*\* `PROVEN`/);
  assert.match(md.out, /<details><summary>Execution details &amp; reproduction \(gitbills-proof\/1\)<\/summary>/);
  assert.ok(md.out.includes(`- Reproduce: \`${UVX_COMMAND} prove --base main --test ${JSON.stringify(shellCmd)}\``));
  assert.ok(md.out.includes('- Queue & receipt: https://gitbills.com/octo/repo\n\n```text\n'));
  assert.match(md.out, /# fail-before \(exit 1, [0-9]+\.[0-9]s\)\nadd\(2, 3\) is -1\n# pass-after \(exit 0, [0-9]+\.[0-9]s\)\nadd\(2, 3\) is 5\n```\n\n<\/details>$/);
  const term = await run(['prove', '--base', 'main', '--timeout', '30', '--', NODE, 'test/calc.test.cjs']);
  assert.equal(term.code, 0, term.err);
  assert.match(term.out, /^GitBills Execution Proof \(gitbills-proof\/1\): PROVEN at commit [0-9a-f]{12} on base [0-9a-f]{12} \| Fail-before exit 1/);
  assert.ok(!term.out.includes('<details>'), 'terminal output has no HTML details block');
  assert.match(term.out, /\n  Fail-before:\n    \| add\(2, 3\) is -1\n  Pass-after:\n    \| add\(2, 3\) is 5$/);
  const passed = await run(['prove', '--base', 'main', '--', NODE, 'checks/verify.cjs', '--json']);
  assert.equal(passed.code, 0, 'what follows -- belongs to the program, even --json');
  assert.match(passed.out, /^GitBills Execution Proof/);
  for (const argv of [['prove'], ['prove', '--test', 'x', '--', 'y'], ['prove', '--timeout', '0', '--', 'x'], ['prove', '--timeout', 'abc', '--', 'x'],
    ['prove', '--json', '--markdown', '--', 'x'], ['prove', 'stray', '--', 'x'], ['prove', '--'], ['prove', '--base', 'nope', '--', NODE]]) {
    const r = await run(argv);
    assert.equal(r.code, 2, `${argv.join(' ')}: ${r.err}`);
    assert.match(r.err, /^gitbills prove: /);
  }
  assert.equal((await run(['prove', '--help'])).code, 0);
});

test('Windows: a .cmd shim on PATH runs through cmd.exe with quoted arguments; an argument cmd.exe would expand is refused',
  {skip: (process.platform !== 'win32' && 'Windows only') || skip}, async () => {
    const {dir} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': `console.log("args " + JSON.stringify(process.argv.slice(2)));\n${CHECK}`});
    const bin = tmpDir('gitbills-proof-bin-');
    fs.writeFileSync(path.join(bin, 'nodeshim.cmd'), `@"${NODE}" %*\r\n`);
    const shimEnv = {...env, PATH: `${bin}${path.delimiter}${env.PATH ?? env.Path}`};
    delete shimEnv.Path;
    const r = await prove(dir, {env: shimEnv, command: ['nodeshim', 'test/calc.test.cjs', 'a b', 'c&d', 'e^f', 'g\\']});
    assert.equal(r.verdict, 'proven');
    assert.match(r.pass_after.excerpt, /^args \["a b","c&d","e\^f","g\\\\"\]$/m);
    await assert.rejects(prove(dir, {env: shimEnv, command: ['nodeshim', 'test/calc.test.cjs', '%PATH%']}), {code: 'invalid_field'});
  });

test('gitbills_prove over MCP: argv only, an absolute cwd, the same answer from the Node and Python servers', {skip}, async () => {
  const {dir} = scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': CHECK});
  const call = async args => (await handleMcpMessage({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'gitbills_prove', arguments: args}},
    {env})).result;
  for (const [args, re] of [[{cwd: dir, command: 'node test/calc.test.cjs'}, /command must be/], [{cwd: 'relative', command: [NODE]}, /cwd must be/],
    [{cwd: dir, command: [NODE], shell: 'echo'}, /Unknown argument shell/], [{cwd: dir}, /command must be/]]) {
    const r = await call(args);
    assert.equal(r.isError, true);
    assert.equal(r.structuredContent.error, 'invalid_field');
    assert.match(r.structuredContent.message, re);
  }
  const ok = await call({cwd: dir, command: [NODE, 'test/calc.test.cjs'], base: 'main', timeout: 60});
  assert.equal(ok.isError, false);
  assert.equal(ok.structuredContent.verdict, 'proven');
  assert.deepEqual(JSON.parse(ok.content[0].text), ok.structuredContent);
  const py = pythonCmd();
  if (!py) return;
  const session = [{jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'gitbills_prove', arguments: {cwd: dir, command: [NODE, 'test/calc.test.cjs'],
    base: 'main'}}}, {jsonrpc: '2.0', id: 2, method: 'tools/call', params: {name: 'gitbills_prove', arguments: {cwd: dir, command: [NODE, 'x'], base: 'main',
    test_files: ['nope.js']}}}].map(m => JSON.stringify(m)).join('\n') + '\n';
  const n = await serve(NODE, [path.join(ROOT, 'bin/gitbills.js'), 'mcp'], session);
  const p = await serve(py, ['-B', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); from gitbills.cli import main; raise SystemExit(main(sys.argv[2:]))',
    path.join(ROOT, 'python'), 'mcp'], session);
  const timeless = s => s.replace(/(\\?"duration_ms\\?":)[0-9]+/g, '$1X').replace(/([0-9]+\.[0-9])s\)/g, 'X.Xs)');
  assert.equal(timeless(p), timeless(n));
  assert.match(n, /\\"verdict\\":\\"proven\\"/);
});

test('the Node and Python CLIs print the same proof, verdict for verdict', {skip: skip || (!pythonCmd() && 'python is not installed')}, async () => {
  const cases = [scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': CHECK}), scratch({'src/calc.cjs': `${BUGGY}// x\n`, 'test/calc.test.cjs': CHECK.replace(
    'process.exit(add(2, 3) === 5 ? 0 : 1);', '')}), scratch({'src/calc.cjs': FIXED}), scratch({'src/calc.cjs': FIXED, 'test/calc.test.cjs': CHECK},
    {'src/calc.cjs': 'exports.add = (a, b) => b - a;\n'})];
  for (const [i, {dir}] of cases.entries()) {
    for (const view of i ? ['--json'] : ['--json', '--markdown', null]) {
      const argv = ['prove', '--base', 'main', ...(i === 0 && view === '--markdown' ? ['--repo', 'octo/repo'] : []), ...(view ? [view] : []), '--', NODE, 'test/calc.test.cjs'];
      // One after the other: two runs at once in one checkout would each prune worktrees while the other works.
      const n = await cli(NODE, [path.join(ROOT, 'bin/gitbills.js'), ...argv], dir);
      const p = await cli(pythonCmd(), ['-B', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); from gitbills.cli import main; raise SystemExit(main(sys.argv[2:]))',
        path.join(ROOT, 'python'), ...argv], dir);
      const timeless = s => s.replace(/("duration_ms": )[0-9]+/g, '$1X').replace(/([0-9]+\.[0-9])s\)/g, 'X.Xs)');
      assert.deepEqual([p.code, timeless(p.out)], [n.code, timeless(n.out)], `${dir} ${view}`);
    }
  }
});

function serve(cmd, args, input) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, {env, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true});
    const out = [];
    p.stdout.on('data', d => out.push(d));
    p.on('error', reject).on('close', () => resolve(Buffer.concat(out).toString('latin1')));
    p.stdin.end(input);
  });
}

function cli(cmd, args, cwd) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, {cwd, env, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true});
    const out = [];
    p.stdout.on('data', d => out.push(d));
    p.on('error', reject).on('close', code => resolve({code, out: Buffer.concat(out).toString('utf8').replace(/\r\n/g, '\n')}));
  });
}

function pythonCmd() {
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      const v = execFileSync(c, ['-c', 'import sys; print(sys.version_info >= (3, 10))'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      if (v.trim() === 'True') return c;
    } catch { /* try the next */ }
  }
  return null;
}
