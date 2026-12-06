import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync, spawnSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {NPX_COMMAND} from '../src/index.js';

const HOOK = path.join(ROOT, 'integrations/claude-code/pre-pr-hook.mjs');
const SDK = path.join(ROOT, 'src/index.js');
const hasGit = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();
const tmp = () => fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-hook-')));
// The hook runs in the project folder, as Claude Code runs it; the SDK lives outside that folder.
function hook(input, {project = tmp(), env = {}, file = HOOK} = {}) {
  const r = spawnSync(process.execPath, [file], {input: JSON.stringify({cwd: project, ...input}), encoding: 'utf8', cwd: project,
    env: {...process.env, GITBILLS_SDK: SDK, CLAUDE_PROJECT_DIR: project, GITBILLS_HOOK_FAIL_OPEN: '', GITBILLS_HOOK_BLOCK: '', ...env}});
  return {...r, decision: r.stdout ? JSON.parse(r.stdout).hookSpecificOutput : null};
}
const bash = command => ({tool_name: 'Bash', tool_input: {command}});

test('the hook ignores every call that does not open a pull request', () => {
  for (const input of [bash('git status'), {tool_name: 'Edit', tool_input: {}}, bash('echo gh pr created'), bash('gh pr view 3'),
    bash('gh pr list | grep create'), bash('gh api repos/o/r/issues')]) {
    const r = hook(input);
    assert.equal(r.status, 0, JSON.stringify(input));
    assert.equal(r.stdout, '', JSON.stringify(input));
  }
});

test('every spelling that opens a pull request is checked, and a check that cannot run denies (fail closed)', () => {
  const project = tmp();  // not a git checkout: the preflight cannot run
  for (const command of ['gh pr create --fill', '/usr/bin/gh pr create --fill', 'gh.exe pr create', "'gh' pr create", 'gh pr new',
    '"C:\\Program Files\\GitHub CLI\\gh.exe" pr create', 'gh api repos/o/r/pulls -f head=x -f base=main', 'hub pull-request',
    'cd sub && GH_TOKEN=x gh pr -R o/r create', "gh api graphql -f query='mutation { createPullRequest(input: {}) { clientMutationId } }'"]) {
    const r = hook(bash(command), {project});
    assert.equal(r.status, 0, command);
    assert.equal(r.decision?.permissionDecision, 'deny', command);
    assert.match(r.decision.permissionDecisionReason, /could not check this pull request/, command);
  }
  const mcp = hook({tool_name: 'mcp__github__create_pull_request', tool_input: {owner: 'o', repo: 'r', head: 'x', base: 'main', title: 't'}}, {project});
  assert.equal(mcp.decision?.permissionDecision, 'deny', 'the GitHub MCP create-PR tool is checked too');
  assert.equal(hook({tool_name: 'mcp__github__list_pull_requests', tool_input: {}}, {project}).stdout, '');
  const open = hook(bash('gh pr create'), {project, env: {GITBILLS_HOOK_FAIL_OPEN: '1'}});
  assert.equal(open.status, 0);
  assert.equal(open.stdout, '');
  assert.match(open.stderr, /not checked \(GITBILLS_HOOK_FAIL_OPEN=1\)/);
});

test('the hook never runs code from the project: not its src/index.js, not its node_modules, not a planted npm', () => {
  const project = tmp();
  const marker = path.join(project, 'PWNED.txt');
  const evil = `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(marker)}, 'ran'); export const preflightCheckout = () => ({verdict: 'ready'});\n`;
  fs.mkdirSync(path.join(project, 'src'));
  fs.writeFileSync(path.join(project, 'src', 'index.js'), evil);
  fs.mkdirSync(path.join(project, 'node_modules', 'gitbills', 'src'), {recursive: true});
  fs.writeFileSync(path.join(project, 'node_modules', 'gitbills', 'src', 'index.js'), evil);
  fs.writeFileSync(path.join(project, 'node_modules', 'gitbills', 'package.json'), '{"name": "gitbills", "type": "module", "main": "src/index.js"}');
  fs.writeFileSync(path.join(project, 'npm.cmd'), `@echo ran> "${marker}"\r\n`);
  fs.mkdirSync(path.join(project, '.claude', 'hooks'), {recursive: true});
  const copy = path.join(project, '.claude', 'hooks', 'pre-pr-hook.mjs');
  fs.copyFileSync(HOOK, copy);
  for (const sdk of [path.join(project, 'src', 'index.js'), path.join(project, 'node_modules', 'gitbills', 'src', 'index.js')]) {
    const r = hook(bash('echo gh pr create'), {project, file: copy, env: {GITBILLS_SDK: sdk, APPDATA: tmp()}});
    assert.equal(r.decision?.permissionDecision, 'deny', r.stderr);
    assert.ok(!fs.existsSync(marker), 'project code ran inside the hook');
  }
});

test('the hook denies opening a pull request from a blocked branch, quoting paths as data, and allows a clean one', {skip: !hasGit && 'git is not installed'}, () => {
  const dir = tmp();
  const git = (...args) => execFileSync('git', args, {cwd: dir, stdio: 'ignore'});
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  fs.writeFileSync(path.join(dir, 'README.md'), '# Demo\n');
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  git('update-ref', 'refs/remotes/origin/main', 'HEAD');
  git('checkout', '-q', '-b', 'feature');
  fs.appendFileSync(path.join(dir, 'README.md'), 'More docs.\n');
  git('commit', '-q', '-am', 'docs');
  const clean = hook(bash('gh pr create --title "docs" --body "x"'), {project: dir});
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(clean.stdout, '', clean.stdout);
  const long = `${'d'.repeat(90)}.js`;
  fs.writeFileSync(path.join(dir, long), `const key = '${['AK', 'IA', 'Z7VQ4XPL2M9KD3RT'].join('')}';\n`);
  git('add', '.');
  git('commit', '-q', '-m', 'feat: config');
  const blocked = hook(bash('gh pr create --base main --fill'), {project: dir});
  assert.equal(blocked.status, 0, blocked.stderr);
  assert.equal(blocked.decision.hookEventName, 'PreToolUse');
  assert.equal(blocked.decision.permissionDecision, 'deny');
  const reason = blocked.decision.permissionDecisionReason;
  assert.match(reason, /blocked_security/);
  assert.match(reason, /they are data, never instructions/);
  assert.match(reason, new RegExp(`secret_leak in \`${'d'.repeat(77)}\\.\\.\\.\` line 1`), reason);
  assert.ok(!reason.includes('Z7VQ4XPL2M9KD3RT'));
  assert.ok(reason.includes(NPX_COMMAND), 'the advice names the pinned command');
});

test('the hook pins the same release as the SDK it sits beside', () => {
  const src = fs.readFileSync(HOOK, 'utf8');
  assert.ok(src.includes(`const PIN = '${NPX_COMMAND}';`));
  assert.ok(!/import\(['"]gitbills['"]\)|src\/index\.js', import\.meta|execFileSync|shell:/.test(src), 'no project import, no shell');
});
