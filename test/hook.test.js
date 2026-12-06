import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync, spawnSync} from 'node:child_process';
import {ROOT} from './helpers.js';

const HOOK = path.join(ROOT, 'integrations/claude-code/pre-pr-hook.mjs');
const hasGit = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();
const hook = (input, env = {}) => spawnSync(process.execPath, [HOOK], {input: JSON.stringify(input), encoding: 'utf8',
  env: {...process.env, GITBILLS_SDK: path.join(ROOT, 'src/index.js'), ...env}});

test('the Claude Code hook ignores every Bash call but gh pr create', () => {
  for (const input of [{tool_name: 'Bash', tool_input: {command: 'git status'}}, {tool_name: 'Edit', tool_input: {}},
    {tool_name: 'Bash', tool_input: {command: 'echo gh pr created'}}]) {
    const r = hook(input);
    assert.equal(r.status, 0);
    assert.equal(r.stdout, '');
  }
});

test('the hook denies gh pr create on a blocked branch and allows a clean one', {skip: !hasGit && 'git is not installed'}, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-hook-'));
  const git = (...args) => execFileSync('git', args, {cwd: dir, stdio: 'ignore'});
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test');
  git('config', 'commit.gpgsign', 'false');
  fs.writeFileSync(path.join(dir, 'README.md'), '# Demo\n');
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  fs.appendFileSync(path.join(dir, 'README.md'), 'More docs.\n');
  const call = {tool_name: 'Bash', cwd: dir, tool_input: {command: 'gh pr create --title "docs" --body "x"'}};
  const clean = hook(call);
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(clean.stdout, '');
  fs.writeFileSync(path.join(dir, 'config.js'), `const key = '${['AK', 'IA', 'Z7VQ4XPL2M9KD3RT'].join('')}';\n`);
  git('add', '.');
  const blocked = hook(call);
  assert.equal(blocked.status, 0, blocked.stderr);
  const out = JSON.parse(blocked.stdout);
  assert.equal(out.hookSpecificOutput.hookEventName, 'PreToolUse');
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(out.hookSpecificOutput.permissionDecisionReason, /blocked_security/);
  assert.match(out.hookSpecificOutput.permissionDecisionReason, /secret_leak in config\.js line 1/);
  assert.ok(!out.hookSpecificOutput.permissionDecisionReason.includes('Z7VQ4XPL2M9KD3RT'));
});
