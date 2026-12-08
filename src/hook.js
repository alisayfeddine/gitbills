// Git hook installer, uninstaller and status (python/gitbills/hook.py is its twin).
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {GIT_ENV, findExecutable, findRepoRoot, safeReadFile} from './local.js';
import {decodeUtf8, displayText, fail} from './text.js';
import {NPX_COMMAND, UVX_COMMAND} from './version.js';

export const HOOK_PROTOCOL = 'gitbills-hook/1';
export const HOOK_MARKER = '# gitbills-managed-hook/1';
export const HOOK_TYPES = Object.freeze(['pre-push', 'pre-commit']);
const MARKER_RE = /(?:^|\r?\n)# gitbills-managed-hook\/1(?:\r?\n|$)/;
const HOOK_GIT_PRE = Object.freeze(['-c', 'core.fsmonitor=false', '-c', 'diff.autoRefreshIndex=false']);
const localTarget = p => Boolean(p) && !/^[\\/]{2}|[?*\0]/.test(p)
  && !(process.platform === 'win32' && p.replace(/^[A-Za-z]:/, '').includes(':'));

function cleanHookType(hook) {
  if (hook === undefined || hook === null) return 'pre-push';
  if (typeof hook === 'string' && HOOK_TYPES.includes(hook)) return hook;
  return fail('invalid_options', '--hook must be pre-push or pre-commit');
}

/** The POSIX shell hook script (# gitbills-managed-hook/1) for pre-push or pre-commit. */
export function renderHookScript(hook = 'pre-push') {
  const kind = cleanHookType(hook);
  const bin = 'gitbills';
  const bypass = kind === 'pre-commit' ? 'git commit --no-verify' : 'git push --no-verify';
  return [
    '#!/bin/sh',
    HOOK_MARKER,
    `if command -v ${bin} >/dev/null 2>&1; then`,
    `  out=$(${bin} preflight </dev/null 2>&1)`,
    '  rc=$?',
    'elif command -v uvx >/dev/null 2>&1; then',
    `  out=$(${UVX_COMMAND} preflight </dev/null 2>&1)`,
    '  rc=$?',
    'elif command -v npx >/dev/null 2>&1; then',
    `  out=$(${NPX_COMMAND} preflight </dev/null 2>&1)`,
    '  rc=$?',
    'else',
    '  exit 0',
    'fi',
    'if [ "$rc" -eq 0 ]; then',
    '  printf \'%s\\n\' "$out"',
    '  exit 0',
    'fi',
    'if [ "$rc" -eq 1 ]; then',
    '  printf \'%s\\n\' "$out" >&2',
    `  echo "gitbills hook: blocked by preflight (bypass: ${bypass})" >&2`,
    '  exit 1',
    'fi',
    'exit 0',
    '',
  ].join('\n');
}

function refuseIfLink(p, label) {
  let st;
  try { st = fs.lstatSync(p); } catch (e) {
    if (e?.code === 'ENOENT') return null;
    return fail('git_failed', `${label} cannot be inspected`);
  }
  if (st.isSymbolicLink()) return fail('git_failed', `${label} is a symbolic link or junction (refused)`);
  return st;
}

function checkNoLinkBetween(top, target, label) {
  if (!top) return;
  const win = process.platform === 'win32';
  const rel = path.relative(win ? top.toLowerCase() : top, win ? target.toLowerCase() : target);
  if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) return;
  let cur = top;
  for (const seg of path.relative(top, target).split(path.sep)) {
    if (!seg || seg === '.') continue;
    cur = path.join(cur, seg);
    refuseIfLink(cur, label);
  }
}

/** Resolve the git hooks directory via `git rev-parse --git-path hooks` without running hooks, refusing symlinks/junctions. */
export function resolveHooksDir({cwd = process.cwd(), env = process.env} = {}) {
  const workDir = path.resolve(cwd);
  let workSt;
  try { workSt = fs.statSync(workDir); } catch { workSt = null; }
  if (!workSt || !workSt.isDirectory()) fail('invalid_options', `${displayText(cwd, 200)} is not a folder`);
  const root = findRepoRoot(workDir);
  if (root) refuseIfLink(path.join(root, '.git'), '.git');
  const git = findExecutable('git', env, [workDir, root ?? workDir, process.cwd()]);
  if (!git) fail('git_failed', 'git was not found on PATH (outside this checkout)');
  let raw;
  try {
    const bytes = execFileSync(git, [...HOOK_GIT_PRE, 'rev-parse', '--git-dir', '--git-common-dir', '--git-path', 'hooks'], {
      cwd: workDir, env: {...env, ...GIT_ENV}, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 65_536,
      timeout: 30_000, windowsHide: true, shell: false,
    });
    raw = decodeUtf8(bytes);
  } catch {
    fail('git_failed', 'not a git repository (or git rev-parse failed)');
  }
  const lines = raw.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
  if (lines.length !== 3 || lines.some(l => !localTarget(l.trim()))) {
    fail('git_failed', 'could not resolve local git hooks directory');
  }
  const gitDir = path.resolve(workDir, lines[0].trim());
  const commonDir = path.resolve(workDir, lines[1].trim());
  const hooksDir = path.resolve(workDir, lines[2].trim());
  if (!localTarget(gitDir) || !localTarget(commonDir) || !localTarget(hooksDir)) {
    fail('git_failed', 'refusing non-local git hooks directory');
  }
  refuseIfLink(gitDir, 'git directory');
  refuseIfLink(commonDir, 'git common directory');
  checkNoLinkBetween(root, hooksDir, 'git hooks directory');
  checkNoLinkBetween(commonDir, hooksDir, 'git hooks directory');
  const parentSt = refuseIfLink(path.dirname(hooksDir), 'git hooks parent directory');
  if (parentSt && !parentSt.isDirectory()) fail('git_failed', 'git hooks parent path is not a directory');
  const hooksSt = refuseIfLink(hooksDir, 'git hooks directory');
  if (hooksSt && !hooksSt.isDirectory()) fail('git_failed', 'git hooks path is not a directory');
  return {hooksDir, exists: Boolean(hooksSt)};
}

function inspectHookFile(hooksDir, hook) {
  const hookPath = path.join(hooksDir, hook);
  const st = refuseIfLink(hookPath, `${hook} hook`);
  if (!st) return {hookPath, state: 'not_installed'};
  if (!st.isFile()) fail('git_failed', `${hook} hook path is not a regular file`);
  const r = safeReadFile(hookPath, 65_536);
  if (r.error === 'too_large') return {hookPath, state: 'unmanaged_hook'};
  if (r.error) fail('git_failed', `${hook} hook cannot be read safely`);
  const text = decodeUtf8(r.bytes);
  return {hookPath, state: MARKER_RE.test(text) ? 'installed' : 'unmanaged_hook'};
}

export function hookStatus({cwd = process.cwd(), hook = 'pre-push', env = process.env} = {}) {
  const kind = cleanHookType(hook);
  const {hooksDir, exists} = resolveHooksDir({cwd, env});
  if (!exists) return {protocol: HOOK_PROTOCOL, hook: kind, path: path.join(hooksDir, kind), status: 'not_installed'};
  const {hookPath, state} = inspectHookFile(hooksDir, kind);
  return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: state};
}

export function installHook({cwd = process.cwd(), hook = 'pre-push', force = false, env = process.env} = {}) {
  const kind = cleanHookType(hook);
  const {hooksDir, exists} = resolveHooksDir({cwd, env});
  if (!exists) {
    const parentSt = refuseIfLink(path.dirname(hooksDir), 'git hooks parent directory');
    if (!parentSt || !parentSt.isDirectory()) fail('git_failed', 'git hooks parent directory does not exist');
    fs.mkdirSync(hooksDir, {mode: 0o755});
  }
  const dirSt = refuseIfLink(hooksDir, 'git hooks directory');
  if (!dirSt || !dirSt.isDirectory()) fail('git_failed', 'git hooks path is not a directory');
  const {hookPath, state} = inspectHookFile(hooksDir, kind);
  if (state === 'unmanaged_hook' && !force) {
    return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: 'unmanaged_hook'};
  }
  const script = Buffer.from(renderHookScript(kind), 'utf8');
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW ?? 0);
  let fd;
  try { fd = fs.openSync(hookPath, flags, 0o755); } catch { fail('git_failed', `could not write ${kind} hook`); }
  try {
    const now = fs.fstatSync(fd);
    if (!now.isFile()) fail('git_failed', `${kind} hook path is not a regular file`);
    fs.writeSync(fd, script, 0, script.length, 0);
  } finally {
    fs.closeSync(fd);
  }
  try { fs.chmodSync(hookPath, 0o755); } catch { /* Windows mode bits */ }
  return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: 'installed'};
}

export function uninstallHook({cwd = process.cwd(), hook = 'pre-push', env = process.env} = {}) {
  const kind = cleanHookType(hook);
  const {hooksDir, exists} = resolveHooksDir({cwd, env});
  const hookPath = path.join(hooksDir, kind);
  if (!exists) return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: 'not_installed'};
  const {state} = inspectHookFile(hooksDir, kind);
  if (state === 'not_installed') return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: 'not_installed'};
  if (state === 'unmanaged_hook') return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: 'unmanaged_hook'};
  const st = refuseIfLink(hookPath, `${kind} hook`);
  if (!st || !st.isFile()) fail('git_failed', `${kind} hook path is not a regular file`);
  fs.unlinkSync(hookPath);
  return {protocol: HOOK_PROTOCOL, hook: kind, path: hookPath, status: 'removed'};
}

export function formatHookTerminal(report, action = 'status') {
  const p = displayText(report.path, 300);
  if (report.status === 'unmanaged_hook') {
    if (action === 'install') return `gitbills hook: unmanaged ${report.hook} hook already exists at ${p} (pass --force to replace it)`;
    if (action === 'uninstall') return `gitbills hook: unmanaged ${report.hook} hook at ${p} was not removed`;
    return `gitbills hook: ${report.hook} is unmanaged_hook (${p})`;
  }
  return `gitbills hook: ${report.hook} is ${report.status} (${p})`;
}
