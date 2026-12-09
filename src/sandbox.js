// Zero-network Linux/WSL bubblewrap (bwrap --unshare-net) kernel sandbox runner.
// Python twin: python/gitbills/sandbox.py.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {findExecutable} from './local.js';
import {displayText, fail, hasLoneSurrogate} from './text.js';

export const SANDBOX_MODES = Object.freeze(['none', 'bwrap']);
export const SANDBOX_CLI_MODES = Object.freeze(['none', 'bwrap', 'auto']);

const SECRET_ENV_RE = /(?:TOKEN|SECRET(?:_KEY)?|ACCESS_KEY|PRIVATE_KEY|API_?KEY|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?)$/i;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const FORBIDDEN_RO_BINDS = new Set(['/', '/etc', '/home', '/root', '/mnt', '/proc', '/sys', '/dev', '/var']);
const PROBE_CACHE = new Map();

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const cleanStr = (s, max = 4096) => typeof s === 'string' && s.length >= 1 && s.length <= max && !s.includes('\0') && !hasLoneSurrogate(s);

function isExecFile(file) {
  try {
    return fs.statSync(file).isFile() && (process.platform === 'win32' || (fs.accessSync(file, fs.constants.X_OK), true));
  } catch {
    return false;
  }
}

function isDir(dir) {
  try {
    return fs.statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

export function findBwrapExecutable(env = process.env) {
  if (process.platform !== 'linux') return null;
  const e = isObj(env) ? env : process.env;
  const hasExplicitPath = Object.hasOwn(e, 'PATH') || Object.hasOwn(e, 'Path') || Object.hasOwn(e, 'path');
  const found = findExecutable('bwrap', e, [], ['']);
  if (found) return found;
  if (!hasExplicitPath && isExecFile('/usr/bin/bwrap')) return '/usr/bin/bwrap';
  return null;
}

function hostSystemMounts() {
  let hasHostUsr = false;
  try {
    hasHostUsr = fs.lstatSync('/usr').isDirectory();
  } catch {
    hasHostUsr = false;
  }
  if (!hasHostUsr) {
    return ['--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib'];
  }
  const args = [];
  for (const sysPath of ['/usr', '/bin', '/lib', '/lib64', '/sbin', '/opt', '/nix']) {
    let st = null;
    try { st = fs.lstatSync(sysPath); } catch { st = null; }
    if (!st) continue;
    if (st.isSymbolicLink()) {
      let target = null;
      try { target = fs.readlinkSync(sysPath); } catch { target = null; }
      if (target && cleanStr(target, 1024)) args.push('--symlink', target, sysPath);
    } else if (st.isDirectory()) {
      args.push('--ro-bind', sysPath, sysPath);
    }
  }
  for (const etcPath of ['/etc/alternatives', '/etc/ld.so.cache']) {
    let st = null;
    try { st = fs.lstatSync(etcPath); } catch { st = null; }
    if (st && (st.isDirectory() || st.isFile())) args.push('--ro-bind', etcPath, etcPath);
  }
  return args;
}

export function hasBwrapSandbox(env = process.env) {
  if (process.platform !== 'linux') return false;
  const bwrap = findBwrapExecutable(env);
  if (!bwrap) return false;
  if (PROBE_CACHE.has(bwrap)) return PROBE_CACHE.get(bwrap);
  const trueBin = isExecFile('/usr/bin/true') ? '/usr/bin/true' : isExecFile('/bin/true') ? '/bin/true' : null;
  if (!trueBin) {
    PROBE_CACHE.set(bwrap, false);
    return false;
  }
  let ok = false;
  try {
    const res = spawnSync(bwrap, ['--unshare-net', ...hostSystemMounts(), '--proc', '/proc', '--dev', '/dev', '--', trueBin], {
      stdio: 'ignore',
      timeout: 2000,
      shell: false,
    });
    ok = res.status === 0;
  } catch {
    ok = false;
  }
  PROBE_CACHE.set(bwrap, ok);
  return ok;
}

export function validateRoBinds(roBinds = []) {
  if (roBinds === null || roBinds === undefined) return [];
  if (!Array.isArray(roBinds) || roBinds.length > 32) {
    fail('invalid_field', 'roBinds must be an array of at most 32 directory paths.');
  }
  const seen = new Set(), out = [];
  for (const raw of roBinds) {
    if (!cleanStr(raw, 4096) || raw.trim() === '') {
      fail('invalid_field', 'each --ro-bind path must be a non-empty directory path.');
    }
    const abs = path.resolve(raw);
    const normPosix = abs.replace(/\\/g, '/').replace(/\/+$/, '') || '/';
    if (FORBIDDEN_RO_BINDS.has(normPosix)) {
      fail('invalid_field', `refusing broad system path ${displayText(raw, 80)} in --ro-bind.`);
    }
    if (!isDir(abs)) {
      fail('invalid_field', `--ro-bind ${displayText(raw, 120)} is not an existing directory.`);
    }
    if (!seen.has(abs)) {
      seen.add(abs);
      out.push(abs);
    }
  }
  return out;
}

export function resolveSandboxMode(sandbox = 'none', env = process.env) {
  const mode = sandbox ?? 'none';
  if (!SANDBOX_CLI_MODES.includes(mode)) {
    fail('invalid_field', `sandbox must be one of ${SANDBOX_CLI_MODES.join(', ')}.`);
  }
  if (mode === 'none') return 'none';
  if (mode === 'auto') return hasBwrapSandbox(env) ? 'bwrap' : 'none';
  if (!hasBwrapSandbox(env)) {
    fail('sandbox_unavailable', 'bwrap --unshare-net kernel sandbox is not available on this host.');
  }
  return 'bwrap';
}

export function wrapBwrapCommand(argv, {worktreeDir, chdir = null, roBinds = [], extraPathDirs = [], envVars = {},
  bwrapPath = null, env = process.env} = {}) {
  if (!Array.isArray(argv) || argv.length < 1 || argv.length > 64 || !argv.every(a => cleanStr(a, 8192))) {
    fail('invalid_field', 'argv must be a non-empty array of strings.');
  }
  if (!cleanStr(worktreeDir, 4096) || !isDir(worktreeDir)) {
    fail('invalid_field', 'worktreeDir must be an existing directory.');
  }
  const absWorktree = path.resolve(worktreeDir);
  const absChdir = chdir !== null && chdir !== undefined
    ? (cleanStr(chdir, 4096) ? path.resolve(chdir) : fail('invalid_field', 'chdir must be a valid directory path.'))
    : absWorktree;
  const exe = bwrapPath !== null && bwrapPath !== undefined
    ? (cleanStr(bwrapPath, 4096) ? bwrapPath : fail('invalid_field', 'bwrapPath must be a non-empty path string.'))
    : findBwrapExecutable(env);
  if (!exe) fail('sandbox_unavailable', 'bwrap executable was not found on PATH.');

  const cleanRo = validateRoBinds(roBinds);
  if (!Array.isArray(extraPathDirs) || extraPathDirs.length > 64 || !extraPathDirs.every(d => cleanStr(d, 4096) && !d.includes(':'))) {
    fail('invalid_field', 'extraPathDirs must be an array of clean directory paths.');
  }
  if (!isObj(envVars)) fail('invalid_field', 'envVars must be an object.');

  const pathList = [];
  const seenPath = new Set();
  for (const p of [...extraPathDirs, '/usr/local/bin', '/usr/bin', '/bin']) {
    if (p && !seenPath.has(p)) {
      seenPath.add(p);
      pathList.push(p);
    }
  }

  const out = [
    exe,
    '--unshare-net',
    '--unshare-pid',
    '--unshare-ipc',
    '--die-with-parent',
    ...hostSystemMounts(),
    '--proc', '/proc',
    '--dev', '/dev',
    '--tmpfs', '/tmp',
    '--tmpfs', '/home',
  ];
  for (const dir of cleanRo) out.push('--ro-bind', dir, dir);
  out.push(
    '--bind', absWorktree, absWorktree,
    '--chdir', absChdir,
    '--clearenv',
    '--setenv', 'HOME', '/tmp',
    '--setenv', 'TMPDIR', '/tmp',
    '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
    '--setenv', 'NO_COLOR', '1',
    '--setenv', 'PATH', pathList.join(':'),
  );
  const reserved = new Set(['HOME', 'TMPDIR', 'PYTHONDONTWRITEBYTECODE', 'NO_COLOR', 'PATH']);
  for (const k of Object.keys(envVars).sort()) {
    const val = envVars[k];
    if (val === undefined || val === null) continue;
    if (!ENV_NAME_RE.test(k) || reserved.has(k) || SECRET_ENV_RE.test(k) || /^GIT_/i.test(k)) {
      fail('invalid_field', `envVars key ${displayText(k, 40)} is not allowed inside bwrap.`);
    }
    const strVal = String(val);
    if (strVal.includes('\0') || hasLoneSurrogate(strVal) || strVal.length > 4096) {
      fail('invalid_field', `envVars value for ${displayText(k, 40)} is invalid.`);
    }
    out.push('--setenv', k, strVal);
  }
  out.push('--', ...argv);
  return out;
}
