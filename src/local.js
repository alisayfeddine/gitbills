// This machine: hardened git (see docs/security.md), files read without following links, the origin remote.
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {decodeUtf8, fail} from './text.js';
import {MAX_DIFF_BYTES} from './diff.js';
import {evaluatePreflight, cleanOrigin} from './preflight.js';
import {cleanRepo} from './vouch.js';

export const GIT_ENV = Object.freeze({GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', GIT_NO_LAZY_FETCH: '1',
  GIT_PAGER: 'cat', PAGER: 'cat'});
const BASE_RE = /^[A-Za-z0-9_@][A-Za-z0-9._\/@{}~^+-]{0,254}$/;
const AUTO_BASES = ['origin/HEAD', 'origin/main', 'origin/master', 'upstream/main', 'upstream/master'];
const GIT_TIMEOUT_MS = 60_000;

const realOrNull = p => { try { return fs.realpathSync.native(p); } catch { return null; } };
function inside(dir, root) {
  const win = process.platform === 'win32';
  const rel = path.relative(win ? root.toLowerCase() : root, win ? dir.toLowerCase() : dir);
  return rel === '' || !(rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel));
}

/** An executable from an absolute PATH entry outside `untrustedDirs` and outside any node_modules; null if none. */
export function findExecutable(name, env = process.env, untrustedDirs = []) {
  const win = process.platform === 'win32';
  const roots = untrustedDirs.map(realOrNull).filter(Boolean);
  const pathVar = env.PATH ?? env.Path ?? env.path ?? '';
  for (const raw of String(pathVar).split(path.delimiter)) {
    const dir = raw.replace(/^"|"$/g, '');
    if (!dir || !path.isAbsolute(dir)) continue;
    const real = realOrNull(dir);
    if (!real || real.split(/[\\/]/).some(seg => seg.toLowerCase() === 'node_modules') || roots.some(r => inside(real, r))) continue;
    const candidate = path.join(real, win ? `${name}.exe` : name);
    try {
      if (!fs.statSync(candidate).isFile()) continue;
      if (!win) fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch { /* not here */ }
  }
  return null;
}

/** {ok: true, bytes} | {ok: false, over?: true}: git with no shell, stdin closed, stderr dropped, hardened config. */
export function runGit(git, args, {cwd, env = process.env, maxBytes = 4_194_304, pre = [], extraEnv = {}} = {}) {
  try {
    const bytes = execFileSync(git, ['-c', 'core.fsmonitor=false', ...pre, ...args], {
      cwd, env: {...env, ...GIT_ENV, ...extraEnv}, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: maxBytes,
      timeout: GIT_TIMEOUT_MS, windowsHide: true, shell: false,
    });
    return {ok: true, bytes};
  } catch (e) {
    return e?.code === 'ENOBUFS' ? {ok: false, over: true} : {ok: false};
  }
}

// Filter drivers the checkout's own config names (local or worktree scope) are switched off for this run.
function filterNeutralizers(git, opts) {
  const r = runGit(git, ['config', '--show-scope', '--null', '--name-only', '--get-regexp', '^filter\\.'], {...opts, maxBytes: 65_536});
  if (!r.ok) return {pre: []};
  const fields = decodeUtf8(r.bytes).split('\0');
  const names = new Set();
  for (let i = 0; i + 1 < fields.length; i += 2) {
    if (fields[i] !== 'local' && fields[i] !== 'worktree') continue;
    const m = /^filter\.([\s\S]+)\.[^.]+$/.exec(fields[i + 1]);
    if (m) names.add(m[1]);
  }
  if ([...names].some(n => !/^[A-Za-z0-9._-]{1,100}$/.test(n))) return {refuse: true};
  return {pre: [...names].sort().flatMap(n => ['-c', `filter.${n}.clean=`, '-c', `filter.${n}.smudge=`,
    '-c', `filter.${n}.process=`, '-c', `filter.${n}.required=false`])};
}

/** A regular file's bytes, never through a symbolic link or junction: {bytes} or {error}. */
export function safeReadFile(file, maxBytes) {
  let st;
  try { st = fs.lstatSync(file); } catch { return {error: 'missing'}; }
  if (st.isSymbolicLink()) return {error: 'symlink'};
  if (!st.isFile()) return {error: 'not_regular'};
  if (st.size > maxBytes) return {error: 'too_large'};
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0)); } catch { return {error: 'unreadable'}; }
  try {
    const chunks = [];
    let n = 0;
    while (n <= maxBytes) {
      const buf = Buffer.alloc(Math.min(65_536, maxBytes + 1 - n));
      const got = fs.readSync(fd, buf, 0, buf.length, null);
      if (!got) break;
      chunks.push(buf.subarray(0, got));
      n += got;
    }
    return n > maxBytes ? {error: 'too_large'} : {bytes: Buffer.concat(chunks, n)};
  } catch {
    return {error: 'unreadable'};
  } finally {
    fs.closeSync(fd);
  }
}
export const READ_ERRORS = Object.freeze({
  missing: 'no such file',
  symlink: 'a symbolic link or junction is not followed: pass the file itself',
  not_regular: 'not a regular file',
  too_large: 'the file is too large',
  unreadable: 'the file cannot be read',
});

/** The nearest folder at or above `start` that holds .git (a folder or a worktree's file); null if none. */
export function findRepoRoot(start) {
  let dir = path.resolve(start);
  for (let i = 0; i < 64; i++) {
    try { fs.lstatSync(path.join(dir, '.git')); return dir; } catch { /* keep climbing */ }
    const up = path.dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
  return null;
}

const REMOTE_RE = /^(?:https:\/\/(?:[^@/]+@)?github\.com\/|ssh:\/\/git@github\.com(?::22)?\/|git@github\.com:|git:\/\/github\.com\/)([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?\/?$/;
/** owner/repo (lowercase) of the checkout's origin remote on github.com, read from .git/config (git is not run). */
export function detectGithubRepo(root) {
  if (!root) return null;
  let gitDir = path.join(root, '.git');
  const dotGit = safeReadFile(gitDir, 4096);
  if (dotGit.bytes) {
    const m = /^gitdir:[ \t]*([^\r\n]+)/.exec(decodeUtf8(dotGit.bytes));
    if (!m) return null;
    gitDir = path.resolve(root, m[1].trim());
    const common = safeReadFile(path.join(gitDir, 'commondir'), 4096);
    if (common.bytes) gitDir = path.resolve(gitDir, decodeUtf8(common.bytes).trim());
  }
  const cfg = safeReadFile(path.join(gitDir, 'config'), 262_144);
  if (!cfg.bytes) return null;
  let section = null;
  for (const raw of decodeUtf8(cfg.bytes).split(/\r?\n/)) {
    const line = raw.trim();
    const head = /^\[([^\]]+)\]$/.exec(line);
    if (head) { section = head[1].trim(); continue; }
    if (section !== 'remote "origin"') continue;
    const kv = /^url[ \t]*=[ \t]*(\S+)$/.exec(line);
    if (!kv) continue;
    const m = REMOTE_RE.exec(kv[1]);
    return m ? `${m[1]}/${m[2]}`.toLowerCase() : null;
  }
  return null;
}

/** The repository's AGENTS.md at its root (or `file`): {text, source} | {text: null, source, error?}. */
export function readPolicyFile(root, file = null) {
  const target = file ?? path.join(root, 'AGENTS.md');
  const label = file ?? 'AGENTS.md';
  const r = safeReadFile(target, 262_144);
  if (r.error === 'missing' && file === null) return {text: null, source: null};
  if (r.error) return {text: null, source: label, error: r.error};
  return {text: decodeUtf8(r.bytes), source: label};
}

/** git diff BASE...HEAD, or the working tree against the merge base with origin's default branch (else HEAD). */
export function collectGitDiff({cwd, base = null, env = process.env, maxBytes}) {
  const root = findRepoRoot(cwd) ?? cwd;
  const git = findExecutable('git', env, [cwd, root, process.cwd()]);
  if (!git) return {error: 'git was not found on PATH (outside this checkout): pass --diff FILE, or - for standard input'};
  const opts = {cwd, env};
  const neut = filterNeutralizers(git, opts);
  if (neut.refuse) return {error: "this checkout's git config names a filter driver that cannot be switched off: pass --diff FILE"};
  const g = {...opts, pre: neut.pre};
  const rev = ref => {
    const r = runGit(git, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`], {...g, maxBytes: 4096});
    const sha = r.ok ? decodeUtf8(r.bytes).trim() : '';
    return /^[0-9a-f]{40,64}$/.test(sha) ? sha : null;
  };
  let from, range, label;
  if (base !== null) {
    if (!BASE_RE.test(base) || base.includes('..')) return {error: '--base must name one git revision, such as origin/main (not an option or a range)', code: 2};
    const sha = rev(base);
    if (!sha) return {error: `--base ${base} is not a commit in this checkout (fetch it first)`, code: 2};
    from = sha;
    range = [`${sha}...HEAD`];
    label = `${base}...HEAD`;
  } else {
    const head = rev('HEAD');
    if (!head) return {error: 'this checkout has no commit yet: commit first, or pass --diff FILE'};
    let mb = null, name = null;
    for (const cand of AUTO_BASES) {
      const sha = rev(cand);
      if (!sha) continue;
      const r = runGit(git, ['merge-base', sha, head], {...g, maxBytes: 4096});
      const m = r.ok ? decodeUtf8(r.bytes).trim() : '';
      if (/^[0-9a-f]{40,64}$/.test(m)) { mb = m; name = cand; break; }
    }
    from = mb ?? head;
    range = [from];
    label = mb ? `${name} merge base...working tree` : 'HEAD...working tree';
  }
  const r = runGit(git, ['--no-pager', 'diff', '--no-ext-diff', '--no-textconv', '--no-color', '--ignore-submodules=dirty',
    '--src-prefix=a/', '--dst-prefix=b/', ...range, '--'], {...g, maxBytes, extraEnv: {GIT_ATTR_SOURCE: from}});
  if (r.over) return {error: `the diff (${label}) is over ${maxBytes} bytes: check it in smaller parts with --diff`, code: 2};
  if (!r.ok) return {error: `git diff ${label} failed: run this inside the checkout, or pass --diff FILE`};
  const roots = aiConfigRoots(git, from, g);
  let note = null;
  if (base === null) {
    const u = runGit(git, ['ls-files', '-z', '--others', '--exclude-standard', '--full-name', '--', ':/'], {...g, maxBytes: 1_048_576});
    const names = u.ok ? decodeUtf8(u.bytes).split('\0').filter(Boolean) : [];
    if (names.length) note = `${names.length} untracked file(s) are not in the diff: git add the ones the pull request needs`;
  }
  return {diff: decodeUtf8(r.bytes), label, roots, note};
}

// AI-config files and folders the base tree already tracks at its root (their upkeep is maintenance, not slop).
function aiConfigRoots(git, ref, opts) {
  const r = runGit(git, ['ls-tree', '-z', '--full-tree', ref], {...opts, maxBytes: 4_194_304});
  if (!r.ok) return [];
  const roots = [];
  for (const entry of decodeUtf8(r.bytes).split('\0')) {
    const tab = entry.indexOf('\t');
    if (tab < 0) continue;
    const type = entry.slice(0, tab).split(' ')[1];
    const name = entry.slice(tab + 1);
    if (!/^[A-Za-z0-9._-]{1,100}$/.test(name)) continue;
    const low = name.toLowerCase();
    const ai = low === '.claude' || low.startsWith('.cursor') || low.startsWith('.windsurf') || low.startsWith('.aider');
    if (type === 'tree' && ai) roots.push(`${name}/`);
    else if (type === 'blob' && (ai || low === 'claude.md')) roots.push(name);
  }
  return roots.sort().slice(0, 32);
}

/** Standard input, at most max + 1 bytes: {bytes} or {over: true}. */
export function readStdinBounded(max) {
  const chunks = [];
  let total = 0;
  const buf = Buffer.alloc(65_536);
  for (;;) {
    let n;
    try { n = fs.readSync(0, buf, 0, buf.length, null); } catch (e) {
      if (e?.code === 'EAGAIN') continue;
      if (e?.code === 'EOF') break;
      throw e;
    }
    if (!n) break;
    chunks.push(Buffer.from(buf.subarray(0, n)));
    total += n;
    if (total > max) return {over: true};
  }
  return {bytes: Buffer.concat(chunks, total)};
}

/** Preflight this checkout in one call: its git diff, root AGENTS.md and origin remote. */
export function preflightCheckout({cwd = process.cwd(), base = null, title = '', body = '', repo = null, prNumber = null,
  policyFile = null, noPolicy = false, env = process.env} = {}) {
  const root = findRepoRoot(cwd) ?? cwd;
  const r = collectGitDiff({cwd, base, env, maxBytes: MAX_DIFF_BYTES});
  if (r.error) fail('git_failed', r.error);
  let policy = null, policySource = null;
  if (!noPolicy) {
    const p = readPolicyFile(root, policyFile);
    if (p.error) fail('policy_unreadable', `${p.source}: ${READ_ERRORS[p.error]}`);
    policy = p.text;
    policySource = p.source;
  }
  let slug = repo === null ? null : cleanRepo(repo);
  if (slug === null) { try { const d = detectGithubRepo(root); slug = d ? cleanRepo(d) : null; } catch { slug = null; } }
  return evaluatePreflight({diff: r.diff, title, body, repo: slug, prNumber, policy, policySource,
    knownAiConfigRoots: r.roots, origin: cleanOrigin(env.GITBILLS_ORIGIN), allowEmpty: true});
}
