// gitbills prove: the change's test files alone must fail on the merge base and the change merged onto the base must
// pass, both in a temporary detached worktree (the checkout is never touched). Twin: python/gitbills/prove.py.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn, spawnSync} from 'node:child_process';
import {AUTO_BASES, detectGithubRepo, findExecutable, findRepoRoot, preflightCheckout, runGit} from './local.js';
import {resolveSandboxMode, validateRoBinds, wrapBwrapCommand} from './sandbox.js';
import {RULES} from './scan.js';
import {cleanRepo} from './vouch.js';
import {decodeUtf8, displayText, fail, hasLoneSurrogate, mdCode} from './text.js';
import {UVX_COMMAND} from './version.js';

export const PROOF_PROTOCOL = 'gitbills-proof/1';
const WIN = process.platform === 'win32';

/** {test_files, impl_files}: the named test files, else files in a test folder or named like a test. */
export function classifyProofFiles(paths, testFiles = null) {
  const isTest = p => (testFiles?.length ? testFiles.includes(p) : /(?:^|\/)(?:tests?|__tests__|specs?|mdtest|testdata|benches)\//i.test(p)
    || /[._-](?:tests?|specs?)\.[A-Za-z0-9]+$|^test_[^/]+\.[A-Za-z0-9]+$/i.test(p.split('/').pop()));
  return {test_files: paths.filter(isTest), impl_files: paths.filter(p => !isTest(p))};
}

// Secrets out: each scrubbed value (8 characters or more), whole PEM private keys, the scanner's secret patterns.
const SECRET_RES = [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  ...RULES.filter(r => r.rule === 'secret_leak').map(r => new RegExp(r.pattern.replace('(?:^|[^', '(?<!['), `${r.flags}g`))];
const redact = (text, values) => SECRET_RES.reduce((t, re) => t.replace(re, '[REDACTED]'),
  values.filter(v => v.length > 7).sort((a, b) => b.length - a.length).reduce((t, v) => t.split(v).join('[REDACTED]'), text));
// Plain ASCII: whitespace controls as spaces, other controls dropped, the rest of non-ASCII as [U+XXXX].
const plain = s => s.replace(/[\t-\r]/g, ' ').replace(/[\0-\x1f\x7f-\x9f]/g, '')
  .replace(/[^ -~]/gu, c => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`).trim();
const sys32 = (env, exe) => path.join(env.SystemRoot ?? env.SYSTEMROOT ?? 'C:\\Windows', 'System32', exe);

// One run: {exit_code, timed_out, duration_ms, excerpt}, or null on Ctrl-C. The timeout kills the process group (on
// Windows the tree); on POSIX what is left of the group is killed once the command exits.
function runStage([file, args, verbatim], cwd, env, ms, secrets) {
  return new Promise(resolve => {
    const t0 = performance.now();
    let out = Buffer.alloc(0), timedOut = false, stopped = false, child, timer;
    const kill = () => {
      if (WIN) spawnSync(sys32(env, 'taskkill.exe'), ['/T', '/F', '/PID', `${child.pid}`], {stdio: 'ignore', windowsHide: true});
      else try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ }
    };
    const stop = () => { stopped = true; kill(); };
    const end = code => {
      clearTimeout(timer);
      process.off('SIGINT', stop);
      const text = redact(decodeUtf8(out).replace(/\x1b(?:\[[0-?]*[ -\/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g, ''), secrets)
        .split(/\r\n|\r|\n/).map(plain).filter(Boolean).join('\n');
      resolve(stopped ? null : {exit_code: timedOut ? null : code, timed_out: timedOut, duration_ms: Math.round(performance.now() - t0),
        excerpt: text.length > 600 ? `...${text.slice(-597)}` : text});
    };
    const failed = () => end(127);
    try {
      child = spawn(file, args, {cwd, env, shell: false, detached: !WIN, windowsHide: true, windowsVerbatimArguments: verbatim, stdio: ['ignore', 'pipe', 'pipe']});
    } catch { return failed(); }
    timer = setTimeout(() => { timedOut = true; kill(); child.stdout.destroy(); child.stderr.destroy(); }, ms);
    process.on('SIGINT', stop);
    const keep = b => { out = Buffer.concat([out, b]).subarray(-65_536); };
    child.stdout.on('data', keep);
    child.stderr.on('data', keep);
    child.on('error', failed).on('exit', () => WIN || kill()).on('close', (code, sig) => end(code ?? 128 + (os.constants.signals[sig] ?? 0)));
  });
}

/** Prove the change committed from the merge base with `base` to `head` (default HEAD): gitbills-proof/1 (docs/usage.md). */
export async function proveCheckout({cwd = process.cwd(), base = null, head: headOption = null, command = null, shellCommand = null,
  testFiles = null, timeout = 120, repo = null, env = process.env, alwaysRunPassAfter = false,
  sandbox = 'none', roBinds = []} = {}) {
  const bad = m => fail('invalid_field', m);
  const ok = (s, n) => typeof s === 'string' && s.trim() !== '' && s.length <= n && !s.includes('\0') && !hasLoneSurrogate(s);
  if (shellCommand === null ? !(Array.isArray(command) && command.length && command.length <= 32 && command.every(a => ok(a, 512)))
    : command !== null || !ok(shellCommand, 8192)) bad('command must be 1 to 32 strings of 1 to 512 characters: the program, then its arguments.');
  if (!(Number.isSafeInteger(timeout) && timeout >= 1 && timeout <= 600)) bad('timeout must be 1 to 600 seconds.');
  if (testFiles !== null && !(Array.isArray(testFiles) && testFiles.length <= 64 && testFiles.every(p => ok(p, 4096)))) bad('test_files must be at most 64 paths.');
  const revSyntax = r => typeof r === 'string' && /^[A-Za-z0-9_@][A-Za-z0-9._\/@{}~^+-]{0,254}$/.test(r) && !r.includes('..');
  const bases = base === null ? [...AUTO_BASES, 'main'] : [base];
  if (!bases.every(revSyntax)) {
    bad('base must name one git revision.');
  }
  if (headOption !== null && !revSyntax(headOption)) {
    bad('head must name one git revision.');
  }
  const named = testFiles?.map(p => p.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '')) ?? null;
  const root = findRepoRoot(cwd) ?? cwd;
  let slug = repo === null ? null : cleanRepo(repo);
  if (slug === null) { try { slug = cleanRepo(detectGithubRepo(root)); } catch { slug = null; } }
  // Credentials never reach the tests (their values are redacted from the output), and no GIT_* variable reaches git.
  const clean = {}, secrets = [];
  for (const [k, v] of Object.entries(env)) {
    if (/(?:TOKEN|SECRET(?:_KEY)?|ACCESS_KEY|PRIVATE_KEY|API_?KEY|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?)$/i.test(k)) secrets.push(String(v));
    else if (!/^GIT_/i.test(k)) clean[k] = v;
  }
  const shown = displayText(plain(redact(shellCommand ?? command.join(' '), secrets)), 500);
  const cleanRoBinds = validateRoBinds(roBinds);
  const resolvedSandbox = resolveSandboxMode(sandbox, clean);
  const sandboxMode = resolvedSandbox === 'bwrap' ? 'bwrap-no-net' : 'worktree';

  const git = findExecutable('git', clean, [cwd, root, process.cwd()]) ?? fail('git_failed', 'git was not found on PATH (outside this checkout).');
  const g = (args, o) => runGit(git, args, {cwd: root, env: clean, ...o});
  const sha = args => { const r = g(args); const s = r.ok ? decodeUtf8(r.bytes).trim() : ''; return /^[0-9a-f]{40,64}$/.test(s) ? s : null; };
  const rev = ref => sha(['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]);
  const head = headOption === null
    ? (rev('HEAD') ?? fail('git_failed', 'No commit here: run this in a git checkout.'))
    : (rev(headOption) ?? fail('git_failed', `${headOption} is not a commit here: fetch it.`));
  let baseRef;
  if (base === null && headOption !== null) {
    baseRef = bases.find(b => { const c = rev(b); return c && sha(['merge-base', c, head]) !== head; })
      ?? (rev(`${head}~1`) ? `${head}~1` : bases.find(rev));
    if (!baseRef) fail('git_failed', 'No upstream, origin, main or parent commit: pass a base.');
  } else {
    baseRef = bases.find(rev) ?? fail('git_failed', base === null ? 'No upstream, origin or main branch: pass a base.' : `${base} is not a commit here: fetch it.`);
  }
  const baseSha = rev(baseRef);
  const mb = sha(['merge-base', baseSha, head]) ?? fail('git_failed', `HEAD and ${baseRef} share no commit.`);
  const d = g(['diff', '--raw', '-z', '--no-renames', mb, head, '--']);
  if (!d.ok) fail('git_failed', 'git diff failed.');
  const deleted = new Map(), f = decodeUtf8(d.bytes).split('\0');
  for (let i = 0; i + 1 < f.length; i += 2) deleted.set(f[i + 1], f[i].endsWith(' D'));
  for (const p of named ?? []) if (!deleted.has(p)) bad(`${displayText(p, 200)} is not a file this change touches.`);
  const {test_files, impl_files} = classifyProofFiles([...deleted.keys()], named);

  const mdFiles = a => a.slice(0, 8).map(p => mdCode(plain(p), 120)).join(', ') + (a.length > 8 ? `, \`+${a.length - 8} more\`` : '');
  const maxTicks = s => (s.match(/`+/g) ?? []).reduce((m, x) => Math.max(m, x.length), 0);
  const codeSpan = s => {
    const t = '`'.repeat(maxTicks(s) + 1);
    const pad = s.startsWith('`') || s.endsWith('`') ? ' ' : '';
    return `${t}${pad}${s}${pad}${t}`;
  };
  const sec = ms => { const t = Math.floor(((ms ?? 0) + 50) / 100); return `${Math.floor(t / 10)}.${t % 10}s`; };
  const tail = s => (s?.excerpt ? s.excerpt.split('\n').filter(Boolean).slice(-3) : []);
  const proof = (verdict, pr = null, fb = null, pa = null) => {
    const st = s => (!s ? 'not run' : s.timed_out ? 'timeout' : `exit ${s.exit_code}`);
    const pf = pr && {verdict: pr.verdict, risk_grade: pr.risk_grade, signal_count: pr.signal_count, slop_score: pr.slop_score};
    const headLine = `**GitBills Execution Proof (\`${PROOF_PROTOCOL}\`):** \`${verdict.toUpperCase()}\` at commit \`${head.slice(0, 12)}\` `
      + `on base \`${baseSha.slice(0, 12)}\` | Fail-before \`${st(fb)}\` -> Pass-after \`${st(pa)}\` | Security `
      + (pf ? `\`${pf.risk_grade}\` (${pf.signal_count} signal${pf.signal_count === 1 ? '' : 's'})` : '`not run`');
    const repro = `${UVX_COMMAND} prove --base ${baseRef} ${shellCommand !== null ? `--test ${JSON.stringify(shown)}` : `-- ${shown}`}`;
    const fbTail = tail(fb), paTail = tail(pa);
    const excerptLines = [
      ...(fbTail.length ? [`# fail-before (${st(fb)}, ${sec(fb.duration_ms)})`, ...fbTail] : []),
      ...(paTail.length ? [`# pass-after (${st(pa)}, ${sec(pa.duration_ms)})`, ...paTail] : []),
    ];
    const fence = '`'.repeat(Math.max(3, maxTicks(excerptLines.join('\n')) + 1));
    const details = verdict !== 'proven' ? '' : [
      `<details><summary>Execution details &amp; reproduction (${PROOF_PROTOCOL})</summary>`,
      '',
      `- Test files (\`${test_files.length}\`): ${mdFiles(test_files)}`,
      `- Implementation files (\`${impl_files.length}\`): ${mdFiles(impl_files)}`,
      `- Reproduce: ${codeSpan(repro)}`,
      ...(slug ? [`- Queue & receipt: https://gitbills.com/${slug}`] : []),
      ...(excerptLines.length ? ['', `${fence}text`, ...excerptLines, fence] : []),
      '',
      '</details>',
    ].join('\n');
    return {protocol: PROOF_PROTOCOL, verdict, exit_code: verdict === 'proven' ? 0 : /^(?:empty|no_)/.test(verdict) ? 2 : 1, base_ref: baseRef,
      base_sha: baseSha, merge_base_sha: mb, head_sha: head, diff_sha256: pr?.diff_sha256 ?? null, repo: slug, test_command: shown, test_files,
      impl_files, fail_before: fb, pass_after: pa, preflight: pf, sandbox_mode: sandboxMode,
      markdown_receipt: details ? `${headLine}\n${details}` : headLine};
  };
  if (!deleted.size) return proof('empty_diff');
  if (!test_files.length) return proof('no_test_changes');
  if (!impl_files.length) return proof('no_impl_changes');
  const pr = preflightCheckout({cwd, base: baseSha, head: headOption === null ? null : head, repo: slug, env: clean});
  if (!pr.ok) return proof('blocked_preflight', pr);

  // git writes every file (links and submodules too), with literal pathspecs and no hooks. argv runs without a shell; a
  // Windows .bat or .cmd goes through cmd.exe with each argument quoted (refused where cmd.exe would expand it).
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-prove-'));
  const dir = path.join(tmp, path.relative(root, path.resolve(cwd)));
  const wt = (args, pre) => runGit(git, args, {cwd: tmp, env: clean, pre, extraEnv: {GIT_LITERAL_PATHSPECS: '1'}}).ok;
  const must = (...args) => wt(args) || fail('git_failed', `git ${args[0]} failed in the temporary worktree.`);
  const cmd = sys32(clean, 'cmd.exe');
  let launch;
  const run = async () => {
    fs.mkdirSync(dir, {recursive: true});
    return (await runStage(launch, dir, {...clean, CI: '1', GIT_TERMINAL_PROMPT: '0', NO_COLOR: '1'}, timeout * 1000, secrets))
      ?? fail('interrupted', 'Interrupted: the test command was stopped.');
  };
  try {
    const extraPathDirs = [];
    for (const rb of cleanRoBinds) {
      const binSub = path.join(rb, 'bin');
      try { if (fs.statSync(binSub).isDirectory()) extraPathDirs.push(binSub); } catch { /* no bin */ }
      extraPathDirs.push(rb);
    }
    const searchEnv = extraPathDirs.length
      ? {...clean, PATH: [...extraPathDirs, clean.PATH ?? clean.Path ?? ''].filter(Boolean).join(path.delimiter)}
      : clean;
    if (resolvedSandbox === 'bwrap') {
      let innerArgv;
      if (shellCommand !== null) innerArgv = ['/bin/sh', '-c', shellCommand];
      else {
        const [name, ...args] = command;
        const file = /[\\/]/.test(name)
          ? path.resolve(dir, name)
          : findExecutable(name, searchEnv, [], ['']) ?? fail('usage', `${displayText(name, 60)} was not found on PATH.`);
        innerArgv = [file, ...args];
      }
      const wrapped = wrapBwrapCommand(innerArgv, {
        worktreeDir: tmp,
        chdir: dir,
        roBinds: cleanRoBinds,
        extraPathDirs,
        envVars: {CI: '1'},
        env: clean,
      });
      launch = [wrapped[0], wrapped.slice(1)];
    } else if (shellCommand !== null) {
      launch = WIN ? [cmd, ['/d', '/s', '/c', `"${shellCommand}"`], true] : ['/bin/sh', ['-c', shellCommand]];
    } else {
      const [name, ...args] = command;
      const file = /[\\/]/.test(name) ? path.resolve(dir, name) : findExecutable(name, searchEnv, [],
        WIN && !/\.(?:com|exe|bat|cmd)$/i.test(name) ? ['.com', '.exe', '.bat', '.cmd'] : ['']) ?? fail('usage', `${displayText(name, 60)} was not found on PATH.`);
      launch = !WIN || !/\.(?:bat|cmd)$/i.test(file) ? [file, args] : [file, ...args].some(a => /["%!\r\n]/.test(a))
        ? bad('A .bat or .cmd program cannot take ", %, ! or a line break.')
        : [cmd, ['/d', '/s', '/v:off', '/c', `"${[file, ...args].map(a => `"${a.replace(/\\+$/, '$&$&')}"`).join(' ')}"`], true];
    }
    if (!g(['worktree', 'add', '--detach', tmp, mb]).ok) fail('git_failed', 'git worktree add failed.');
    const gone = test_files.filter(p => deleted.get(p)), kept = test_files.filter(p => !deleted.get(p));
    if (gone.length) must('rm', '-q', '-f', '--', ...gone);
    if (kept.length) must('checkout', head, '--', ...kept);
    const fb = await run();
    if ((fb.timed_out || fb.exit_code === 0) && !alwaysRunPassAfter) {
      return proof(fb.timed_out ? 'timeout_before' : 'tautological_test', pr, fb);
    }
    must('reset', '-q', '--hard', mb === baseSha ? head : baseSha);
    must('clean', '-fdq');
    if (mb !== baseSha && !wt(['merge', '-q', '--no-commit', '--no-ff', head], ['-c', 'user.name=gitbills', '-c', 'user.email=gitbills@localhost',
      '-c', 'rerere.enabled=false'])) {
      wt(['merge', '--abort']);
      return proof(fb.timed_out ? 'timeout_before' : fb.exit_code === 0 ? 'tautological_test' : 'merge_conflict', pr, fb);
    }
    const pa = await run();
    if (fb.timed_out) return proof('timeout_before', pr, fb, pa);
    if (fb.exit_code === 0) return proof('tautological_test', pr, fb, pa);
    return proof(pa.timed_out ? 'timeout_after' : pa.exit_code === 0 ? 'proven' : 'fix_failed', pr, fb, pa);
  } finally {
    g(['worktree', 'remove', '--force', tmp]);
    try { fs.rmSync(tmp, {recursive: true, force: true, maxRetries: 3, retryDelay: 100}); } catch { /* pruned below */ }
    g(['worktree', 'prune']);
  }
}

export async function provePullRequest(opts = {}) {
  return proveCheckout({
    cwd: opts.cwd ?? opts.repoDir ?? opts.repo_dir ?? process.cwd(),
    base: opts.base ?? null,
    head: opts.head ?? null,
    command: opts.command ?? null,
    shellCommand: opts.shellCommand ?? opts.shell_command ?? opts.testCmd ?? opts.test_cmd ?? null,
    testFiles: opts.testFiles ?? opts.test_files ?? null,
    timeout: opts.timeout ?? 120,
    repo: opts.repo ?? null,
    env: opts.env ?? process.env,
    alwaysRunPassAfter: Boolean(opts.alwaysRunPassAfter ?? opts.always_run_pass_after),
    sandbox: opts.sandbox ?? 'none',
    roBinds: opts.roBinds ?? opts.ro_binds ?? [],
  });
}

/** A proof as terminal lines. */
export function formatProofTerminal(r) {
  const list = a => a.slice(0, 8).map(p => displayText(p, 120)).join(', ') + (a.length > 8 ? ` +${a.length - 8}` : '') || 'none';
  return [r.markdown_receipt.split('\n')[0].replace(/\*\*|`/g, ''), `  Test files: ${list(r.test_files)}`, `  Implementation files: ${list(r.impl_files)}`,
    ...[['Fail-before', r.fail_before], ['Pass-after', r.pass_after]].flatMap(([n, s]) => (s ? [`  ${n}:`, ...s.excerpt.split('\n')
      .map(l => `    | ${l}`)] : []))].join('\n');
}
