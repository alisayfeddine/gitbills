#!/usr/bin/env node
// Claude Code PreToolUse hook: before a Bash call runs `gh pr create`, preflight the branch offline and deny the call
// while the verdict is blocked. Every other call exits at once. Setup: integrations/claude-code/gitbills-preflight.md.
// GITBILLS_HOOK_BLOCK=security blocks only blocked_security; GITBILLS_SDK=/path/to/gitbills/src/index.js pins the SDK.
import {readFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

const PR_CREATE_RE = /(?:^|[\s;&|(])gh\s+pr\s+create\b/;

async function loadSdk() {
  const specs = [process.env.GITBILLS_SDK && pathToFileURL(process.env.GITBILLS_SDK).href,
    new URL('../../src/index.js', import.meta.url).href, 'gitbills'].filter(Boolean);
  for (const spec of specs) {
    try { return await import(spec); } catch { /* next */ }
  }
  try {
    const root = execFileSync('npm', ['root', '-g'], {encoding: 'utf8', shell: process.platform === 'win32', timeout: 10_000}).trim();
    return await import(pathToFileURL(join(root, 'gitbills', 'src', 'index.js')).href);
  } catch { return null; }
}

let input = {};
try { input = JSON.parse(readFileSync(0, 'utf8') || '{}'); } catch { process.exit(0); }
const command = typeof input?.tool_input?.command === 'string' ? input.tool_input.command : '';
if (input?.tool_name !== 'Bash' || !PR_CREATE_RE.test(command)) process.exit(0);

const sdk = await loadSdk();
if (typeof sdk?.preflightCheckout !== 'function') {
  process.stderr.write('gitbills hook: gitbills is not installed (npm install --global gitbills); the pull request was not checked.\n');
  process.exit(0);
}
const cwd = typeof input.cwd === 'string' && input.cwd ? input.cwd : process.cwd();
const base = /(?:--base|-B)(?:=|\s+)["']?([A-Za-z0-9._\/-]{1,200})/.exec(command)?.[1] ?? null;
let report;
try {
  try { report = sdk.preflightCheckout({cwd, base: base ? `origin/${base}` : null}); } catch { report = sdk.preflightCheckout({cwd}); }
} catch (e) {
  process.stderr.write(`gitbills hook: preflight could not run (${String(e?.message ?? e).slice(0, 200)}); the pull request was not checked.\n`);
  process.exit(0);
}
const onlySecurity = (process.env.GITBILLS_HOOK_BLOCK || '').toLowerCase() === 'security';
if (onlySecurity ? report.verdict !== 'blocked_security' : !report.verdict.startsWith('blocked_')) process.exit(0);
const lines = [`GitBills preflight: ${report.verdict} (grade ${report.risk_grade}, slop ${report.slop_score}/100). Not opening the pull request.`];
for (const s of report.signals.filter(x => x.severity === 'critical' || x.severity === 'high').slice(0, 8)) {
  lines.push(`- ${s.severity} ${s.rule}${s.path ? ` in ${s.path}` : ''}${Number.isSafeInteger(s.line) ? ` line ${s.line}` : ''}: ${s.remediation}`);
}
lines.push('Fix these, then run `npx --yes github:fitzss/gitbills preflight` again before gh pr create.');
process.stdout.write(JSON.stringify({hookSpecificOutput: {hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: lines.join('\n')}}));
