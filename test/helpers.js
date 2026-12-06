// Shared vector helpers (python/tests/vectors.py mirrors them line for line).
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {evaluatePreflight, formatPreflightTerminal} from '../src/index.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const VECTORS = JSON.parse(fs.readFileSync(path.join(ROOT, 'test/vectors/preflight.json'), 'utf8')).vectors;
export const GOLDEN_PATH = path.join(ROOT, 'test/vectors/golden.json');

// A line is a string, or fragments joined with nothing; a fragment {"repeat": s, "times": n} is s n times (long lines).
const fragment = x => (typeof x === 'string' ? x : x.repeat.repeat(x.times));
const joinLine = x => (Array.isArray(x) ? x.map(fragment).join('') : x);

/** The unified diff a vector describes: raw lines, or files built into a git diff. */
export function buildDiff(v) {
  if (v.raw) return v.raw.length ? `${v.raw.map(joinLine).join('\n')}\n` : '';
  const out = [];
  for (const f of v.files) {
    const added = (f.added ?? []).map(joinLine), removed = (f.removed ?? []).map(joinLine), context = (f.context ?? []).map(joinLine);
    const isNew = f.new ?? (removed.length === 0 && context.length === 0);
    out.push(`diff --git a/${f.path} b/${f.path}`);
    if (isNew) out.push(`new file mode ${f.mode ?? '100644'}`);
    else if (f.mode) out.push(`index 1111111..2222222 ${f.mode}`);
    out.push(isNew ? '--- /dev/null' : `--- a/${f.path}`, `+++ b/${f.path}`);
    const oldCount = context.length + removed.length, newCount = context.length + added.length;
    out.push(`@@ -${isNew ? 0 : 1},${oldCount} +${newCount ? 1 : 0},${newCount} @@`);
    for (const c of context) out.push(` ${c}`);
    for (const r of removed) out.push(`-${r}`);
    for (const a of added) out.push(`+${a}`);
  }
  return `${out.join('\n')}\n`;
}

/** The preflight report of a vector, without its timing. */
export function runVector(v) {
  const report = evaluatePreflight({diff: buildDiff(v), title: v.title ?? '', body: v.body ?? '', policy: v.policy ?? null,
    repo: v.repo ?? null, prNumber: v.pr ?? null, knownAiConfigRoots: v.roots ?? [], allowEmpty: true});
  const terminal = formatPreflightTerminal({...report, elapsed_ms: 0});
  delete report.elapsed_ms;
  return {report, terminal};
}

/** Whether a signal matches `source[:rule[/detail][:severity]]`. */
export function signalMatches(s, pattern) {
  const [source, ruleDetail, severity] = pattern.split(':');
  if (s.source !== source) return false;
  if (ruleDetail === undefined) return true;
  const [rule, detail] = ruleDetail.split('/');
  if (s.rule !== rule || (detail !== undefined && s.detail !== detail)) return false;
  return severity === undefined || s.severity === severity;
}

/** Problems with a report against a vector's expectations ([] when it meets them). */
export function checkExpect(v, report) {
  const e = v.expect ?? {};
  const problems = [];
  if (e.verdict && report.verdict !== e.verdict) problems.push(`verdict ${report.verdict}, expected ${e.verdict}`);
  for (const p of e.has ?? []) if (!report.signals.some(s => signalMatches(s, p))) problems.push(`missing ${p}`);
  for (const p of e.lacks ?? []) {
    const hit = report.signals.find(s => signalMatches(s, p));
    if (hit) problems.push(`unexpected ${hit.source}:${hit.rule}/${hit.detail}:${hit.severity}`);
  }
  if (e.receipt_url && report.receipt_url !== e.receipt_url) problems.push(`receipt_url ${report.receipt_url}`);
  return problems;
}
