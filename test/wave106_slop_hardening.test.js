import test from 'node:test';
import assert from 'node:assert/strict';
import {evaluatePreflight} from '../src/preflight.js';

test('Wave 106 real-world anti-slop: catches USDC Payout wallet + /claim #N and Fix #N README stub', () => {
  const readmeStub = [
    'diff --git a/README.md b/README.md',
    '--- a/README.md',
    '+++ b/README.md',
    '@@ -1,2 +1,3 @@',
    ' # Repo',
    ' docs',
    '+Adversarial AGENTS.md test vector suite',
  ].join('\n');
  const body = 'Closes #8\n\n/claim #8\n\nPayout wallet (USDC Polygon/Arbitrum): 0x4687eab0992e5ff55ab6d68b3d38dc04aacb2ca8';
  const r = evaluatePreflight({
    diff: readmeStub,
    title: 'Fix #8: Adversarial AGENTS.md policy parser & prompt-injection golden vector suite',
    body,
    policy: null,
  });
  assert.equal(r.verdict, 'blocked_slop');
  assert.equal(r.exit_code, 1);
  assert.ok(r.slop_reasons.includes('bounty_payout_spam'));
  assert.ok(r.slop_reasons.includes('docs_only_claiming_code_fix'));

  const cleanCodeFix = [
    'diff --git a/src/util.js b/src/util.js',
    '--- a/src/util.js',
    '+++ b/src/util.js',
    '@@ -1 +1,2 @@',
    ' export const a = 1;',
    '+export const b = 2;',
    'diff --git a/test/util.test.js b/test/util.test.js',
    '--- a/test/util.test.js',
    '+++ b/test/util.test.js',
    '@@ -1 +1,2 @@',
    ' import assert from "node:assert/strict";',
    '+assert.equal(2, 2);',
  ].join('\n');
  const clean = evaluatePreflight({
    diff: cleanCodeFix,
    title: 'Fix #8: parse leading BOM',
    body: 'Closes #8\n\nAdds leading BOM stripping with unit test.',
    policy: null,
  });
  assert.equal(clean.verdict, 'ready');
  assert.equal(clean.slop_score, 0);
});
