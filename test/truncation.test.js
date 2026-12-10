import test from 'node:test';
import assert from 'node:assert/strict';
import {parseDiff} from '../src/diff.js';
import {evaluateSlop} from '../src/slop.js';

function lines(prefix, count) {
  return Array.from({length: count}, (_, i) => `${prefix}const v_${i} = ${i};`).join('\n');
}

function truncatedCliDiff(rem = 300, add = 5) {
  return [
    'diff --git a/src/cli.js b/src/cli.js',
    'index 1111111..2222222 100644',
    '--- a/src/cli.js',
    '+++ b/src/cli.js',
    `@@ -1,${rem} +1,${add} @@`,
    lines('-', rem),
    lines('+', add),
    '',
  ].join('\n');
}

test('catastrophic_file_truncation catches LLM file wipes and avoids refactor/extraction/deletion false positives', () => {
  const wiped = evaluateSlop(parseDiff(truncatedCliDiff(300, 5)), {
    title: 'feat: Add JUnit XML output format (--junit)',
    body: 'Fixes #22.',
  });
  assert.equal(wiped.slop_detected, true);
  assert.ok(wiped.reasons.includes('catastrophic_file_truncation'));

  const extracted = evaluateSlop(parseDiff(truncatedCliDiff(300, 5) + [
    'diff --git a/src/junit.js b/src/junit.js',
    'new file mode 100644',
    'index 0000000..3333333',
    '--- /dev/null',
    '+++ b/src/junit.js',
    '@@ -0,0 +1,220 @@',
    lines('+', 220),
    '',
  ].join('\n')), {
    title: 'feat: Add JUnit XML output format (--junit)',
    body: 'Fixes #22.',
  });
  assert.equal(extracted.slop_detected, false);
  assert.ok(!extracted.reasons.includes('catastrophic_file_truncation'));

  const refactored = evaluateSlop(parseDiff(truncatedCliDiff(300, 5)), {
    title: 'refactor: remove legacy command parser',
    body: 'Dead code cleanup.',
  });
  assert.equal(refactored.slop_detected, false);
  assert.ok(!refactored.reasons.includes('catastrophic_file_truncation'));
});
