import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {VECTORS, GOLDEN_PATH, runVector, checkExpect} from './helpers.js';

const golden = JSON.parse(fs.readFileSync(GOLDEN_PATH, 'utf8'));

test('every shared vector meets its expectations', () => {
  assert.ok(VECTORS.length >= 90, 'at least 90 vectors');
  const failures = [];
  for (const v of VECTORS) {
    const problems = checkExpect(v, runVector(v).report);
    if (problems.length) failures.push(`${v.name}: ${problems.join('; ')}`);
  }
  assert.deepEqual(failures, []);
});

test('reports and terminal text match golden.json byte for byte (the Python suite checks the same file)', () => {
  assert.deepEqual(Object.keys(golden).sort(), VECTORS.map(v => v.name).sort());
  for (const v of VECTORS) {
    const {report, terminal} = runVector(v);
    assert.deepEqual(report, golden[v.name].report, v.name);
    assert.equal(terminal, golden[v.name].terminal, v.name);
  }
});

test('vector names are unique', () => {
  assert.equal(new Set(VECTORS.map(v => v.name)).size, VECTORS.length);
});
