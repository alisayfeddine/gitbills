import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {parsePolicy} from '../src/policy.js';
import {asciiJson} from '../src/text.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const VECTORS_PATH = path.join(ROOT, 'test/vectors/agents-md-adversarial.json');
const {cases} = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));

test('agents-md-adversarial vector suite has at least 20 cases and satisfies all expectations', () => {
  assert.ok(cases.length >= 20, `expected >= 20 vectors, got ${cases.length}`);
  for (const c of cases) {
    const parsed = parsePolicy(c.text);
    assert.equal(parsed.found, c.expect.found, `${c.name}: found mismatch`);
    for (const [k, v] of Object.entries(c.expect)) {
      if (k === 'found') continue;
      assert.deepEqual(parsed.rules[k], v, `${c.name}: rules.${k} mismatch`);
    }
  }
});

test('agents-md-adversarial vectors are byte-identical between Node parsePolicy and Python parse_policy', () => {
  const py = process.platform === 'win32' ? 'python' : 'python3';
  const pyCode = [
    'import json, sys',
    'sys.path.insert(0, "python")',
    'from gitbills.policy import parse_policy',
    'from gitbills.text import ascii_json',
    'data = json.load(open("test/vectors/agents-md-adversarial.json", encoding="utf-8"))',
    'out = {c["name"]: ascii_json(parse_policy(c["text"])) for c in data["cases"]}',
    'sys.stdout.write(json.dumps(out))',
  ].join('\n');
  const pyOut = JSON.parse(execFileSync(py, ['-c', pyCode], {cwd: ROOT, encoding: 'utf8'}));
  for (const c of cases) {
    const jsJson = asciiJson(parsePolicy(c.text));
    assert.equal(jsJson, pyOut[c.name], `${c.name}: Node <-> Python parsePolicy byte mismatch`);
  }
});
