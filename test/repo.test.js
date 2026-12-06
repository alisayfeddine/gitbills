import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {evaluatePreflight, VERSION, RULES} from '../src/index.js';

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.pytest_cache', 'dist', 'build']);
function allFiles(dir = ROOT, out = []) {
  for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
    if (entry.isDirectory()) { if (!SKIP_DIRS.has(entry.name) && !entry.name.endsWith('.egg-info')) allFiles(path.join(dir, entry.name), out); }
    else out.push(path.join(dir, entry.name));
  }
  return out;
}
const rel = f => path.relative(ROOT, f).split(path.sep).join('/');
const FILES = allFiles();
const read = f => fs.readFileSync(f, 'latin1');

// The words are assembled from pieces so that this file does not match itself.
const FORBIDDEN = new RegExp(['er' + 'go', 'nano' + 'erg', 'te' + 'rg', 'zc' + 'ash', 'av' + 'l\\.js', '@fitz' + 'doud\\/va' + 'lun'].join('|'), 'i');
const JARGON = new RegExp(['va' + 'lun', 'bit' + 'coin', 'block' + 'chain', 'wal' + 'let', '\\bto' + 'kens\\b'].join('|'), 'i');

test('zero forbidden jargon: no file anywhere in the repository matches the forbidden pattern', () => {
  assert.ok(FILES.length > 40, 'the scan sees the whole tree');
  const hits = FILES.filter(f => FORBIDDEN.test(read(f))).map(rel);
  assert.deepEqual(hits, []);
});

test('zero product jargon from elsewhere either', () => {
  assert.deepEqual(FILES.filter(f => JARGON.test(read(f))).map(rel), []);
});

test('every file is plain ASCII (invisible and bidi characters are written as escapes)', () => {
  assert.deepEqual(FILES.filter(f => /[^\x09\x0a\x0d\x20-\x7e]/.test(read(f))).map(rel), []);
});

test('package.json: unscoped gitbills, zero dependencies, bin/main/types at the root layout', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'gitbills');
  assert.equal(pkg.version, VERSION);
  assert.equal(pkg.type, 'module');
  assert.deepEqual(pkg.bin, {gitbills: './bin/gitbills.js'});
  assert.equal(pkg.main, './src/index.js');
  assert.equal(pkg.types, './src/index.d.ts');
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(pkg.license, 'MIT');
  for (const f of [pkg.bin.gitbills, pkg.main, pkg.types]) assert.ok(fs.existsSync(path.join(ROOT, f)), f);
  assert.ok(read(path.join(ROOT, 'bin/gitbills.js')).startsWith('#!/usr/bin/env node\n'));
});

test('pyproject.toml: same name and version, no dependencies, console script, package under python/', () => {
  const py = read(path.join(ROOT, 'pyproject.toml'));
  assert.match(py, /^name = "gitbills"$/m);
  assert.match(py, new RegExp(`^version = "${VERSION.replace(/\./g, '\\.')}"$`, 'm'));
  assert.match(py, /^dependencies = \[\]$/m);
  assert.match(py, /^gitbills = "gitbills\.cli:main"$/m);
  assert.match(py, /^where = \["python"\]$/m);
  assert.match(py, /^requires-python = ">=3\.10"$/m);
  assert.match(read(path.join(ROOT, 'python/gitbills/remote.py')), new RegExp(`^VERSION = '${VERSION}'$`, 'm'));
});

test('the skill: SKILL.md at the root and in skills/gitbills are identical, with the agreed frontmatter', () => {
  const a = read(path.join(ROOT, 'SKILL.md')), b = read(path.join(ROOT, 'skills/gitbills/SKILL.md'));
  assert.equal(a, b);
  const fm = /^---\n([\s\S]*?)\n---\n/.exec(a);
  assert.ok(fm, 'frontmatter');
  const head = fm[1];
  assert.match(head, /^name: gitbills$/m);
  assert.match(head, new RegExp(`^version: ${VERSION.replace(/\./g, '\\.')}$`, 'm'));
  assert.match(head, /^description: "Run offline PR security\/slop\/AGENTS\.md preflight before gh pr create, inspect maintainer PR queues via GitBills URL swap, and earn or co-sign Scout Aval standing\."$/m);
  assert.match(head, /^tags: \[github, pull-requests, security, code-review, agents-md, standing\]$/m);
  assert.match(head, /^homepage: https:\/\/gitbills\.com$/m);
  assert.match(head, /^repository: https:\/\/github\.com\/fitzss\/gitbills$/m);
  for (const step of ['gitbills policy', 'npx --yes github:fitzss/gitbills preflight --markdown', 'gh pr create', '/gitbills vouch', '--scout', 'hermes skills install fitzss/gitbills']) {
    assert.ok(a.includes(step), step);
  }
});

test('the devcontainer feature and the Claude Code hook are in place', () => {
  const feature = JSON.parse(fs.readFileSync(path.join(ROOT, 'devcontainer-features/src/gitbills/devcontainer-feature.json'), 'utf8'));
  assert.equal(feature.id, 'gitbills');
  assert.equal(feature.version, VERSION);
  const install = read(path.join(ROOT, 'devcontainer-features/src/gitbills/install.sh'));
  assert.ok(install.startsWith('#!/bin/sh') || install.startsWith('#!/usr/bin/env bash') || install.startsWith('#!/bin/bash'));
  assert.ok(fs.existsSync(path.join(ROOT, 'integrations/claude-code/pre-pr-hook.mjs')));
  assert.ok(fs.existsSync(path.join(ROOT, 'integrations/claude-code/gitbills-preflight.md')));
});

test('workflows pin every action to a full commit SHA', () => {
  const dir = path.join(ROOT, '.github/workflows');
  for (const name of fs.readdirSync(dir)) {
    for (const line of read(path.join(dir, name)).split('\n')) {
      const m = /^\s*-?\s*uses:\s*([^\s#]+)/.exec(line);
      if (m && !m[1].startsWith('./')) assert.match(m[1], /@[0-9a-f]{40}$/, `${name}: ${m[1]}`);
    }
  }
});

test('the npm package stays small: gzip of the packed files is under 50 KB', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const packed = new Set(['package.json', 'README.md', 'LICENSE']);
  for (const entry of pkg.files) {
    for (const f of FILES.map(rel)) if (entry.endsWith('/') ? f.startsWith(entry) : f === entry) packed.add(f);
  }
  assert.ok(packed.has('src/index.js') && packed.has('bin/gitbills.js'));
  assert.ok(![...packed].some(f => f.startsWith('python/') || f.startsWith('test/') || f === 'bin/gitbills-action.js'));
  // The tarball npm pack writes: a ustar header per file (package/<path>, npm's fixed 1985 mtime), 512-byte padding.
  const header = (name, size) => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100);
    h.write('0000644\0', 100);
    h.write('0000000\0', 108);
    h.write('0000000\0', 116);
    h.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
    h.write(`${(499162500).toString(8).padStart(11, '0')}\0`, 136);
    h.write('        0', 148);
    h.write('ustar\u000000', 257);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
    return h;
  };
  const parts = [];
  for (const f of [...packed].sort()) {
    const data = fs.readFileSync(path.join(ROOT, f));
    parts.push(header(`package/${f}`, data.length), data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  const gz = zlib.gzipSync(Buffer.concat(parts), {level: 9}).length;
  assert.ok(gz < 50_000, `about ${gz} bytes gzipped`);
});

test('dogfood: every file in this repository passes its own 14 rules (nothing critical or high)', () => {
  const findings = [];
  for (const f of FILES) {
    const r = rel(f);
    const lines = read(f).split('\n');
    if (lines.at(-1) === '') lines.pop();
    if (!lines.length) continue;
    const diff = [`diff --git a/${r} b/${r}`, 'new file mode 100644', '--- /dev/null', `+++ b/${r}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l.replace(/\r$/, '')}`), ''].join('\n');
    const report = evaluatePreflight({diff, policy: null});
    for (const s of report.signals) {
      if (s.source === 'security' && (s.severity === 'critical' || s.severity === 'high')) findings.push(`${r}:${s.line} ${s.rule}/${s.detail}`);
    }
  }
  assert.deepEqual(findings, []);
});

test('Node and Python hold the same 57-variant rule table, pattern for pattern', {skip: !pythonCmd() && 'python is not installed'}, () => {
  const py = pythonCmd();
  const code = 'import json,sys; sys.path.insert(0, sys.argv[1]); from gitbills.scan import RULES; print(json.dumps([dict(r) for r in RULES]))';
  const out = execFileSync(py, ['-B', '-c', code, path.join(ROOT, 'python')], {encoding: 'utf8'});
  assert.deepEqual(JSON.parse(out), RULES.map(r => ({...r})));
});

function pythonCmd() {
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      const v = execFileSync(c, ['-c', 'import sys; print(sys.version_info >= (3, 10))'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      if (v.trim() === 'True') return c;
    } catch { /* try the next */ }
  }
  return null;
}
