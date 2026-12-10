import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {evaluatePreflight, VERSION, RULES, NPX_COMMAND, UVX_COMMAND, MCP_TOOLS, asciiJson} from '../src/index.js';

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.pytest_cache', 'dist', 'build', 'out']);
function allFiles(dir = ROOT, out = []) {
  for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
    if (entry.isDirectory()) { if (!SKIP_DIRS.has(entry.name) && !entry.name.endsWith('.egg-info')) allFiles(path.join(dir, entry.name), out); }
    else if (entry.name !== '.git') out.push(path.join(dir, entry.name));  // a git worktree's .git is a file
  }
  return out;
}
const rel = f => path.relative(ROOT, f).split(path.sep).join('/');
const FILES = allFiles();
const read = f => fs.readFileSync(f, 'latin1');

// The words are assembled from pieces so that this file does not match itself.
const FORBIDDEN = new RegExp(['air' + 'drop', 'pre' + 'sale', 'meme' + 'coin', 'shit' + 'coin', 'guaranteed\\s+' + 'yield'].join('|'), 'i');
const JARGON = new RegExp(['C:\\\\+Users\\\\+' + 'fitzd', '/home/' + 'fitzd', 'valun-fix-' + 'inbox'].join('|'), 'i');

test('zero token-hype jargon: no file anywhere in the repository matches the forbidden pattern', () => {
  assert.ok(FILES.length > 40, 'the scan sees the whole tree');
  const hits = FILES.filter(f => FORBIDDEN.test(read(f))).map(rel);
  assert.deepEqual(hits, []);
});

test('zero leaked local host paths or private inbox names anywhere in the repository', () => {
  assert.deepEqual(FILES.filter(f => JARGON.test(read(f))).map(rel), []);
});

// The one binary exception: the browser extension's three icons (test/extension.test.js decodes each one and checks
// every pixel against extension/build.js, which draws them).
const BINARY_FILES = new Set(['extension/icon16.png', 'extension/icon48.png', 'extension/icon128.png']);
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

test('every file is plain ASCII (invisible and bidi characters are written as escapes), but the extension\'s PNG icons', () => {
  assert.deepEqual(FILES.filter(f => !BINARY_FILES.has(rel(f)) && /[^\x09\x0a\x0d\x20-\x7e]/.test(read(f))).map(rel), []);
  for (const f of BINARY_FILES) assert.ok(fs.readFileSync(path.join(ROOT, f)).subarray(0, 8).equals(PNG_SIGNATURE), `${f} is a PNG`);
});

test('package.json: unscoped gitbills, zero dependencies, bin/main/types at the root layout', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'gitbills');
  assert.equal(pkg.version, VERSION);
  assert.equal(pkg.mcpName, 'io.github.fitzss/gitbills');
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
  assert.match(read(path.join(ROOT, 'python/gitbills/version.py')), new RegExp(`^VERSION = '${VERSION}'$`, 'm'));
  assert.match(read(path.join(ROOT, 'src/version.js')), new RegExp(`^export const VERSION = '${VERSION}';$`, 'm'));
  assert.equal(NPX_COMMAND, `npx --yes github:fitzss/gitbills#v${VERSION}`);
  assert.equal(UVX_COMMAND, `uvx --from gitbills==${VERSION} gitbills`);
});

test('nothing installs gitbills by an unpinned name: every command names this release (on PyPI, or its GitHub tag)', () => {
  const bad = [];
  // PyPI's gitbills is this project's, so `gitbills==X.Y.Z` is a pin; npm's name is not, so npm installs take the tag.
  const unpinnedRegistry = /\b(?:npm\s+(?:i|install)\b[^\n`]*?\s|pipx?\s+install\s+|uvx\s+|npx\s+(?:--yes\s+)?)gitbills(?![\w@#\/.=-])|\bimport\(\s*['"]gitbills['"]\s*\)|install `gitbills` from ClawHub|\bnpm\s+(?:i|install)\b[^\n`]*\sgitbills==/;
  const stalePypi = new RegExp(`gitbills==(?!${VERSION.replace(/\./g, '\\.')}\\b|\\$\\{VERSION\\}|%s|X\\.Y\\.Z\\b)`);
  // A spec is pinned to a release tag (literally, or from VERSION in the version modules), or to install.sh's $REF; the
  // package.json repository URL names no release and installs nothing.
  const pinnedSpec = /github:fitzss\/gitbills(?!#v(?:\d+\.\d+\.\d+\b|\$\{VERSION\}|%s)|#\$REF\b)|git\+https:\/\/github\.com\/fitzss\/gitbills(?!@v(?:\d+\.\d+\.\d+\b|\$\{VERSION\}|%s)|@\$REF\b|\.git")/;
  for (const f of FILES) {
    const r = rel(f);
    if (r.startsWith('test/') || r.startsWith('python/tests/')) continue;
    read(f).split('\n').forEach((line, i) => {
      if (unpinnedRegistry.test(line) || pinnedSpec.test(line) || stalePypi.test(line)) bad.push(`${r}:${i + 1}: ${line.trim().slice(0, 120)}`);
    });
  }
  assert.deepEqual(bad, []);
  const pinned = new RegExp(`#v${VERSION.replace(/\./g, '\\.')}\\b|@v${VERSION.replace(/\./g, '\\.')}\\b`);
  for (const f of ['README.md', 'SKILL.md', 'AGENTS.md', 'integrations/claude-code/gitbills-preflight.md', 'integrations/claude-code/pre-pr-hook.mjs']) {
    assert.match(read(path.join(ROOT, f)), pinned, f);
  }
});

test('the release builds without an OIDC token and publishes only the tested files, each registry behind its own switch', () => {
  const yml = read(path.join(ROOT, '.github/workflows/release.yml'));
  const job = name => (new RegExp(`^  ${name}:\\n([\\s\\S]*?)(?=^  [a-z][a-z-]*:\\n|(?![\\s\\S]))`, 'm').exec(yml) ?? [])[1] ?? '';
  const verify = job('verify'), pypi = job('pypi'), npm = job('npm');
  assert.ok(verify && pypi && npm);
  assert.ok(!verify.includes('id-token'), 'the build job holds no OIDC token');
  assert.match(verify, /git merge-base --is-ancestor "\$GITHUB_SHA" origin\/main/);
  assert.match(verify, /--require-hashes/);
  assert.match(verify, /build --no-isolation/);
  assert.match(verify, /npm pack --ignore-scripts/);
  assert.match(verify, /test "\$size" -lt 235000/);
  for (const [name, body, gate] of [['pypi', pypi, 'GITBILLS_PUBLISH_PYPI'], ['npm', npm, 'GITBILLS_PUBLISH_NPM']]) {
    assert.match(body, new RegExp(`if: vars\\.${gate} == 'true'`), name);
    assert.match(body, /id-token: write/, name);
    assert.match(body, /actions\/download-artifact@/, name);
    assert.ok(!/actions\/checkout@|pip install|npm (?:ci|install)|python -m build/.test(body), `${name} checks out and builds nothing`);
  }
  assert.match(npm, /npm publish \.\/npm\/gitbills-\*\.tgz --provenance --access public --ignore-scripts/);
  // The MCP Registry: server.json checked against the tag in verify, published from its artifact after PyPI, with a pinned,
  // checksummed and Sigstore-verified mcp-publisher, once PyPI serves the README's ownership marker.
  assert.match(verify, /require\('\.\/server\.json'\)\.version/);
  assert.match(verify, /require\('\.\/server\.json'\)\.packages\[0\]\.version/);
  assert.match(verify, /name: mcp-server\n\s+path: server\.json/);
  const mcp = job('mcp-registry');
  assert.match(mcp, /needs: \[verify, pypi, npm\]/);
  assert.match(mcp, /if: vars\.GITBILLS_PUBLISH_PYPI == 'true' && vars\.GITBILLS_PUBLISH_NPM == 'true'/);
  assert.match(mcp, /id-token: write/);
  assert.match(mcp, /MCP_PUBLISHER_VERSION: v1\.8\.4\n/);
  assert.match(mcp, /MCP_PUBLISHER_SHA256: 5dc2fd415369c73551259f31cd33e2aacc9e0d1021e7f08fef1492d93b781628\b/);
  assert.match(mcp, /sha256sum -c -/);
  assert.match(mcp, /cosign verify-blob --bundle/);
  assert.match(mcp, /https:\/\/pypi\.org\/pypi\/gitbills\/\$v\/json/);
  assert.match(mcp, /https:\/\/registry\.npmjs\.org\/gitbills\/\$v/);
  assert.match(mcp, /\.\/mcp-publisher validate\n\s+\.\/mcp-publisher login github-oidc\n\s+\.\/mcp-publisher publish/);
  assert.ok(!/actions\/checkout@|pip install|npm (?:ci|install)|python -m build/.test(mcp), 'mcp-registry checks out and builds nothing');
  const reqs = read(path.join(ROOT, '.github/release-build-requirements.txt')).split('\n').filter(l => l && !l.startsWith('#'));
  assert.equal(reqs.length, 4);
  for (const l of reqs) assert.match(l, /^[a-z_]+==[0-9.]+ --hash=sha256:[0-9a-f]{64}$/);
  const policy = read(path.join(ROOT, 'AGENTS.md'));
  for (const p of ['.github/', 'action.yml', 'action/', 'bin/', 'package.json', 'pyproject.toml', 'devcontainer-features/', 'integrations/']) {
    assert.ok(policy.includes(p), `AGENTS.md protects ${p}`);
  }
});

test('server.json lists this release in the MCP Registry, and the README PyPI shows names the server', () => {
  const s = JSON.parse(fs.readFileSync(path.join(ROOT, 'server.json'), 'utf8'));
  assert.equal(s.$schema, 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json');
  assert.equal(s.name, 'io.github.fitzss/gitbills');
  assert.equal(s.title, 'GitBills');
  assert.ok(s.description.length >= 1 && s.description.length <= 100, 'the schema allows 1 to 100 characters');
  assert.equal(s.version, VERSION);
  assert.deepEqual(s.repository, {url: 'https://github.com/fitzss/gitbills', source: 'github'});
  assert.deepEqual(s.remotes, [{type: 'streamable-http', url: 'https://gitbills.com/mcp'}]);
  assert.deepEqual(s.packages, [
    {registryType: 'pypi', registryBaseUrl: 'https://pypi.org', identifier: 'gitbills', version: VERSION,
      runtimeHint: 'uvx', transport: {type: 'stdio'}, packageArguments: [{type: 'positional', value: 'mcp'}]},
    {registryType: 'npm', registryBaseUrl: 'https://registry.npmjs.org', identifier: 'gitbills', version: VERSION,
      runtimeHint: 'npx', transport: {type: 'stdio'}, packageArguments: [{type: 'positional', value: 'mcp'}]}
  ]);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.mcpName, s.name, 'package.json mcpName proves npm package ownership');
  assert.match(read(path.join(ROOT, 'pyproject.toml')), /^readme = "README\.md"$/m, 'PyPI shows the README');
  const readme = read(path.join(ROOT, 'README.md'));
  assert.ok(readme.split('\n').slice(0, 5).includes(`<!-- mcp-name: ${s.name} -->`), 'the ownership marker near the top');
});

test('MCP directory manifests, Claude Code plugin/marketplace, action description, and 1-click install badges are valid', () => {
  const glama = JSON.parse(fs.readFileSync(path.join(ROOT, 'glama.json'), 'utf8'));
  assert.equal(glama.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.deepEqual(glama.maintainers, ['fitzss']);

  const smithery = read(path.join(ROOT, 'smithery.yaml'));
  assert.match(smithery, /type:\s*stdio/);
  assert.ok(smithery.includes(`gitbills@${VERSION}`), 'smithery.yaml pins this npm release');

  const mcpJson = JSON.parse(fs.readFileSync(path.join(ROOT, '.mcp.json'), 'utf8'));
  assert.deepEqual(mcpJson, {mcpServers: {gitbills: {type: 'http', url: 'https://gitbills.com/mcp'}}});

  const plugin = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude-plugin/plugin.json'), 'utf8'));
  assert.equal(plugin.name, 'gitbills');
  assert.equal(plugin.version, VERSION);
  assert.equal(plugin.privacyPolicyUrl, 'https://gitbills.com/privacy');

  const marketplace = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude-plugin/marketplace.json'), 'utf8'));
  assert.equal(marketplace.name, 'gitbills');
  assert.equal(marketplace.version, VERSION);
  assert.equal(marketplace.plugins[0].name, 'gitbills');
  assert.equal(marketplace.plugins[0].source, './');
  assert.equal(marketplace.plugins[0].version, VERSION);

  const skill = read(path.join(ROOT, 'skills/gitbills/SKILL.md'));
  for (const token of ['gitbills_pr_xray', 'gitbills_request_peer_review', 'gitbills_request_sandbox_proof',
    'pr_receipt_markdown', 'gitbills_poll_peer_jobs', 'gitbills_clear_suffolk_loop']) {
    assert.ok(skill.includes(token), `SKILL.md includes ${token}`);
  }

  const cursorUrl = 'cursor://anysphere.cursor-deeplink/mcp/install?name=gitbills&config=eyJ1cmwiOiJodHRwczovL2dpdGJpbGxzLmNvbS9tY3AifQ==';
  const vscodeUrl = 'vscode:mcp/install?%7B%22name%22%3A%22gitbills%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fgitbills.com%2Fmcp%22%7D';
  for (const relPath of ['README.md', 'llms-install.md']) {
    const text = read(path.join(ROOT, relPath));
    assert.ok(text.includes(cursorUrl), `${relPath} has 1-click Cursor link`);
    assert.ok(text.includes(vscodeUrl), `${relPath} has 1-click VS Code link`);
    assert.ok(text.includes('https://gitbills.com/connect'), `${relPath} links gitbills.com/connect`);
    assert.ok(text.includes('https://gitbills.com/.well-known/agent.json'), `${relPath} links agent.json`);
  }

  const actionDesc = /^description:\s*"([^"]+)"$/m.exec(read(path.join(ROOT, 'action.yml')));
  assert.ok(actionDesc && actionDesc[1].length < 125, `action.yml description must be < 125 chars (got ${actionDesc?.[1]?.length})`);
});

test('Node and Python serve the same MCP tool table, byte for byte', {skip: !pythonCmd() && 'python is not installed'}, () => {
  const code = 'import sys; sys.path.insert(0, sys.argv[1]); from gitbills.mcp import MCP_TOOLS; from gitbills.text import ascii_json; print(ascii_json(MCP_TOOLS, 0))';
  const out = execFileSync(pythonCmd(), ['-B', '-c', code, path.join(ROOT, 'python')], {encoding: 'utf8'});
  assert.equal(out.trim(), asciiJson(MCP_TOOLS, 0));
  assert.deepEqual(MCP_TOOLS.map(t => [t.name, t.annotations.readOnlyHint, t.annotations.destructiveHint, t.annotations.openWorldHint]),
    [['gitbills_preflight', true, false, false], ['gitbills_policy', true, false, true], ['gitbills_triage', true, false, true],
      ['gitbills_standing', true, false, true], ['gitbills_passport', true, false, true], ['gitbills_prove', false, false, false],
      ['gitbills_verify_bill', true, false, false], ['gitbills_credit', true, false, true],
      ['gitbills_bills', true, false, true], ['gitbills_attest', true, false, true],
      ['gitbills_clear', false, false, true], ['gitbills_challenge', false, false, true],
      ['gitbills_scout', false, false, true], ['gitbills_worker_feed', false, false, true],
      ['gitbills_par_scorecard', false, false, true], ['gitbills_observatory', true, false, true],
      ['gitbills_verify_request', false, false, true], ['gitbills_house', false, false, true],
      ['gitbills_agent_index', true, false, true], ['gitbills_review_request', false, false, true],
      ['gitbills_submit_review', false, false, true]]);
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
  for (const step of ['gitbills policy', `${NPX_COMMAND} preflight --markdown`, 'gh pr create', '/gitbills vouch', '--scout', 'hermes skills install fitzss/gitbills']) {
    assert.ok(a.includes(step), step);
  }
});

test('the devcontainer feature and the Claude Code hook are in place', () => {
  const feature = JSON.parse(fs.readFileSync(path.join(ROOT, 'devcontainer-features/src/gitbills/devcontainer-feature.json'), 'utf8'));
  assert.equal(feature.id, 'gitbills');
  assert.equal(feature.version, VERSION);
  assert.equal(feature.options.version.default, VERSION, 'the feature installs this release unless asked otherwise');
  const install = read(path.join(ROOT, 'devcontainer-features/src/gitbills/install.sh'));
  assert.ok(install.startsWith('#!/bin/sh') || install.startsWith('#!/usr/bin/env bash') || install.startsWith('#!/bin/bash'));
  assert.match(install, new RegExp(`^VERSION="\\$\\{VERSION:-${VERSION.replace(/\./g, '\\.')}\\}"$`, 'm'));
  assert.match(install, /^NPM_SPEC="github:fitzss\/gitbills#\$REF"$/m);
  assert.match(install, /^PIP_SPEC="git\+https:\/\/github\.com\/fitzss\/gitbills@\$REF"$/m);
  assert.match(install, /latest\) REF="main" ;;/, 'only latest follows main');
  assert.ok(!/\|\|\s*npm install|install "\$GIT_SPEC/.test(install), 'a pinned install never falls back to another spec');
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

test('the npm package stays small: gzip of the packed files is under 235 KB', () => {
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
  assert.ok(gz < 235_000, `about ${gz} bytes gzipped`);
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

test('Node and Python hold the same rule table, pattern for pattern', {skip: !pythonCmd() && 'python is not installed'}, () => {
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
