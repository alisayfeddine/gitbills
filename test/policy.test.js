import test from 'node:test';
import assert from 'node:assert/strict';
import {parsePolicy, appendPolicyBlock, matchesProtected, POLICY_BLOCK, POLICY_HEADING, formatPolicyTerminal} from '../src/index.js';

test('the policy block is six lines and reads back as its own rules', () => {
  assert.equal(POLICY_BLOCK.split('\n').length, 6);
  assert.equal(POLICY_BLOCK.split('\n')[0], POLICY_HEADING);
  const p = parsePolicy(POLICY_BLOCK);
  assert.equal(p.found, true);
  assert.equal(p.heading_line, 1);
  assert.deepEqual(p.unrecognized, []);
  assert.equal(p.rules.preflight, true);
  assert.equal(p.rules.max_files_changed, 25);
  assert.equal(p.rules.max_lines_changed, 800);
  assert.equal(p.rules.tests, 'required');
  assert.deepEqual(p.rules.protected_paths, ['.github/workflows/', 'LICENSE']);
});

test('bold keys, aliases, a level-3 heading, fenced examples and the next heading are handled', () => {
  const text = [
    '# Contributing', '', '```md', '## Pull requests from agents', '- Max files changed: 1', '```', '',
    '### Pull Requests From AI Agents', '- **Max changed files:** 7', '* Issue link: required', '- Disclose AI: yes',
    '- Dependencies: no new runtime dependencies', '- Forbidden paths: `secrets/`, `**/*.pem`', '- Be kind: always',
    '- Vouch: required for first-time contributors', '## Next section', '- Max lines changed: 3',
  ].join('\n');
  const p = parsePolicy(text);
  assert.equal(p.found, true);
  assert.equal(p.heading_line, 8);
  assert.equal(p.rules.max_files_changed, 7);
  assert.equal(p.rules.max_lines_changed, null, 'stops at the next heading of the same level or above');
  assert.equal(p.rules.issue_link, 'required');
  assert.equal(p.rules.ai_disclosure, 'required');
  assert.equal(p.rules.dependencies, 'none');
  assert.equal(p.rules.vouch, 'required');
  assert.deepEqual(p.rules.protected_paths, ['secrets/', '**/*.pem']);
  assert.deepEqual(p.unrecognized, ['Be kind: always']);
});

test('keys named like Object.prototype members are just unknown bullets', () => {
  const p = parsePolicy(`${POLICY_HEADING}\n- Constructor: x\n- __proto__: y\n- toString: z\n`);
  assert.deepEqual(Object.keys(p.rules).sort(), ['ai_disclosure', 'dependencies', 'issue_link', 'max_files_changed',
    'max_lines_changed', 'preflight', 'protected_paths', 'tests', 'vouch']);
  assert.equal(p.unrecognized.length, 3);
});

test('no section, and optional values', () => {
  assert.equal(parsePolicy('# AGENTS.md\nBe nice.\n').found, false);
  const p = parsePolicy(`${POLICY_HEADING}\n- Tests: optional\n- Preflight: optional\n`);
  assert.equal(p.rules.tests, 'optional');
  assert.equal(p.rules.preflight, false);
});

test('appendPolicyBlock adds the section once, with a blank line before it', () => {
  assert.equal(appendPolicyBlock(''), `${POLICY_BLOCK}\n`);
  assert.equal(appendPolicyBlock('# Rules'), `# Rules\n\n${POLICY_BLOCK}\n`);
  assert.equal(appendPolicyBlock('# Rules\n'), `# Rules\n\n${POLICY_BLOCK}\n`);
  assert.throws(() => appendPolicyBlock(POLICY_BLOCK), e => e.code === 'policy_exists');
});

test('protected paths: folders, exact files, globs', () => {
  assert.ok(matchesProtected('.github/workflows/ci.yml', '.github/workflows/'));
  assert.ok(matchesProtected('LICENSE', 'LICENSE'));
  assert.ok(!matchesProtected('LICENSE.md', 'LICENSE'));
  assert.ok(matchesProtected('infra/main.tf', 'infra'));
  assert.ok(matchesProtected('a/b/key.pem', '**/*.pem'));
  assert.ok(matchesProtected('docs/x/y.md', 'docs/**/*.md'));
  assert.ok(!matchesProtected('docs/x/y.txt', 'docs/**/*.md'));
  assert.ok(matchesProtected('config/prod/x.yml', 'config/*'), 'a folder glob covers what is inside it');
});

test('terminal view lists rules and unread bullets', () => {
  const text = formatPolicyTerminal(parsePolicy(`${POLICY_HEADING}\n- Tests: required\n- Hello: there\n`), 'AGENTS.md');
  assert.match(text, /- tests: required/);
  assert.match(text, /Not read: "Hello: there"/);
  assert.match(formatPolicyTerminal(parsePolicy(''), 'AGENTS.md (missing)'), /gitbills policy --init/);
});
