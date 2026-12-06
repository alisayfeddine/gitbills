import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {ROOT} from './helpers.js';
import {parsePolicy, evaluatePolicy, parseDiff, appendPolicyBlock, matchesProtected, POLICY_BLOCK, POLICY_HEADING, POLICY_RULE_KEYS,
  POLICY_REMEDIATIONS, formatPolicyTerminal} from '../src/index.js';

const CASES = JSON.parse(fs.readFileSync(path.join(ROOT, 'test/vectors/policy.json'), 'utf8')).cases;
const setRules = rules => Object.fromEntries(Object.entries(rules).filter(([, v]) => v !== null && !(Array.isArray(v) && !v.length)));
const SITE_BLOCK = ['## Pull requests from agents', '- agents: allowed_with_preflight', '- max_open_prs_per_author: 2', '- max_diff_lines: 800',
  '- require_linked_issue: true', '- require_disclosure: true', '- require_tests_for_code: true', '- commercial_vendor_prs: require_vouch',
  '- scout_vouches: allow'].join('\n');

test('shared policy cases: each text reads exactly as test/vectors/policy.json says (the Python suite checks the same file)', () => {
  assert.ok(CASES.length >= 18);
  assert.equal(new Set(CASES.map(c => c.name)).size, CASES.length, 'case names are unique');
  for (const c of CASES) {
    const p = parsePolicy(c.text.join('\n'));
    assert.deepEqual({found: p.found, heading_line: p.heading_line, rules: setRules(p.rules), unrecognized: p.unrecognized},
      {found: c.found, heading_line: c.heading_line, rules: c.rules, unrecognized: c.unrecognized}, c.name);
  }
});

test('the gitbills.com block: every line read, nothing left over, and the same rules with CRLF line ends', () => {
  const p = parsePolicy(SITE_BLOCK);
  assert.equal(p.found, true);
  assert.deepEqual(p.unrecognized, []);
  assert.deepEqual(setRules(p.rules), {preflight: true, max_lines_changed: 800, tests: 'required', issue_link: 'required',
    ai_disclosure: 'required', agents: 'allowed_with_preflight', max_open_prs_per_author: 2, commercial_vendor_prs: 'require_vouch',
    scout_vouches: 'allow'});
  assert.deepEqual(parsePolicy(SITE_BLOCK.replace(/\n/g, '\r\n')), p);
  assert.deepEqual(parsePolicy(SITE_BLOCK.replace(/^- /gm, '')), p, 'plain lines read like bullets');
});

test('snake_case keys keep their words: _ reads as -, emphasis around a key goes', () => {
  for (const key of ['max_diff_lines', '**max_diff_lines**', '__max_diff_lines__', '*max_diff_lines*', '_max_diff_lines_', '`max_diff_lines`',
    'Max diff lines', 'max-diff-lines', 'MAX_DIFF_LINES']) {
    assert.equal(parsePolicy(`${POLICY_HEADING}\n- ${key}: 500\n`).rules.max_lines_changed, 500, key);
  }
  assert.equal(parsePolicy(`${POLICY_HEADING}\n- maxdifflines: 500\n`).rules.max_lines_changed, null, 'words run together are no key');
});

test('agents: maintainers_only is a high policy finding offline, with its own remediation', () => {
  const diff = parseDiff('diff --git a/docs/x.md b/docs/x.md\nnew file mode 100644\n--- /dev/null\n+++ b/docs/x.md\n@@ -0,0 +1,1 @@\n+More.\n');
  const findings = evaluatePolicy(diff, parsePolicy(`${POLICY_HEADING}\nagents: maintainers_only\n`).rules);
  assert.deepEqual(findings, [{rule: 'agents_maintainers_only', detail: 'AGENTS.md restricts agent pull requests to repository maintainers',
    severity: 'high', path: null}]);
  assert.match(POLICY_REMEDIATIONS.agents_maintainers_only, /maintainer/);
  for (const agents of ['allowed', 'allowed_with_preflight', 'vouched_only']) {
    const rules = {...parsePolicy('').rules, agents};
    assert.deepEqual(evaluatePolicy(diff, rules), [], `${agents} blocks nothing offline`);
  }
  const {agents: unset, ...older} = parsePolicy('').rules;
  assert.equal(unset, null);
  assert.deepEqual(evaluatePolicy(diff, older), [], 'a rules object from before agents existed still works');
});

test('a long run of spaces in a policy line parses in linear time', () => {
  const run = ' '.repeat(250_000);
  const started = performance.now();
  const p = parsePolicy(`${POLICY_HEADING}\n- Tests: a${run}b\nagents:${run}welcome\n- Protected paths: a${run}b, c\n`);
  assert.ok(performance.now() - started < 2000, `${Math.round(performance.now() - started)} ms`);
  assert.equal(p.rules.tests, 'optional');
  assert.equal(p.rules.agents, 'allowed');
  assert.deepEqual(p.rules.protected_paths, ['c']);
});

test('the four headings gitbills.com reads open the section: level 2 or 3, any case, a closing colon or #s', () => {
  for (const h of ['## Pull requests from agents', '### Pull request from AI agents:', '## Agent pull requests', '### AI agent pull request ##',
    '## GitBills', '### gitbills policy:', '## GITBILLS POLICY ###', '##\tGitBills\t:\t#']) {
    const p = parsePolicy(`# Rules\n${h}\nagents: welcome\n`);
    assert.deepEqual([p.found, p.heading_line, p.rules.agents], [true, 2, 'allowed'], h);
  }
  for (const h of ['# GitBills', '#### GitBills', '##GitBills', '## Git Bills', '## GitBills policies', '## The GitBills policy',
    '## Agents pull requests', '## Pull requests from agent', '## GitBills: rules', '## gitbillspolicy']) {
    assert.equal(parsePolicy(`${h}\nagents: welcome\n`).found, false, h);
  }
});

test('a heading line with long runs of spaces and tabs is matched in linear time', () => {
  const run = ' \t'.repeat(125_000);
  const started = performance.now();
  for (const h of [`## GitBills${run}x`, `## Pull requests from agents${run}:${run}#${run}x`, `### gitbills${run}policy${run}:x`,
    `## AI agent pull requests${run}##${run}#x`]) {
    assert.equal(parsePolicy(`${h}\nagents: welcome\n`).found, false);
  }
  assert.equal(parsePolicy(`## GitBills${run}:${run}##${run}\nagents: welcome\n`).rules.agents, 'allowed');
  assert.ok(performance.now() - started < 2000, `${Math.round(performance.now() - started)} ms`);
});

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

test('keys and values named like Object.prototype members are just unknown lines', () => {
  const p = parsePolicy(`${POLICY_HEADING}\n- Constructor: x\n- __proto__: y\n- toString: z\nhasOwnProperty: 1\n- agents: constructor\n- scout_vouches: __proto__\n`);
  assert.deepEqual(Object.keys(p.rules), [...POLICY_RULE_KEYS]);
  assert.deepEqual(Object.keys(p.rules).sort(), ['agents', 'ai_disclosure', 'commercial_vendor_prs', 'dependencies', 'issue_link',
    'max_files_changed', 'max_lines_changed', 'max_open_prs_per_author', 'preflight', 'protected_paths', 'scout_vouches', 'tests', 'vouch']);
  assert.equal(p.unrecognized.length, 6);
  assert.deepEqual(setRules(p.rules), {});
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
  assert.throws(() => appendPolicyBlock('# Rules\n\n### GitBills\n- Tests: required\n'),
    e => e.code === 'policy_exists' && e.message === 'AGENTS.md already has a policy section; edit it instead.');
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

test('terminal view lists rules and unread lines', () => {
  const text = formatPolicyTerminal(parsePolicy(`${POLICY_HEADING}\n- Tests: required\n- Hello: there\n`), 'AGENTS.md');
  assert.match(text, /^  Section at line 1$/m);
  assert.match(formatPolicyTerminal(parsePolicy('# Rules\n\n### GitBills\n- Tests: required\n'), 'AGENTS.md'), /^  Section at line 3$/m);
  assert.match(text, /- tests: required/);
  assert.match(text, /Not read: "Hello: there"/);
  assert.match(formatPolicyTerminal(parsePolicy(''), 'AGENTS.md (missing)'), /gitbills policy --init/);
  const site = formatPolicyTerminal(parsePolicy(SITE_BLOCK), 'AGENTS.md');
  for (const line of ['- preflight: required', '- max_lines_changed: 800', '- agents: allowed_with_preflight', '- max_open_prs_per_author: 2',
    '- commercial_vendor_prs: require_vouch', '- scout_vouches: allow']) assert.ok(site.includes(line), line);
  assert.ok(!site.includes('Not read'));
});
