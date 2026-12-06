import test from 'node:test';
import assert from 'node:assert/strict';
import {parseVouchedTd, lookupVouchedTd, parseVouchComment, vouchCommand, cleanSha, cleanRepo, cleanLogin,
  parsePrRef} from '../src/index.js';

const SHA = '0123456789abcdef0123456789abcdef01234567';

test('VOUCHED.td: vouches, denouncements (which win), comments, other platforms', () => {
  const td = ['# trusted', 'alice', '@Bob details here', 'github:carol', 'gitlab:dave', '-mallory', 'mallory', 'eve',
    '- eve', '', '  # indented comment'].join('\n');
  const p = parseVouchedTd(td);
  assert.deepEqual(p.vouched, ['alice', 'bob', 'carol']);
  assert.deepEqual(p.denounced, ['eve', 'mallory']);
  assert.equal(p.other_platform_lines, 1);
  assert.equal(lookupVouchedTd(p, '@ALICE'), 'vouched');
  assert.equal(lookupVouchedTd(td, 'mallory'), 'denounced');
  assert.equal(lookupVouchedTd(td, 'zed'), 'unlisted');
  assert.equal(lookupVouchedTd(td, 'dependabot[bot]'), 'unlisted');
});

test('VOUCHED.td: a line with hidden characters never vouches but still denounces', () => {
  const zw = String.fromCharCode(0x200b), endash = String.fromCharCode(0x2013);
  const p = parseVouchedTd([`ali${zw}ce`, `-mal${zw}lory`, `${endash}trudy`].join('\n'));
  assert.deepEqual(p.vouched, []);
  assert.deepEqual(p.denounced, ['mallory', 'trudy']);
  assert.equal(p.unsafe_lines, 2);
});

test('vouch commands pin a full SHA; short SHAs are refused with a hint', () => {
  assert.equal(vouchCommand(SHA), `/gitbills vouch ${SHA}`);
  assert.equal(vouchCommand(SHA.toUpperCase(), true), `/gitbills vouch ${SHA} --scout`);
  assert.throws(() => cleanSha('0123456'), e => e.code === 'invalid_sha' && /short SHA/.test(e.message));
  assert.throws(() => cleanSha(`${SHA}0`), e => e.code === 'invalid_sha');
  assert.throws(() => cleanSha('z'.repeat(40)), e => e.code === 'invalid_sha');
});

test('the older command name gitbills.com receipts print counts; [bot] accounts are listed and denounced like anyone', () => {
  const legacy = `/${String.fromCharCode(0x76)}alun vouch ${SHA}`;
  assert.deepEqual(parseVouchComment(legacy), {sha: SHA, scout: false});
  assert.deepEqual(parseVouchComment(`${legacy} --scout`), {sha: SHA, scout: true});
  assert.equal(parseVouchComment(`/other vouch ${SHA}`), null);
  const p = parseVouchedTd('dependabot[bot]\n-evil[bot]\nwhat[bot]x\n');
  assert.deepEqual([p.vouched, p.denounced], [['dependabot[bot]'], ['evil[bot]']]);
  assert.equal(lookupVouchedTd(p, 'Dependabot[bot]'), 'vouched');
  assert.equal(lookupVouchedTd(p, 'evil[bot]'), 'denounced');
});

test('vouch comments: first non-blank line only, exact form', () => {
  assert.deepEqual(parseVouchComment(`\n  /gitbills vouch ${SHA}\nlooks good`), {sha: SHA, scout: false});
  assert.deepEqual(parseVouchComment(`/gitbills vouch ${SHA.toUpperCase()} --scout`), {sha: SHA, scout: true});
  assert.equal(parseVouchComment(`LGTM\n/gitbills vouch ${SHA}`), null);
  assert.equal(parseVouchComment('/gitbills vouch 0123456'), null);
  assert.equal(parseVouchComment(`/gitbills vouch ${SHA} please`), null);
});

test('repository, pull request and login syntax', () => {
  assert.equal(cleanRepo('Octo/Hello.World'), 'octo/hello.world');
  assert.equal(cleanRepo('https://github.com/Octo/Repo.git'), 'octo/repo');
  assert.equal(cleanRepo('https://gitbills.com/octo/repo/'), 'octo/repo');
  for (const bad of ['octo', 'octo/repo/x', '-octo/repo', 'octo/..', 'octo/repo.git', 'oc to/repo', '']) {
    assert.throws(() => cleanRepo(bad), e => e.code === 'invalid_repo', bad);
  }
  assert.deepEqual(parsePrRef('octo/repo#12'), {repo: 'octo/repo', number: 12});
  assert.deepEqual(parsePrRef('https://github.com/octo/repo/pull/7/files'), {repo: 'octo/repo', number: 7});
  assert.deepEqual(parsePrRef('https://gitbills.com/octo/repo/pull/9'), {repo: 'octo/repo', number: 9});
  assert.throws(() => parsePrRef('octo/repo'), e => e.code === 'invalid_pr');
  assert.throws(() => parsePrRef('octo/repo#0'), e => e.code === 'invalid_pr');
  assert.equal(cleanLogin('@octo-cat'), 'octo-cat');
  for (const bad of ['-x', 'x-', 'a--b', 'a'.repeat(40), 'a_b']) assert.throws(() => cleanLogin(bad), e => e.code === 'invalid_login', bad);
});
