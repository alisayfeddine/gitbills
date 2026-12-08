import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import {ROOT} from './helpers.js';
import {requestJson, normalizeTriage, normalizeReceipt, formatReceiptMarkdown, normalizeStanding, breakerHealth, cleanApiBase, cleanOrigin, standingTier, VERSION}
  from '../src/index.js';

function serve(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, base: `http://127.0.0.1:${server.address().port}`}));
  });
}

test('requestJson refuses redirects, caps the answer and times out', async () => {
  const {server, base} = await serve((req, res) => {
    if (req.url === '/redirect') { res.writeHead(302, {location: 'https://evil.example/'}); res.end(); return; }
    if (req.url === '/big') { res.writeHead(200); res.end('x'.repeat(5000)); return; }
    if (req.url === '/slow') { setTimeout(() => { res.writeHead(200); res.end('{}'); }, 1500); return; }
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({ok: true, ua: req.headers['user-agent']}));
  });
  try {
    const ok = await requestJson(`${base}/ok`);
    assert.equal(ok.status, 200);
    assert.equal(ok.json.ok, true);
    assert.equal(ok.json.ua, `gitbills-cli/${VERSION}`);
    await assert.rejects(requestJson(`${base}/redirect`), e => e.code === 'network_error' && /redirects are refused/.test(e.message));
    await assert.rejects(requestJson(`${base}/big`, {maxBytes: 1000}), e => e.code === 'response_too_large');
    await assert.rejects(requestJson(`${base}/slow`, {timeoutMs: 200}), e => e.code === 'timeout');
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
});

test('hostile triage answers are cleaned: unknown buckets, prototype keys, bad SHAs, long titles', () => {
  const t = normalizeTriage({
    buckets: {__proto__: [1], constructor: [2], ready_for_review: [3, -1, 'x']},
    prs: [{pr_number: 3, title: 'x'.repeat(500), author: 'bad login!', head_sha: 'nothex', bucket_reasons: ['ok_reason', 'Bad Reason', 5]},
      {number: 4, bucket: 'needs_vouch_or_bond', head: {sha: 'A'.repeat(40)}, user: {login: 'dependabot[bot]'}}],
  }, 'octo/repo', 'https://gitbills.com/octo/repo');
  assert.equal(t.buckets.ready_for_review.length, 1);
  const row = t.buckets.ready_for_review[0];
  assert.equal(row.title.length, 123);
  assert.equal(row.author, null);
  assert.deepEqual(row.reasons, ['ok_reason']);
  assert.equal(t.buckets.needs_vouch[0].vouch_command, `/gitbills vouch ${'a'.repeat(40)}`);
  assert.equal(t.buckets.needs_vouch[0].author, 'dependabot[bot]');
  assert.equal(t.scanned, 2);
});

test('receipts rebuild every URL from the repository and number', () => {
  const r = normalizeReceipt({verdict: '<script>', head_sha: 'z', badge_png_url: 'https://gitbills.com/og/x.png',
    receipt_url: 'https://evil.example', security: {risk_grade: 'Z'}}, 'octo/repo', 5, 'https://gitbills.com');
  assert.equal(r.verdict, 'unknown');
  assert.equal(r.receipt_url, 'https://gitbills.com/octo/repo/pull/5');
  assert.equal(r.badge_png_url, 'https://gitbills.com/og/x.png');
  assert.equal(r.risk_grade, '?');
  assert.equal(r.vouch_command, null);
  const ogImg = normalizeReceipt({verdict: 'ready_for_review', og_image_url: 'https://gitbills.com/og/pr/octo/repo/5.png'},
    'octo/repo', 5, 'https://gitbills.com');
  assert.equal(ogImg.badge_png_url, 'https://gitbills.com/og/pr/octo/repo/5.png');
  const evilImg = normalizeReceipt({verdict: 'ready_for_review', og_image_url: 'https://evil.example/og.png'},
    'octo/repo', 5, 'https://gitbills.com');
  assert.equal(evilImg.badge_png_url, null);
  const sample = {
    verdict: 'ready_for_review',
    head_sha: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
    security: {risk_grade: 'A', signal_count: 1},
    layer1: {score: 4},
    standing: {label: '1,063 external merges (92%)'},
    og_image_url: 'https://gitbills.com/og/pr/octo/repo/5.png',
  };
  const norm = normalizeReceipt(sample, 'octo/repo', 5, 'https://gitbills.com');
  const md = formatReceiptMarkdown(norm);
  assert.equal(md, '**GitBills PR Receipt (`ready_for_review`):** commit `a1b2c3d4e5f6` | Security `A` (1 signal) | Tripwire `4/100` | Standing `1,063 external merges (92%)` | [octo/repo#5](https://gitbills.com/octo/repo/pull/5)');
  let pyOut = null;
  for (const c of [process.env.GITBILLS_TEST_PYTHON, 'python3', 'python'].filter(Boolean)) {
    try {
      pyOut = execFileSync(c, ['-B', '-c',
        'import json,sys; sys.path.insert(0, sys.argv[1]); from gitbills.remote import normalize_receipt, format_receipt_markdown; '
        + 'r = normalize_receipt(json.loads(sys.argv[2]), "octo/repo", 5, "https://gitbills.com"); print(format_receipt_markdown(r), end="")',
        path.join(ROOT, 'python'), JSON.stringify(sample)], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
      break;
    } catch { /* try next python */ }
  }
  if (pyOut !== null) assert.equal(pyOut, md);
});

test('the Scout circuit breaker is gitbills.com\'s: tripped above 22% rejected as slop once 3 avals are judged', () => {
  assert.deepEqual(breakerHealth(2, 2), {status: 'warming_up', adverse_pct: 100});
  assert.deepEqual(breakerHealth(5, 1), {status: 'clear', adverse_pct: 20});
  assert.deepEqual(breakerHealth(100, 22), {status: 'clear', adverse_pct: 22});
  assert.deepEqual(breakerHealth(100, 23), {status: 'tripped', adverse_pct: 23});
  assert.deepEqual(breakerHealth(9, 2), {status: 'tripped', adverse_pct: 22.2});
  assert.deepEqual(breakerHealth(4537, 1000), {status: 'tripped', adverse_pct: 22}, 'whole numbers decide, never the rounded percent');
  assert.deepEqual(breakerHealth(5, 9), {status: 'unknown', adverse_pct: null});
  const s = normalizeStanding({protocol: 'gitbills-standing/1', circuit_breaker: {tripped: true, adverse_rate: 7},
    stats: {merged_prs: 'x', scouted_merged_prs: 30, scouted_rejected_prs: 10, adverse_rate: 0.25}, merge_receipts: [{repo: 'a/b', pr_number: 3}]},
  'x', 'https://gitbills.com');
  assert.equal(s.scout.judged, 40);
  assert.equal(s.merged_prs, 1, 'a count the server garbles falls back to the receipts listed');
  assert.deepEqual(s.circuit_breaker, {server: 'tripped', local: 'tripped', adverse_rate: 0.25, adverse_pct: 25, threshold_pct: 22, min_judged: 3});
});

// [merged, closed unmerged, opened in 7 days, tier, merge rate, burst warning]; python/tests/test_repo.py holds the same table.
const TIERS = [[0, 0, 0, 'newcomer', null, false], [1, 0, 0, 'emerging_contributor', 1, false], [5, 2, 0, 'proven_contributor', 0.7143, false],
  [5, 3, 0, 'emerging_contributor', 0.625, false], [7, 3, 0, 'proven_contributor', 0.7, false], [4, 0, 0, 'emerging_contributor', 1, false],
  [0, 5, 0, 'high_volume_low_merge', 0, false], [0, 4, 0, 'newcomer', 0, false], [0, 0, 15, 'high_volume_low_merge', null, true],
  [0, 0, 14, 'newcomer', null, false], [1, 9, 20, 'high_volume_low_merge', 0.1, true], [10, 0, 20, 'proven_contributor', 1, false],
  [1, 3, 15, 'emerging_contributor', 0.25, false], [1, 4, 15, 'high_volume_low_merge', 0.2, true], [1, 31, 0, 'high_volume_low_merge', 0.0313, false],
  [1, 2, 0, 'emerging_contributor', 0.3333, false], [2, 1, 0, 'emerging_contributor', 0.6667, false], [1, 15, 0, 'high_volume_low_merge', 0.0625, false]];

test('standing tiers: the first that holds, from the counts; the merge rate rounds half up to 4 places', () => {
  for (const [m, c, w, tier, rate, burst] of TIERS) {
    assert.deepEqual(standingTier(m, c, w), {tier, external_merge_rate: rate, burst_warning: burst}, `${m} merged, ${c} closed, ${w} in 7 days`);
  }
});

test('origins and API bases: https or loopback http only, no paths for origins', () => {
  assert.equal(cleanOrigin('https://GitBills.com/'), 'https://gitbills.com');
  assert.equal(cleanOrigin('http://localhost:8080'), 'http://localhost:8080');
  for (const bad of ['http://gitbills.com', 'https://gitbills.com/x', 'https://user@gitbills.com', 'https://xn--gtbills-xya.com', 'javascript:alert(1)']) {
    assert.equal(cleanOrigin(bad), 'https://gitbills.com', bad);
  }
  assert.equal(cleanApiBase('https://ghe.example.com/api/v3/'), 'https://ghe.example.com/api/v3');
  assert.equal(cleanApiBase('http://evil.example'), 'https://api.github.com');
});
