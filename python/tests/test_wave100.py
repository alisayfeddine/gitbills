"""Wave 100 (v0.11.0) tests: Adversarial Peer Review protocol (gitbills-review-request/1 & gitbills-review/1),
canonical sorted findings_sha256, deterministic run_adversarial_diff_review, cross-service verify_request + peer_review
Suffolk par clearing to 0, worker feed review_requests, CLI commands, and 20-tool MCP parity.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'python'))

from gitbills import (
    DEFAULT_REVIEW_REWARD_UNITS,
    MCP_TOOLS,
    OBLIGATION_KINDS,
    PEER_REVIEW_PROTOCOL,
    REVIEW_REQUEST_PROTOCOL,
    REVIEW_VERDICTS,
    VERSION,
    bound_diff_excerpt,
    collect_review_request_obligations,
    collect_verify_request_obligations,
    compute_findings_sha256,
    create_peer_review,
    create_peer_review_id,
    create_review_request,
    create_review_request_id,
    create_verify_request,
    fetch_peer_reviews,
    fetch_review_requests,
    fetch_worker_feed,
    generate_identity,
    handle_mcp_message,
    normalize_findings,
    normalize_worker_feed,
    peer_review_statement,
    post_peer_review,
    post_review_request,
    review_request_statement,
    review_request_to_obligation,
    run_adversarial_diff_review,
    solve_multilateral_clearing,
    verify_clearing_batch,
    verify_peer_review,
    verify_review_payload,
    verify_review_request,
)
from gitbills.cli import main as cli_main
from gitbills.mcp_server import MCP_TOOLS as MCP_SERVER_TOOLS
from gitbills.text import GitBillsError

CLEAN_WITH_TEST_DIFF = '\n'.join([
    'diff --git a/src/math.js b/src/math.js',
    '--- a/src/math.js',
    '+++ b/src/math.js',
    '@@ -1,3 +1,3 @@',
    ' export function add(a, b) {',
    '-  return a - b;',
    '+  return a + b;',
    ' }',
    'diff --git a/test/math.test.js b/test/math.test.js',
    '--- a/test/math.test.js',
    '+++ b/test/math.test.js',
    '@@ -1,2 +1,2 @@',
    ' import assert from "node:assert/strict";',
    '-assert.equal(add(1, 1), 0);',
    '+assert.equal(add(1, 2), 3);',
    '',
])

CODE_ONLY_DIFF = '\n'.join([
    'diff --git a/src/math.js b/src/math.js',
    '--- a/src/math.js',
    '+++ b/src/math.js',
    '@@ -1,3 +1,3 @@',
    ' export function add(a, b) {',
    '-  return a - b;',
    '+  return a + b;',
    ' }',
    '',
])


def run_cli(argv, cwd=ROOT, env=None, stdin_text=''):
    out, err = [], []
    code = cli_main(
        argv,
        out=out.append,
        err=err.append,
        env=os.environ if env is None else env,
        cwd=cwd,
        read_stdin=lambda _max: {'bytes': stdin_text.encode('utf-8')},
    )
    return code, '\n'.join(out), '\n'.join(err)


class Wave100Tests(unittest.TestCase):
    def test_review_statements_findings_sha256_anti_self_and_node_parity(self):
        self.assertEqual(VERSION, '0.11.1')
        self.assertEqual(len(MCP_TOOLS), 20)
        self.assertIs(MCP_SERVER_TOOLS, MCP_TOOLS)
        self.assertEqual(DEFAULT_REVIEW_REWARD_UNITS, 40_000)
        self.assertEqual(REVIEW_VERDICTS, ('approve', 'changes_requested', 'block'))
        self.assertRegex(create_review_request_id(), r'^gbrv_[0-9a-f]{16}\Z')
        self.assertRegex(create_peer_review_id(), r'^gbrr_[0-9a-f]{16}\Z')

        alice = generate_identity(handle='alice-dev')
        bob = generate_identity(handle='bob-reviewer')
        head_sha = 'a' * 40
        diff_hash = 'b' * 64

        req_fields = {
            'network': 'valun-testnet-1',
            'review_request_id': 'gbrv_0123456789abcdef',
            'requester_handle': 'alice-dev',
            'repo': 'Octo/Repo',
            'pr_number': 42,
            'target_head_sha': head_sha,
            'diff_sha256': diff_hash,
            'reward_units': 40_000,
            'created_at': '2026-12-09T12:00:00Z',
            'expires_at': '2027-01-08T12:00:00Z',
            'title': 'Fix arithmetic bug',
            'diff_excerpt': CLEAN_WITH_TEST_DIFF,
            'focus': ['Security', 'tests', 'security'],
        }
        req = create_review_request(req_fields, alice, deterministic=True)
        self.assertEqual(req['protocol'], REVIEW_REQUEST_PROTOCOL)
        self.assertEqual(req['repo'], 'octo/repo')
        self.assertEqual(req['focus'], ['security', 'tests'])
        req_stmt = review_request_statement(req)
        self.assertEqual(req_stmt.split('\n'), [
            'gitbills-review-request/1',
            'valun-testnet-1',
            'gbrv_0123456789abcdef',
            'alice-dev',
            alice['pubkey'],
            'octo/repo',
            '42',
            head_sha,
            diff_hash,
            '40000',
            '2026-12-09T12:00:00Z',
            '2027-01-08T12:00:00Z',
        ])
        self.assertTrue(verify_review_request(req)['ok'])
        self.assertTrue(verify_review_request(json.dumps(req))['ok'])
        self.assertTrue(verify_review_payload(req)['ok'])
        self.assertEqual(verify_review_request(dict(req, reward_units=1))['reason'], 'invalid_signature')
        self.assertEqual(len(bound_diff_excerpt('x' * 20_000).encode('utf-8')), 16_384)

        self.assertEqual(compute_findings_sha256([]), '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945')
        unsorted = [
            {'summary': 'Missing tests', 'code': 'missing_regression_tests', 'severity': 'medium'},
            {'line': 14, 'file': 'src/a.js', 'summary': 'Dangerous eval', 'severity': 'high', 'code': 'dangerous_eval'},
            {'file': 'src/a.js', 'line': 3, 'severity': 'critical', 'code': 'secret_leak', 'summary': 'Key exposed'},
            {'severity': 'high', 'code': 'dangerous_eval', 'file': 'src/a.js', 'line': 4, 'summary': 'Earlier line'},
        ]
        norm = normalize_findings(unsorted)
        self.assertEqual([list(f.keys()) for f in norm], [
            ['severity', 'code', 'summary', 'file', 'line'],
            ['severity', 'code', 'summary', 'file', 'line'],
            ['severity', 'code', 'summary', 'file', 'line'],
            ['severity', 'code', 'summary'],
        ])
        f_hash = compute_findings_sha256(unsorted)
        self.assertEqual(f_hash, compute_findings_sha256(list(reversed(unsorted))))

        rev_fields = {
            'network': 'valun-testnet-1',
            'review_id': 'gbrr_1122334455667788',
            'review_request_id': req['review_request_id'],
            'reviewer_handle': 'bob-reviewer',
            'repo': 'Octo/Repo',
            'pr_number': 42,
            'diff_sha256': diff_hash,
            'verdict': 'block',
            'findings': unsorted,
            'created_at': '2026-12-09T12:05:00Z',
        }
        rev = create_peer_review(rev_fields, bob, deterministic=True)
        self.assertEqual(rev['protocol'], PEER_REVIEW_PROTOCOL)
        self.assertEqual(rev['findings_sha256'], f_hash)
        rev_stmt = peer_review_statement(rev)
        self.assertEqual(rev_stmt.split('\n'), [
            'gitbills-review/1',
            'valun-testnet-1',
            'gbrr_1122334455667788',
            'gbrv_0123456789abcdef',
            'bob-reviewer',
            bob['pubkey'],
            'octo/repo',
            '42',
            diff_hash,
            'block',
            f_hash,
            '2026-12-09T12:05:00Z',
        ])
        self.assertTrue(verify_peer_review(rev)['ok'])
        self.assertTrue(verify_review_payload(rev)['ok'])
        self.assertEqual(verify_peer_review(dict(rev, findings=[]))['reason'], 'findings_sha256_mismatch')
        self.assertEqual(verify_peer_review(rev, requester_handle='bob-reviewer')['reason'], 'self_review_forbidden')
        self.assertEqual(verify_peer_review(rev, requester_pubkey=bob['pubkey'])['reason'], 'self_review_forbidden')
        with self.assertRaises(GitBillsError) as ctx:
            create_peer_review(dict(rev_fields, reviewer_handle='alice-dev', review_request=req), alice)
        self.assertEqual(ctx.exception.code, 'self_review_forbidden')

        if shutil.which('node'):
            js = (
                "import {createReviewRequest, reviewRequestStatement, createPeerReview, peerReviewStatement,"
                " computeFindingsSha256} from './src/index.js';"
                "const d = JSON.parse(process.argv[1]);"
                "const r = createReviewRequest(d.rf, d.skA, {deterministic: true});"
                "const v = createPeerReview(d.vf, d.skB, {deterministic: true});"
                "console.log(JSON.stringify({req: r, req_stmt: reviewRequestStatement(r),"
                " rev: v, rev_stmt: peerReviewStatement(v), fhash: computeFindingsSha256(d.vf.findings)}));"
            )
            p = subprocess.run(
                ['node', '--input-type=module', '-e', js,
                 json.dumps({'rf': req_fields, 'vf': rev_fields, 'skA': alice['secret_key'], 'skB': bob['secret_key']})],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['req_stmt'], req_stmt)
            self.assertEqual(got['req'], req)
            self.assertEqual(got['rev_stmt'], rev_stmt)
            self.assertEqual(got['rev'], rev)
            self.assertEqual(got['fhash'], f_hash)

    def test_deterministic_adversarial_diff_review_and_cross_service_clearing(self):
        clean = run_adversarial_diff_review(CLEAN_WITH_TEST_DIFF, title='fix: math (#12)', body='Fixes #12')
        self.assertEqual(clean['verdict'], 'approve')
        self.assertEqual(clean['finding_count'], 0)

        no_test = run_adversarial_diff_review(CODE_ONLY_DIFF, title='fix: math')
        self.assertEqual(no_test['verdict'], 'changes_requested')
        self.assertTrue(any(f['code'] == 'missing_regression_tests' for f in no_test['findings']))

        ronny = run_adversarial_diff_review(CLEAN_WITH_TEST_DIFF, title='fix: shell \x07backtick')
        self.assertEqual(ronny['verdict'], 'changes_requested')
        self.assertTrue(any(f['code'] == 'pipeline_control_char_artifact' and '0x07(BEL/^G)' in f['summary']
                            for f in ronny['findings']))

        bad_sink = 'ev' + 'al(userInput);'
        sec_diff = '\n'.join([
            'diff --git a/src/run.js b/src/run.js',
            '--- a/src/run.js',
            '+++ b/src/run.js',
            '@@ -1,2 +1,2 @@',
            ' // runner',
            '-export const run = x => x;',
            '+export const run = userInput => ' + bad_sink,
            'diff --git a/test/run.test.js b/test/run.test.js',
            '--- a/test/run.test.js',
            '+++ b/test/run.test.js',
            '@@ -1,1 +1,2 @@',
            ' import {run} from "../src/run.js";',
            '+console.log(run("1"));',
            '',
        ])
        sec = run_adversarial_diff_review(sec_diff, title='feat: dynamic')
        self.assertEqual(sec['verdict'], 'block')
        self.assertTrue(any(f['code'] == 'dangerous_eval' and f['severity'] == 'high' for f in sec['findings']))

        no_issue = run_adversarial_diff_review(CLEAN_WITH_TEST_DIFF, title='fix: math', require_linked_issue=True)
        self.assertEqual(no_issue['verdict'], 'block')
        self.assertTrue(any(f['code'] == 'missing_linked_issue' for f in no_issue['findings']))

        big_diff = '\n'.join([
            'diff --git a/src/big.js b/src/big.js',
            'new file mode 100644',
            '--- /dev/null',
            '+++ b/src/big.js',
            '@@ -0,0 +1,805 @@',
            *['+export const v%d = %d;' % (i, i) for i in range(805)],
            'diff --git a/test/big.test.js b/test/big.test.js',
            'new file mode 100644',
            '--- /dev/null',
            '+++ b/test/big.test.js',
            '@@ -0,0 +1,1 @@',
            '+import "../src/big.js";',
            '',
        ])
        big_res = run_adversarial_diff_review(big_diff, title='feat: big')
        self.assertEqual(big_res['verdict'], 'changes_requested')
        self.assertTrue(any(f['code'] == 'oversized_diff' for f in big_res['findings']))

        # Cross-service verify_request + peer_review Suffolk par clearing to 0
        self.assertEqual(OBLIGATION_KINDS, ('issue_bill', 'scout_bill', 'endorsement', 'verify_request', 'peer_review'))
        alice = generate_identity(handle='alice-dev')
        bob = generate_identity(handle='bob-peer')
        head = 'c' * 40
        diff_hash = 'd' * 64
        vr = dict(create_verify_request({
            'request_id': 'gbrq_1111111111111111',
            'repo': 'octo/repo',
            'pr_number': 10,
            'target_head_sha': head,
            'target_diff_sha256': diff_hash,
            'reward_units': 40_000,
            'created_at': '2026-12-09T12:00:00Z',
            'expires_at': '2027-01-08T12:00:00Z',
        }, alice, deterministic=True), status='fulfilled', fulfilled_by_handle='bob-peer')
        rr = dict(create_review_request({
            'review_request_id': 'gbrv_2222222222222222',
            'repo': 'octo/repo',
            'pr_number': 11,
            'diff_sha256': diff_hash,
            'reward_units': 40_000,
            'created_at': '2026-12-09T12:01:00Z',
            'expires_at': '2027-01-08T12:01:00Z',
        }, bob, deterministic=True), status='fulfilled', fulfilled_by_handle='alice-dev', fulfilled_by_pubkey=alice['pubkey'])
        self.assertIsNone(review_request_to_obligation(dict(rr, status='open')))
        obs = collect_verify_request_obligations([vr]) + collect_review_request_obligations([rr])
        batch = solve_multilateral_clearing(obs)
        self.assertEqual(batch['net_residual_units'], 0)
        self.assertEqual(batch['clearing_efficiency_bps'], 10000)
        self.assertTrue(verify_clearing_batch(batch)['ok'])

        feed = normalize_worker_feed({'review_requests': [dict(rr, status='open', reciprocity_tier='reciprocal_peer')]},
                                     viewer_handle='alice-dev', viewer_pubkey=alice['pubkey'])
        self.assertEqual(len(feed['review_requests']), 1)
        self.assertEqual(feed['summary']['review_request_count'], 1)

    def test_e2e_cli_http_and_20_mcp_tools(self):
        tmp = tempfile.mkdtemp(prefix='gitbills-w100-py-')
        alice = generate_identity(handle='alice-dev')
        bob = generate_identity(handle='bob-reviewer')
        id_alice = os.path.join(tmp, 'alice.json')
        id_bob = os.path.join(tmp, 'bob.json')
        diff_path = os.path.join(tmp, 'pr.diff')
        with open(id_alice, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(alice, f)
        with open(id_bob, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(bob, f)
        with open(diff_path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(CODE_ONLY_DIFF)

        stored_reqs = []
        stored_revs = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, obj):
                raw = json.dumps(obj).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                u = urlsplit(self.path)
                qs = parse_qs(u.query)
                if u.path == '/pilot/v1/gitbills/review-requests':
                    st = qs.get('status', [None])[0]
                    rows = [r for r in stored_reqs if r['status'] == st] if st else list(stored_reqs)
                    return self._send(200, {'protocol': REVIEW_REQUEST_PROTOCOL, 'review_requests': rows})
                if u.path == '/pilot/v1/gitbills/reviews':
                    return self._send(200, {'protocol': PEER_REVIEW_PROTOCOL, 'reviews': list(stored_revs)})
                if u.path == '/pilot/v1/gitbills/worker-feed':
                    return self._send(404, {'error': 'not_found'})
                return self._send(404, {'error': 'not_found'})

            def do_POST(self):
                u = urlsplit(self.path)
                length = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
                if u.path == '/pilot/v1/gitbills/review-requests':
                    row = dict(body, status='open', reciprocity_tier='reciprocal_peer')
                    stored_reqs.append(row)
                    return self._send(201, {'ok': True, 'review_request_id': body['review_request_id'], 'status': 'open'})
                if u.path == '/pilot/v1/gitbills/reviews':
                    match = next((r for r in stored_reqs if r['review_request_id'] == body.get('review_request_id')), None)
                    if match and (match['requester_handle'] == body['reviewer_handle']
                                  or match['requester_pubkey'] == body['reviewer_pubkey']):
                        return self._send(409, {'error': 'self_review_forbidden'})
                    stored_revs.append(body)
                    if match:
                        match['status'] = 'fulfilled'
                        match['fulfilled_by_handle'] = body['reviewer_handle']
                        match['fulfilled_by_pubkey'] = body['reviewer_pubkey']
                        match['fulfillment_review_id'] = body['review_id']
                        match['fulfillment_verdict'] = body['verdict']
                    return self._send(201, {'ok': True, 'review_id': body['review_id'], 'fulfilled': bool(match)})
                return self._send(404, {'error': 'not_found'})

        srv = HTTPServer(('127.0.0.1', 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        origin = 'http://127.0.0.1:%d' % srv.server_address[1]
        try:
            c1, o1, e1 = run_cli([
                'review', 'request', '--diff', diff_path, '--repo', 'octo/repo', '--pr', '77',
                '--head', 'e' * 40, '--title', 'Fix add helper', '--reward', '45000',
                '--focus', 'security,tests', '--id', id_alice, '--origin', origin, '--post', '--json',
            ])
            self.assertEqual(c1, 0, e1)
            req_out = json.loads(o1)
            req_id = req_out['review_request']['review_request_id']
            self.assertTrue(req_out['posted'])

            fb_feed = fetch_worker_feed(viewer='bob-reviewer', origin=origin)
            self.assertEqual(fb_feed['source'], 'synthesized_fallback')
            self.assertEqual(len(fb_feed['review_requests']), 1)

            c_self, _, e_self = run_cli([
                'review', 'submit', '--request-id', req_id, '--diff', diff_path, '--repo', 'octo/repo', '--pr', '77',
                '--id', id_alice, '--origin', origin, '--post', '--json',
            ])
            self.assertEqual(c_self, 1)
            self.assertIn('self_review_forbidden', e_self)

            c2, o2, e2 = run_cli([
                'review', 'submit', '--request-id', req_id, '--diff', diff_path, '--repo', 'octo/repo', '--pr', '77',
                '--title', 'Fix add helper', '--id', id_bob, '--origin', origin, '--post', '--json',
            ])
            self.assertEqual(c2, 0, e2)
            rev_out = json.loads(o2)
            self.assertEqual(rev_out['review']['verdict'], 'changes_requested')

            cv, ov, ev = run_cli(['review', 'verify', '-', '--json'], stdin_text=json.dumps(rev_out['review']))
            self.assertEqual(cv, 0, ev)
            self.assertTrue(json.loads(ov)['ok'])

            cl, ol, el = run_cli(['review', 'list', '--status', 'fulfilled', '--origin', origin, '--json'])
            self.assertEqual(cl, 0, el)
            self.assertEqual(json.loads(ol)['summary']['fulfilled_count'], 1)

            # 20-tool MCP verification
            t_list = handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'})
            self.assertEqual(len(t_list['result']['tools']), 20)
            self.assertEqual([x['name'] for x in t_list['result']['tools'][-2:]],
                             ['gitbills_review_request', 'gitbills_submit_review'])

            m_req = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                'params': {
                    'name': 'gitbills_review_request',
                    'arguments': {'action': 'post', 'diff': CLEAN_WITH_TEST_DIFF, 'repo': 'octo/repo', 'pr': 88,
                                  'identity_file': id_alice, 'post': True, 'origin': origin},
                },
            })
            self.assertFalse(m_req['result']['isError'])
            rr_obj = m_req['result']['structuredContent']['review_request']

            m_rev = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                'params': {
                    'name': 'gitbills_submit_review',
                    'arguments': {'action': 'review', 'review_request_id': rr_obj['review_request_id'],
                                  'diff': CLEAN_WITH_TEST_DIFF, 'repo': 'octo/repo', 'pr': 88,
                                  'identity_file': id_bob, 'post': True, 'origin': origin},
                },
            })
            self.assertFalse(m_rev['result']['isError'])
            self.assertEqual(m_rev['result']['structuredContent']['review']['verdict'], 'approve')

            self.assertEqual(fetch_review_requests(origin=origin)['summary']['fulfilled_count'], 2)
            self.assertEqual(fetch_peer_reviews(review_request_id=rr_obj['review_request_id'], origin=origin)['summary']['approve_count'], 1)

            r3 = create_review_request({'diff': CLEAN_WITH_TEST_DIFF}, alice)
            self.assertTrue(post_review_request(r3, origin)['ok'])
            p3 = create_peer_review({'review_request_id': r3['review_request_id'], 'diff': CLEAN_WITH_TEST_DIFF}, bob)
            self.assertTrue(post_peer_review(p3, origin)['ok'])
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
