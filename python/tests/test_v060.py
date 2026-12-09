"""v0.6.0 tests: diff-bound execution attestations (gitbills-attestation/1), Scout Verification Bills (gitbills-scout-bill/1),
HTLC Preimage Reveals (gitbills-htlc-reveal/1), Multilateral Clearing Engine (gitbills-clearing-batch/1),
10-tool MCP server, and cross-runtime Node.js byte parity (test/v060.test.js).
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import vectors
from gitbills import (
    ATTESTATION_PROTOCOL,
    CLEARING_BATCH_PROTOCOL,
    HTLC_REVEAL_PROTOCOL,
    SCOUT_BILL_PROTOCOL,
    SCOUT_POST_STATEMENT_PROTOCOL,
    ascii_json,
    attestationStatement,
    attestation_statement,
    compute_command_sha256,
    compute_test_files_sha256,
    create_attestation_id,
    create_scout_bill_id,
    derive_public_key,
    formatAttestationTrailer,
    format_attestation_trailer,
    handle_mcp_message,
    htlcRevealStatement,
    htlc_reveal_statement,
    parse_attestation_trailer,
    schnorr_verify,
    scoutBillPostStatement,
    scout_bill_post_statement,
    signAttestation,
    signHtlcReveal,
    signScoutBillPost,
    sign_attestation,
    sign_htlc_reveal,
    sign_scout_bill_post,
    solveMultilateralClearing,
    solve_multilateral_clearing,
    verifyAttestation,
    verifyClearingBatch,
    verifyHtlcReveal,
    verifyScoutBundle,
    verify_attestation,
    verify_bill_payload,
    verify_clearing_batch,
    verify_htlc_reveal,
    verify_scout_bill_post,
    verify_scout_bundle,
)
from gitbills.cli import main
from gitbills.text import GitBillsError, sha256_hex
from test_cli import run, write

BASE_SHA = '1' * 40
HEAD_SHA = '2' * 40
DIFF_HASH = '3' * 64
SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1'
SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2'


class V060Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='gitbills-py-v060-')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def test_attestation_statement_trailers_tamper_and_node_parity(self):
        self.assertIs(attestationStatement, attestation_statement)
        self.assertIs(signAttestation, sign_attestation)
        self.assertIs(verifyAttestation, verify_attestation)
        self.assertIs(formatAttestationTrailer, format_attestation_trailer)
        self.assertRegex(create_attestation_id(), r'^gba_[0-9a-f]{16}\Z')

        unsorted_files = ['tests/test_z.py', 'tests/test_a.py']
        expected_files_hash = sha256_hex('tests/test_a.py\ntests/test_z.py')
        cmd = 'pytest -q tests/test_a.py tests/test_z.py'
        expected_cmd_hash = sha256_hex(cmd)
        self.assertEqual(compute_test_files_sha256(unsorted_files), expected_files_hash)
        self.assertEqual(compute_command_sha256(cmd), expected_cmd_hash)

        att = sign_attestation({
            'network': 'valun-testnet-1',
            'attestation_id': 'gba_0102030405060708',
            'attester_handle': 'scout-bob',
            'repo': 'FitzSS/GitBills',
            'pr_number': 42,
            'base_sha': BASE_SHA.upper(),
            'head_sha': HEAD_SHA.upper(),
            'diff_sha256': DIFF_HASH.upper(),
            'test_files': unsorted_files,
            'test_command': cmd,
            'fail_before_exit': 1,
            'pass_after_exit': 0,
            'risk_grade': 'A',
            'created_at': '2026-12-09T01:02:03.000Z',
        }, SK_BOB, deterministic=True)

        pk_bob = derive_public_key(SK_BOB)
        expected_stmt = '\n'.join([
            'gitbills-attestation/1',
            'valun-testnet-1',
            'gba_0102030405060708',
            'scout-bob',
            pk_bob,
            'fitzss/gitbills',
            '42',
            BASE_SHA,
            HEAD_SHA,
            DIFF_HASH,
            expected_files_hash,
            expected_cmd_hash,
            '1',
            '0',
            'A',
            '2026-12-09T01:02:03.000Z',
        ])
        self.assertEqual(len(expected_stmt.split('\n')), 16)
        self.assertEqual(attestation_statement(att), expected_stmt)
        self.assertTrue(schnorr_verify(att['signature'], expected_stmt, pk_bob))

        trailer = format_attestation_trailer(att)
        self.assertEqual(parse_attestation_trailer('fix: x\n\n' + trailer), att)
        v_res = verify_attestation('fix: x\n\n' + trailer)
        self.assertTrue(v_res['ok'])
        self.assertEqual(v_res['repo'], 'fitzss/gitbills')

        for mut, reason in (
            (dict(att, test_files=['tests/test_other.py']), 'test_files_sha256_mismatch'),
            (dict(att, test_command='pytest -q other'), 'command_sha256_mismatch'),
            (dict(att, diff_sha256='4' * 64), 'invalid_signature'),
            (dict(att, fail_before_exit=0), 'invalid_fail_before_exit'),
            (dict(att, pass_after_exit=1), 'invalid_pass_after_exit'),
            (dict(att, risk_grade='Z'), 'invalid_risk_grade'),
            ('no trailer here', 'missing_attestation_trailer'),
        ):
            r = verify_attestation(mut)
            self.assertFalse(r['ok'])
            self.assertEqual(r['reason'], reason)

        node = shutil.which('node')
        if node:
            js = (
                'import("./src/index.js").then(m => console.log(JSON.stringify({'
                'att: m.signAttestation(JSON.parse(process.argv[2]), process.argv[1], {deterministic: true}), '
                'trailer: m.formatAttestationTrailer(JSON.parse(process.argv[3])), '
                'v: m.verifyAttestation(process.argv[4])})))'
            )
            fields_in = {
                'network': 'valun-testnet-1', 'attestation_id': 'gba_0102030405060708',
                'attester_handle': 'scout-bob', 'repo': 'FitzSS/GitBills', 'pr_number': 42,
                'base_sha': BASE_SHA, 'head_sha': HEAD_SHA, 'diff_sha256': DIFF_HASH,
                'test_files': unsorted_files, 'test_command': cmd, 'fail_before_exit': 1,
                'pass_after_exit': 0, 'risk_grade': 'A', 'created_at': '2026-12-09T01:02:03.000Z',
            }
            p = subprocess.run(
                [node, '-e', js, SK_BOB, json.dumps(fields_in), json.dumps(att), trailer],
                cwd=str(vectors.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['att'], att)
            self.assertEqual(got['trailer'], trailer)
            self.assertEqual(got['v'], verify_attestation(trailer))

    def test_scout_bills_htlc_preimage_reveal_cli_http_and_node_parity(self):
        self.assertIs(scoutBillPostStatement, scout_bill_post_statement)
        self.assertIs(signScoutBillPost, sign_scout_bill_post)
        self.assertIs(verifyScoutBundle, verify_scout_bundle)
        self.assertIs(htlcRevealStatement, htlc_reveal_statement)
        self.assertIs(signHtlcReveal, sign_htlc_reveal)
        self.assertIs(verifyHtlcReveal, verify_htlc_reveal)
        self.assertRegex(create_scout_bill_id(), r'^gbs_[0-9a-f]{16}\Z')

        preimage = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
        pay_hash = sha256_hex(bytes.fromhex(preimage))

        with self.assertRaises(GitBillsError):
            sign_scout_bill_post({
                'scout_bill_id': 'gbs_0102030405060708', 'issuer_handle': 'issuer-alice',
                'repo': 'octo/repo', 'pr_number': 17, 'target_head_sha': HEAD_SHA,
                'backing_tier': 'credit', 'payment_hash': pay_hash,
            }, SK_ALICE)

        sb = sign_scout_bill_post({
            'network': 'valun-testnet-1',
            'scout_bill_id': 'gbs_0102030405060708',
            'issuer_handle': 'issuer-alice',
            'repo': 'FitzSS/GitBills',
            'pr_number': 17,
            'target_head_sha': HEAD_SHA,
            'target_diff_sha256': DIFF_HASH,
            'amount_units': 150000,
            'backing_tier': 'pow_htlc',
            'payment_hash': pay_hash.upper(),
            'created_at': '2026-12-09T00:00:00.000Z',
            'expires_at': '2027-01-08T00:00:00.000Z',
        }, SK_ALICE, deterministic=True)
        self.assertEqual(len(scout_bill_post_statement(sb).split('\n')), 14)
        self.assertTrue(verify_scout_bill_post(sb)['ok'])

        att = sign_attestation({
            'network': 'valun-testnet-1',
            'attestation_id': 'gba_1122334455667788',
            'attester_handle': 'scout-bob',
            'repo': 'fitzss/gitbills',
            'pr_number': 17,
            'base_sha': BASE_SHA,
            'head_sha': HEAD_SHA,
            'diff_sha256': DIFF_HASH,
            'test_files': ['test/fix.test.js'],
            'test_command': 'node --test test/fix.test.js',
            'fail_before_exit': 1,
            'pass_after_exit': 0,
            'risk_grade': 'A',
            'created_at': '2026-12-09T02:00:00.000Z',
        }, SK_BOB, deterministic=True)

        bundle_res = verify_scout_bundle({'scout_bill': sb, 'attestation': att})
        self.assertTrue(bundle_res['ok'])
        self.assertEqual(verify_bill_payload({'scout_bill': sb, 'attestation': att}), bundle_res)

        rev = sign_htlc_reveal({
            'network': 'valun-testnet-1',
            'bill_id': sb['scout_bill_id'],
            'revealer_handle': 'issuer-alice',
            'preimage': preimage.upper(),
            'revealed_at': '2026-12-09T03:00:00.000Z',
        }, SK_ALICE, deterministic=True)
        self.assertEqual(len(htlc_reveal_statement(rev).split('\n')), 8)
        self.assertTrue(verify_htlc_reveal(rev)['ok'])
        self.assertEqual(verify_bill_payload(rev)['kind'], 'htlc_reveal')
        self.assertEqual(verify_htlc_reveal(dict(rev, preimage='f' * 64))['reason'], 'preimage_hash_mismatch')

        # CLI + HTTP end-to-end
        id_alice = self.path('alice.json')
        id_bob = self.path('bob.json')
        self.assertEqual(run(['id', 'init', '--handle', 'alice-house', '--identity', id_alice], cwd=self.dir)[0], 0)
        self.assertEqual(run(['id', 'init', '--handle', 'bob-scout', '--identity', id_bob], cwd=self.dir)[0], 0)

        scout_store = []
        reveals = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, payload):
                raw = json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                body = json.loads(self.rfile.read(n).decode('utf-8'))
                if self.path == '/pilot/v1/gitbills/scout-bills':
                    assert verify_scout_bill_post(body)['ok']
                    scout_store.append(dict(body, status='open', attestation=None))
                    self._send(201, {'ok': True, 'scout_bill_id': body['scout_bill_id'], 'status': 'open'})
                elif self.path == '/pilot/v1/gitbills/scout-bills/claim':
                    assert verify_attestation(body['attestation'])['ok']
                    for row in scout_store:
                        if row['scout_bill_id'] == body['scout_bill_id']:
                            row['status'] = 'claimed_attested'
                            row['attestation'] = body['attestation']
                    self._send(200, {'ok': True, 'scout_bill_id': body['scout_bill_id'], 'status': 'claimed_attested'})
                elif self.path == '/pilot/v1/gitbills/bills/reveal-preimage':
                    assert verify_htlc_reveal(body)['ok']
                    reveals.append(body)
                    self._send(200, {'ok': True, 'bill_id': body['bill_id'], 'htlc_settled': True})
                else:
                    self._send(404, {'error': 'not_found'})

            def do_GET(self):
                sp = urlsplit(self.path)
                if sp.path == '/pilot/v1/gitbills/scout-bills':
                    self._send(200, {'protocol': SCOUT_BILL_PROTOCOL, 'scout_bills': scout_store})
                else:
                    self._send(404, {'error': 'not_found'})

        srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            env = {'GITBILLS_ORIGIN': origin}
            o1, e1 = [], []
            self.assertEqual(main([
                'bill', 'scout-post', '--id', id_alice, '--pr', 'octo/repo#55', '--head', HEAD_SHA,
                '--backing', 'pow_htlc', '--payment-hash', pay_hash, '--scout-bill-id', 'gbs_5555666677778888',
                '--post', '--json',
            ], out=o1.append, err=e1.append, cwd=self.dir, env=env), 0, '\n'.join(e1))

            with open(id_bob, encoding='utf-8') as f:
                bob_disk = json.load(f)
            bob_att = sign_attestation({
                'attester_handle': bob_disk['handle'], 'repo': 'octo/repo', 'pr_number': 55,
                'base_sha': BASE_SHA, 'head_sha': HEAD_SHA, 'diff_sha256': DIFF_HASH,
                'test_files': ['test/x.test.js'], 'test_command': 'node --test test/x.test.js',
                'fail_before_exit': 1, 'pass_after_exit': 0, 'risk_grade': 'A',
            }, bob_disk['secret_key'])
            att_file = self.path('att.txt')
            write(att_file, format_attestation_trailer(bob_att))

            o2, e2 = [], []
            self.assertEqual(main([
                'bill', 'scout-claim', 'gbs_5555666677778888', '--attestation', att_file, '--post', '--json',
            ], out=o2.append, err=e2.append, cwd=self.dir, env=env), 0, '\n'.join(e2))

            o3, e3 = [], []
            self.assertEqual(main([
                'bill', 'reveal-preimage', 'gbs_5555666677778888', '--preimage', preimage, '--id', id_alice,
                '--post', '--json',
            ], out=o3.append, err=e3.append, cwd=self.dir, env=env), 0, '\n'.join(e3))
            self.assertEqual(len(reveals), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_attest_cli_worktree_end_to_end(self):
        repo_dir = self.path('repo')
        os.makedirs(repo_dir)

        def git(*args):
            subprocess.run(['git', *args], cwd=repo_dir, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        git('init', '-q', '-b', 'main')
        for k, v in (('user.email', 'test@example.invalid'), ('user.name', 'Test'), ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
            git('config', k, v)
        git('remote', 'add', 'origin', 'https://github.com/octo/pycalc.git')
        os.makedirs(os.path.join(repo_dir, 'pkg'))
        os.makedirs(os.path.join(repo_dir, 'tests'))
        write(os.path.join(repo_dir, 'pkg', 'calc.py'), 'def add(a, b):\n    return a - b\n')
        write(os.path.join(repo_dir, 'tests', 'test_calc.py'),
              'import sys\nsys.path.insert(0, ".")\nfrom pkg.calc import add\nassert add(2, 0) == 2\n')
        git('add', '.')
        git('commit', '-q', '-m', 'base')

        id_file = self.path('id.json')
        self.assertEqual(run(['id', 'init', '--handle', 'py-scout', '--identity', id_file], cwd=self.dir)[0], 0)

        git('checkout', '-q', '-b', 'fix')
        write(os.path.join(repo_dir, 'pkg', 'calc.py'), 'def add(a, b):\n    return a + b\n')
        write(os.path.join(repo_dir, 'tests', 'test_calc.py'),
              'import sys\nsys.path.insert(0, ".")\nfrom pkg.calc import add\nassert add(2, 3) == 5\n')
        git('add', '.')
        git('commit', '-q', '-m', 'fix add')

        rc, out, err = run([
            'attest', 'run', '--base', 'main', '--pr', '12', '--id', id_file, '--json',
            '--', sys.executable, 'tests/test_calc.py',
        ], cwd=repo_dir)
        self.assertEqual(rc, 0, err)
        parsed = json.loads(out)
        self.assertEqual(parsed['protocol'], ATTESTATION_PROTOCOL)
        self.assertEqual(parsed['attestation']['repo'], 'octo/pycalc')
        self.assertEqual(parsed['attestation']['pr_number'], 12)

        vc, vo, verr = run(['attest', 'verify', '-', '--json'], cwd=repo_dir, stdin='commit msg\n\n' + parsed['trailer'])
        self.assertEqual(vc, 0, verr)
        self.assertTrue(json.loads(vo)['ok'])

    def test_multilateral_clearing_engine_cli_mcp_and_node_parity(self):
        self.assertIs(solveMultilateralClearing, solve_multilateral_clearing)
        self.assertIs(verifyClearingBatch, verify_clearing_batch)

        obligations = [
            {'obligation_id': 'ob-05', 'kind': 'issue_bill', 'debtor_handle': 'alice', 'creditor_handle': 'bob', 'amount_units': 120000, 'ref': 'astral-sh/ruff#31601'},
            {'obligation_id': 'ob-01', 'kind': 'scout_bill', 'debtor_handle': 'bob', 'creditor_handle': 'alice', 'amount_units': 50000, 'ref': 'astral-sh/ruff#31602'},
            {'obligation_id': 'ob-03', 'kind': 'endorsement', 'debtor_handle': 'bob', 'creditor_handle': 'carol', 'amount_units': 60000, 'ref': 'astral-sh/ruff#31603'},
            {'obligation_id': 'ob-02', 'kind': 'issue_bill', 'debtor_handle': 'carol', 'creditor_handle': 'alice', 'amount_units': 80000, 'ref': 'astral-sh/ruff#31604'},
            {'obligation_id': 'ob-06', 'kind': 'scout_bill', 'debtor_handle': 'bob', 'creditor_handle': 'dave', 'amount_units': 15000, 'ref': 'astral-sh/ruff#31605'},
            {'obligation_id': 'ob-04', 'kind': 'endorsement', 'debtor_handle': 'dave', 'creditor_handle': 'erin', 'amount_units': 10000, 'ref': 'astral-sh/ruff#31606'},
            {'obligation_id': 'ob-07', 'kind': 'issue_bill', 'debtor_handle': 'erin', 'creditor_handle': 'alice', 'amount_units': 25000, 'ref': 'astral-sh/ruff#31607'},
        ]
        batch = solve_multilateral_clearing(obligations)
        self.assertEqual(batch['protocol'], CLEARING_BATCH_PROTOCOL)
        self.assertEqual(batch['bilateral_extinguished_units'], 100000)
        self.assertEqual(batch['multilateral_cycle_extinguished_units'], 220000)
        self.assertEqual(batch['total_extinguished_units'], 320000)
        self.assertEqual(batch['gross_obligations_units'], 360000)
        self.assertEqual(batch['net_residual_units'], 40000)
        v_res = verify_clearing_batch(batch)
        self.assertTrue(v_res['ok'])
        self.assertTrue(v_res['net_equity_conserved'])

        bad_eq = dict(batch, residuals=[dict(batch['residuals'][0], amount_units=1)])
        self.assertEqual(verify_clearing_batch(bad_eq)['reason'], 'net_equity_mismatch')

        ob_file = self.path('obs.json')
        write(ob_file, json.dumps(obligations))
        sc, so, serr = run(['clear', 'solve', ob_file, '--json'], cwd=self.dir)
        self.assertEqual(sc, 0, serr)
        vc, vo, verr = run(['clear', 'verify', '-', '--json'], cwd=self.dir, stdin=so)
        self.assertEqual(vc, 0, verr)
        self.assertTrue(json.loads(vo)['ok'])

        mcp_res = handle_mcp_message({
            'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
            'params': {'name': 'gitbills_clear', 'arguments': {'action': 'solve', 'obligations': obligations}},
        })
        self.assertFalse(mcp_res['result']['isError'])
        self.assertEqual(mcp_res['result']['structuredContent']['batch_sha256'], batch['batch_sha256'])

        node = shutil.which('node')
        if node:
            js = (
                'import("./src/index.js").then(m => {'
                'const b = m.solveMultilateralClearing(JSON.parse(process.argv[1]));'
                'console.log(JSON.stringify({raw: m.asciiJson(b, 0), v: m.verifyClearingBatch(JSON.parse(process.argv[2]))}));'
                '})'
            )
            p = subprocess.run(
                [node, '-e', js, json.dumps(obligations), json.dumps(batch)],
                cwd=str(vectors.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['raw'], ascii_json(batch, 0))
            self.assertEqual(got['v'], v_res)


if __name__ == '__main__':
    unittest.main()
