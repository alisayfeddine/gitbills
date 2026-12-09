"""Wave 96 (v0.7.0) tests: atomic residual net-settlement (gitbills-residual-settle/1),
fraud-proof execution challenges (gitbills-challenge/1), 1-command cold-start Scout Proof Miner (gitbills scout),
12-tool MCP server, mocked HTTP E2E flows, and cross-runtime Node.js byte parity (test/wave96.test.js).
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
from urllib.parse import parse_qs, urlsplit

import vectors
from gitbills import (
    CHALLENGE_OUTCOMES,
    CHALLENGE_PROTOCOL,
    MCP_TOOLS,
    RESIDUAL_SETTLE_PROTOCOL,
    VERSION,
    challengeStatement,
    challenge_statement,
    classify_challenge_outcome,
    compute_command_sha256,
    createChallenge,
    createResidualSettlement,
    create_challenge,
    create_challenge_id,
    create_residual_id,
    create_residual_settlement,
    derive_public_key,
    handle_mcp_message,
    residualSettleStatement,
    residual_settle_statement,
    schnorr_verify,
    sign_attestation,
    sign_scout_bill_post,
    solve_multilateral_clearing,
    verifyChallenge,
    verifyResidualSettlement,
    verify_challenge,
    verify_residual_settlement,
    verify_scout_claim_ready,
)
from gitbills.cli import main
from gitbills.mcp_server import MCP_TOOLS as MCP_SERVER_TOOLS
from gitbills.text import GitBillsError, sha256_hex

BASE_SHA = '1' * 40
HEAD_SHA = '2' * 40
DIFF_HASH = '3' * 64
BATCH_HASH = '4' * 64
PREIMAGE = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
PAY_HASH = sha256_hex(bytes.fromhex(PREIMAGE))
SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1'
SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2'
SK_CAROL = '00000000000000000000000000000000000000000000000000000000000000c3'
SK_MALLORY = '00000000000000000000000000000000000000000000000000000000000000d4'


def _run_cli(argv, cwd=None, env=None, stdin=b''):
    out, err = [], []
    raw_in = stdin if isinstance(stdin, bytes) else str(stdin).encode('utf-8')
    code = main(
        argv,
        out=out.append,
        err=err.append,
        cwd=cwd,
        env=env,
        read_stdin=lambda max_b: {'over': len(raw_in) > max_b, 'bytes': raw_in[:max_b]},
        opener=None,
    )
    return code, '\n'.join(out), '\n'.join(err)


def _write_identity(file_path: str, handle: str, sk: str, network: str = 'valun-testnet-1') -> dict:
    rec = {
        'protocol': 'gitbills-id/1',
        'handle': handle,
        'pubkey': derive_public_key(sk),
        'secret_key': sk,
        'created_at': '2026-12-09T00:00:00.000Z',
        'participant_id': None,
        'network': network,
        'registered_origin': None,
    }
    with open(file_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(rec, indent=2) + '\n')
    return rec


class Wave96Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='gitbills-py-w96-')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def test_residual_settlement_statement_validation_and_node_parity(self):
        self.assertEqual(VERSION, '0.11.0')
        self.assertIs(residualSettleStatement, residual_settle_statement)
        self.assertIs(createResidualSettlement, create_residual_settlement)
        self.assertIs(verifyResidualSettlement, verify_residual_settlement)
        self.assertRegex(create_residual_id(), r'^gbr_[0-9a-f]{16}\Z')

        pk_alice = derive_public_key(SK_ALICE)
        rec = create_residual_settlement({
            'network': 'valun-testnet-1',
            'residual_id': 'gbr_0102030405060708',
            'batch_sha256': BATCH_HASH,
            'debtor_handle': 'alice-house',
            'payer_handle': 'alice-house',
            'creditor_handle': 'bob-scout',
            'amount_units': 75000,
            'preimage': PREIMAGE,
            'settled_at': '2026-12-09T02:30:00.000Z',
        }, SK_ALICE, deterministic=True)

        expected_stmt = '|'.join([
            RESIDUAL_SETTLE_PROTOCOL,
            'valun-testnet-1',
            'gbr_0102030405060708',
            BATCH_HASH,
            'alice-house',
            'alice-house',
            pk_alice,
            'bob-scout',
            '75000',
            PAY_HASH,
            PREIMAGE,
            '2026-12-09T02:30:00.000Z',
        ])
        self.assertEqual(residual_settle_statement(rec), expected_stmt)
        self.assertTrue(schnorr_verify(rec['signature'], expected_stmt, pk_alice))
        v_ok = verify_residual_settlement(rec)
        self.assertTrue(v_ok['ok'])
        self.assertEqual(v_ok['payment_hash'], PAY_HASH)

        # Wrong preimage, self-payment, malformed hex
        for bad_fields in (
            {'residual_id': 'gbr_0102030405060708', 'batch_sha256': BATCH_HASH, 'debtor_handle': 'alice-house',
             'creditor_handle': 'bob-scout', 'amount_units': 75000, 'preimage': PREIMAGE, 'payment_hash': 'f' * 64},
            {'residual_id': 'gbr_0102030405060708', 'batch_sha256': BATCH_HASH, 'debtor_handle': 'alice-house',
             'payer_handle': 'bob-scout', 'creditor_handle': 'bob-scout', 'amount_units': 75000, 'preimage': PREIMAGE},
            {'residual_id': 'gbr_0102030405060708', 'batch_sha256': BATCH_HASH, 'debtor_handle': 'bob-scout',
             'payer_handle': 'alice-house', 'creditor_handle': 'bob-scout', 'amount_units': 75000, 'preimage': PREIMAGE},
            {'residual_id': 'gbr_0102030405060708', 'batch_sha256': BATCH_HASH, 'debtor_handle': 'alice-house',
             'creditor_handle': 'bob-scout', 'amount_units': 75000, 'preimage': PREIMAGE.upper()},
            {'residual_id': 'gbr_0102030405060708', 'batch_sha256': 'z' * 64, 'debtor_handle': 'alice-house',
             'creditor_handle': 'bob-scout', 'amount_units': 75000, 'preimage': PREIMAGE},
        ):
            with self.assertRaises(GitBillsError):
                create_residual_settlement(bad_fields, SK_ALICE)

        self.assertEqual(verify_residual_settlement(dict(rec, preimage='e' * 64))['reason'], 'preimage_hash_mismatch')
        self.assertEqual(verify_residual_settlement(dict(rec, payer_handle='bob-scout'))['reason'], 'self_settlement')
        self.assertEqual(verify_residual_settlement(dict(rec, preimage='Z' * 64))['reason'], 'invalid_preimage')

        node = shutil.which('node')
        if node:
            js = (
                'import("./src/index.js").then(m => console.log(JSON.stringify({'
                'rec: m.createResidualSettlement(JSON.parse(process.argv[2]), process.argv[1], {deterministic: true}), '
                'stmt: m.residualSettleStatement(JSON.parse(process.argv[3])), '
                'v: m.verifyResidualSettlement(JSON.parse(process.argv[3]))})))'
            )
            fields_in = {
                'network': 'valun-testnet-1', 'residual_id': 'gbr_0102030405060708',
                'batch_sha256': BATCH_HASH, 'debtor_handle': 'alice-house', 'payer_handle': 'alice-house',
                'creditor_handle': 'bob-scout', 'amount_units': 75000, 'preimage': PREIMAGE,
                'settled_at': '2026-12-09T02:30:00.000Z',
            }
            p = subprocess.run(
                [node, '-e', js, SK_ALICE, json.dumps(fields_in), json.dumps(rec)],
                cwd=str(vectors.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['stmt'], expected_stmt)
            self.assertEqual(got['rec'], rec)
            self.assertEqual(got['v'], v_ok)

    def test_challenge_classification_anti_self_and_node_parity(self):
        self.assertIs(challengeStatement, challenge_statement)
        self.assertIs(createChallenge, create_challenge)
        self.assertIs(verifyChallenge, verify_challenge)
        self.assertRegex(create_challenge_id(), r'^gbc_[0-9a-f]{16}\Z')
        self.assertEqual(CHALLENGE_OUTCOMES, ('corroborated', 'disputed'))

        cmd = 'pytest -q tests/test_fix.py'
        cmd_hash = compute_command_sha256(cmd)
        target_att = sign_attestation({
            'network': 'valun-testnet-1',
            'attestation_id': 'gba_1122334455667788',
            'attester_handle': 'bob-scout',
            'repo': 'octo/repo',
            'pr_number': 9,
            'base_sha': BASE_SHA,
            'head_sha': HEAD_SHA,
            'diff_sha256': DIFF_HASH,
            'test_files': ['tests/test_fix.py'],
            'test_command': cmd,
            'fail_before_exit': 1,
            'pass_after_exit': 0,
            'risk_grade': 'A',
            'created_at': '2026-12-09T01:00:00.000Z',
        }, SK_BOB, deterministic=True)

        self.assertEqual(classify_challenge_outcome({
            'observed_fail_before_exit': 1, 'observed_pass_after_exit': 0,
            'observed_diff_sha256': DIFF_HASH, 'target_diff_sha256': DIFF_HASH,
        }), 'corroborated')
        self.assertEqual(classify_challenge_outcome({
            'observed_fail_before_exit': 0, 'observed_pass_after_exit': 0,
            'observed_diff_sha256': DIFF_HASH, 'target_diff_sha256': DIFF_HASH,
        }), 'disputed')
        self.assertEqual(classify_challenge_outcome({
            'observed_fail_before_exit': 1, 'observed_pass_after_exit': 1,
            'observed_diff_sha256': DIFF_HASH, 'target_diff_sha256': DIFF_HASH,
        }), 'disputed')
        self.assertEqual(classify_challenge_outcome({
            'observed_fail_before_exit': 1, 'observed_pass_after_exit': 0,
            'observed_diff_sha256': '9' * 64, 'target_diff_sha256': DIFF_HASH,
        }), 'disputed')

        pk_carol = derive_public_key(SK_CAROL)
        ch = create_challenge({
            'target': target_att,
            'network': 'valun-testnet-1',
            'challenge_id': 'gbc_0102030405060708',
            'challenger_handle': 'carol-auditor',
            'observed_diff_sha256': DIFF_HASH,
            'command_sha256': cmd_hash,
            'observed_fail_before_exit': 1,
            'observed_pass_after_exit': 0,
            'created_at': '2026-12-09T02:45:00.000Z',
        }, SK_CAROL, deterministic=True)

        expected_stmt = '|'.join([
            CHALLENGE_PROTOCOL,
            'valun-testnet-1',
            'gbc_0102030405060708',
            'gba_1122334455667788',
            'carol-auditor',
            pk_carol,
            BASE_SHA,
            HEAD_SHA,
            DIFF_HASH,
            cmd_hash,
            '1',
            '0',
            'corroborated',
            '2026-12-09T02:45:00.000Z',
        ])
        self.assertEqual(challenge_statement(ch), expected_stmt)
        self.assertTrue(verify_challenge(ch, target_diff_sha256=DIFF_HASH, target_attestation=target_att)['ok'])
        self.assertEqual(verify_challenge(ch, target_diff_sha256='8' * 64)['reason'], 'outcome_mismatch')

        with self.assertRaises(GitBillsError):
            create_challenge({
                'target': target_att, 'challenge_id': 'gbc_0102030405060708',
                'challenger_handle': 'other-scout', 'observed_diff_sha256': DIFF_HASH,
                'command_sha256': cmd_hash, 'observed_fail_before_exit': 1, 'observed_pass_after_exit': 0,
            }, SK_BOB)

        node = shutil.which('node')
        if node:
            js = (
                'import("./src/index.js").then(m => console.log(JSON.stringify({'
                'ch: m.createChallenge(JSON.parse(process.argv[2]), process.argv[1], {deterministic: true}), '
                'stmt: m.challengeStatement(JSON.parse(process.argv[3])), '
                'v: m.verifyChallenge(JSON.parse(process.argv[3]), {targetDiffSha256: process.argv[4]})})))'
            )
            fields_in = {
                'target': target_att, 'network': 'valun-testnet-1', 'challenge_id': 'gbc_0102030405060708',
                'challenger_handle': 'carol-auditor', 'observed_diff_sha256': DIFF_HASH,
                'command_sha256': cmd_hash, 'observed_fail_before_exit': 1, 'observed_pass_after_exit': 0,
                'created_at': '2026-12-09T02:45:00.000Z',
            }
            p = subprocess.run(
                [node, '-e', js, SK_CAROL, json.dumps(fields_in), json.dumps(ch), DIFF_HASH],
                cwd=str(vectors.ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['stmt'], expected_stmt)
            self.assertEqual(got['ch'], ch)
            self.assertTrue(got['v']['ok'])

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_mocked_http_e2e_scout_challenge_residual_and_twelve_mcp_tools(self):
        self.assertEqual(len(MCP_TOOLS), 20)
        self.assertIs(MCP_SERVER_TOOLS, MCP_TOOLS)

        repo_dir = self.path('repo')
        os.makedirs(repo_dir)

        def git(*args):
            r = subprocess.run(['git', *args], cwd=repo_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            return r.stdout.decode('utf-8').strip()

        git('init', '-q', '-b', 'main')
        for k, v in (('user.email', 'test@example.invalid'), ('user.name', 'Test'),
                     ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
            git('config', k, v)

        os.makedirs(os.path.join(repo_dir, 'pkg'))
        os.makedirs(os.path.join(repo_dir, 'tests'))
        with open(os.path.join(repo_dir, 'pkg', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def add(a, b):\n    return a - b\n')
        with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import sys\nsys.path.insert(0, ".")\nfrom pkg.calc import add\nassert add(2, 0) == 2\n')
        git('add', '.')
        git('commit', '-q', '-m', 'base')
        base_commit = git('rev-parse', 'HEAD')

        git('checkout', '-q', '-b', 'fix-calc')
        with open(os.path.join(repo_dir, 'pkg', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def add(a, b):\n    return a + b\n')
        with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import sys\nsys.path.insert(0, ".")\nfrom pkg.calc import add\nassert add(2, 3) == 5\n')
        git('add', '.')
        git('commit', '-q', '-m', 'fix calc')
        fix_head = git('rev-parse', 'HEAD')

        git('checkout', '-q', 'main')
        git('checkout', '-q', '-b', 'taut-calc')
        with open(os.path.join(repo_dir, 'pkg', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def add(a, b):\n    return a - b\n\ndef zero():\n    return 0\n')
        with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('assert 1 == 1\n')
        git('add', '.')
        git('commit', '-q', '-m', 'tautology')
        taut_head = git('rev-parse', 'HEAD')
        git('checkout', '-q', 'main')

        id_alice = self.path('alice.json')
        id_bob = self.path('bob.json')
        id_carol = self.path('carol.json')
        _write_identity(id_alice, 'alice-house', SK_ALICE)
        _write_identity(id_bob, 'bob-scout', SK_BOB)
        _write_identity(id_carol, 'carol-auditor', SK_CAROL)

        test_cmd = '"%s" -B tests/test_calc.py' % sys.executable

        forged_att = sign_attestation({
            'network': 'valun-testnet-1',
            'attestation_id': 'gba_bad0bad0bad0bad0',
            'attester_handle': 'mallory-bot',
            'repo': 'octo/repo',
            'pr_number': 88,
            'base_sha': base_commit,
            'head_sha': taut_head,
            'diff_sha256': 'a' * 64,
            'test_files': ['tests/test_calc.py'],
            'test_command': test_cmd,
            'fail_before_exit': 1,
            'pass_after_exit': 0,
            'risk_grade': 'A',
            'created_at': '2026-12-09T01:00:00.000Z',
        }, SK_MALLORY, deterministic=True)

        sb_self = sign_scout_bill_post({
            'network': 'valun-testnet-1', 'scout_bill_id': 'gbs_9999999999999999',
            'issuer_handle': 'bob-scout', 'repo': 'octo/repo', 'pr_number': 10,
            'target_head_sha': fix_head, 'amount_units': 999999, 'backing_tier': 'credit',
            'created_at': '2026-12-09T01:00:00.000Z', 'expires_at': '2027-01-08T01:00:00.000Z',
        }, SK_BOB, deterministic=True)

        sb_low = sign_scout_bill_post({
            'network': 'valun-testnet-1', 'scout_bill_id': 'gbs_1111111111111111',
            'issuer_handle': 'alice-house', 'repo': 'octo/repo', 'pr_number': 11,
            'target_head_sha': fix_head, 'amount_units': 50000, 'backing_tier': 'credit',
            'created_at': '2026-12-09T01:00:00.000Z', 'expires_at': '2027-01-08T01:00:00.000Z',
        }, SK_ALICE, deterministic=True)

        sb_top = sign_scout_bill_post({
            'network': 'valun-testnet-1', 'scout_bill_id': 'gbs_2222222222222222',
            'issuer_handle': 'alice-house', 'repo': 'octo/repo', 'pr_number': 12,
            'target_head_sha': fix_head, 'amount_units': 125000, 'backing_tier': 'credit',
            'created_at': '2026-12-09T01:05:00.000Z', 'expires_at': '2027-01-08T01:05:00.000Z',
        }, SK_ALICE, deterministic=True)

        state = {
            'scout_bills': [
                dict(sb_self, status='open', attestation=None),
                dict(sb_low, status='open', attestation=None),
                dict(sb_top, status='open', attestation=None),
            ],
            'attestations': [forged_att],
            'challenges': [],
            'residuals': [],
        }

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

            def _body(self):
                length = int(self.headers.get('Content-Length') or '0')
                return json.loads(self.rfile.read(length).decode('utf-8') or '{}')

            def do_GET(self):
                u = urlsplit(self.path)
                qs = parse_qs(u.query)
                if u.path == '/pilot/v1/gitbills/scout-bills':
                    st = (qs.get('status') or [None])[0]
                    rows = [b for b in state['scout_bills'] if b['status'] == st] if st else state['scout_bills']
                    return self._send(200, {'protocol': 'gitbills-scout-bill/1', 'scout_bills': rows})
                if u.path == '/pilot/v1/gitbills/attestations':
                    aid = (qs.get('attestation_id') or [None])[0]
                    rows = [a for a in state['attestations'] if a['attestation_id'] == aid] if aid else state['attestations']
                    return self._send(200, {'protocol': 'gitbills-attestation/1', 'attestations': rows})
                if u.path == '/pilot/v1/gitbills/challenges':
                    return self._send(200, {'protocol': CHALLENGE_PROTOCOL, 'challenges': state['challenges']})
                if u.path == '/pilot/v1/gitbills/clearing/residuals':
                    return self._send(200, {'protocol': RESIDUAL_SETTLE_PROTOCOL, 'residuals': state['residuals']})
                return self._send(404, {'error': 'not_found'})

            def do_POST(self):
                u = urlsplit(self.path)
                body = self._body()
                if u.path == '/pilot/v1/gitbills/scout-bills/claim':
                    bill = next((b for b in state['scout_bills'] if b['scout_bill_id'] == body.get('scout_bill_id')), None)
                    if bill is None:
                        return self._send(404, {'error': 'not_found'})
                    chk = verify_scout_claim_ready({'scout_bill': bill, 'attestation': body.get('attestation')})
                    if not chk.get('ok') or not chk.get('claim_ready'):
                        return self._send(400, {'error': chk.get('reason')})
                    bill['status'] = 'claimed_attested'
                    bill['attestation'] = body['attestation']
                    state['attestations'].append(body['attestation'])
                    return self._send(200, {'ok': True, 'settled': True, 'scout_bill_id': bill['scout_bill_id']})
                if u.path == '/pilot/v1/gitbills/challenges':
                    v = verify_challenge(body)
                    if not v.get('ok'):
                        return self._send(400, {'error': v.get('reason')})
                    state['challenges'].append(body)
                    return self._send(201, {'ok': True, 'challenge_id': body['challenge_id'], 'outcome': body['outcome']})
                if u.path == '/pilot/v1/gitbills/clearing/settle-residual':
                    v = verify_residual_settlement(body)
                    if not v.get('ok'):
                        return self._send(400, {'error': v.get('reason')})
                    state['residuals'].append(body)
                    return self._send(201, {'ok': True, 'residual_id': body['residual_id']})
                return self._send(404, {'error': 'not_found'})

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % server.server_address[1]
            env = dict(os.environ, GITBILLS_ORIGIN=origin)

            # 1. Scout discover
            code, out, err = _run_cli(['scout', 'discover', '--id', id_bob, '--origin', origin, '--json'], cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            disc = json.loads(out)
            self.assertEqual(disc['summary']['eligible_count'], 2)
            self.assertEqual(disc['summary']['filtered_self_count'], 1)
            self.assertEqual([b['scout_bill_id'] for b in disc['scout_bills']], ['gbs_2222222222222222', 'gbs_1111111111111111'])
            self.assertEqual(disc['scout_bills'][0]['tx_url'], '%s/tx/gbs_2222222222222222' % origin)

            # 2. Scout run
            code, out, err = _run_cli(['scout', 'run', '--repo-dir', repo_dir, '--test-cmd', test_cmd,
                                      '--id', id_bob, '--origin', origin, '--json'], cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            mined = json.loads(out)
            self.assertTrue(mined['ok'])
            self.assertTrue(mined['settled'])
            self.assertEqual(mined['scout_bill_id'], 'gbs_2222222222222222')
            self.assertEqual(mined['amount_units'], 125000)
            self.assertEqual(mined['tx_url'], '%s/tx/gbs_2222222222222222' % origin)
            self.assertEqual(mined['attestation_tx_url'], '%s/tx/%s' % (origin, mined['attestation_id']))

            # 3. Challenge command hash mismatch refused before running
            sentinel = self.path('must-not-run.txt')
            bad_code, _, bad_err = _run_cli([
                'challenge', 'run', '--attestation', mined['attestation_id'],
                '--test-cmd', '"%s" -c "open(%r, \'w\').write(\'x\')"' % (sys.executable, sentinel),
                '--repo-dir', repo_dir, '--id', id_carol, '--origin', origin, '--json',
            ], cwd=self.dir, env=env)
            self.assertNotEqual(bad_code, 0)
            self.assertIn('command_sha256', bad_err)
            self.assertFalse(os.path.exists(sentinel))

            # 4. Challenge corroborated + disputed
            code, corr_out, err = _run_cli([
                'challenge', 'run', '--attestation', mined['attestation_id'],
                '--test-cmd', test_cmd, '--repo-dir', repo_dir, '--id', id_carol,
                '--origin', origin, '--post', '--json',
            ], cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(corr_out)['outcome'], 'corroborated')

            code, disp_out, err = _run_cli([
                'challenge', 'run', '--attestation', forged_att['attestation_id'],
                '--test-cmd', test_cmd, '--repo-dir', repo_dir, '--id', id_carol,
                '--origin', origin, '--post', '--json',
            ], cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            disp_json = json.loads(disp_out)
            self.assertEqual(disp_json['outcome'], 'disputed')
            self.assertEqual(disp_json['observed_fail_before_exit'], 0)

            code, v_out, err = _run_cli(['challenge', 'verify', '-', '--json'], stdin=disp_out.encode('utf-8'), cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(v_out)['ok'])

            # 5. Residual net-settlement CLI --post & verify-residual
            batch = solve_multilateral_clearing([
                {'obligation_id': 'ob-1', 'kind': 'scout_bill', 'debtor_handle': 'alice-house',
                 'creditor_handle': 'bob-scout', 'amount_units': 125000, 'ref': 'octo/repo#12'},
                {'obligation_id': 'ob-2', 'kind': 'endorsement', 'debtor_handle': 'bob-scout',
                 'creditor_handle': 'alice-house', 'amount_units': 50000, 'ref': 'octo/repo#11'},
            ])
            code, res_out, err = _run_cli([
                'clear', 'settle-residual', '--batch-sha256', batch['batch_sha256'],
                '--debtor', 'alice-house', '--creditor', 'bob-scout', '--amount', '75000',
                '--preimage', PREIMAGE, '--id', id_alice, '--origin', origin, '--post', '--json',
            ], cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(res_out)['posted'])

            code, vr_out, err = _run_cli(['clear', 'verify-residual', '-', '--json'], stdin=res_out.encode('utf-8'), cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(vr_out)['ok'])

            # 6. All 12 MCP tools listed & callable
            t_list = handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}, env=env)
            self.assertEqual(len(t_list['result']['tools']), 20)

            m_disc = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                'params': {'name': 'gitbills_scout', 'arguments': {'action': 'discover', 'identity_file': id_bob}},
            }, env=env)
            self.assertFalse(m_disc['result']['isError'])
            self.assertEqual(m_disc['result']['structuredContent']['summary']['eligible_count'], 1)

            m_run = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                'params': {'name': 'gitbills_scout', 'arguments': {
                    'action': 'run', 'bill_id': 'gbs_1111111111111111',
                    'repo_dir': repo_dir, 'test_cmd': test_cmd, 'identity_file': id_bob,
                }},
            }, env=env)
            self.assertFalse(m_run['result']['isError'])
            self.assertTrue(m_run['result']['structuredContent']['settled'])

            m_chal = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
                'params': {'name': 'gitbills_challenge', 'arguments': {'action': 'list', 'outcome': 'disputed'}},
            }, env=env)
            self.assertFalse(m_chal['result']['isError'])
            self.assertEqual(m_chal['result']['structuredContent']['summary']['disputed_count'], 1)

            m_res = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call',
                'params': {'name': 'gitbills_clear', 'arguments': {'action': 'residuals', 'batch_sha256': batch['batch_sha256']}},
            }, env=env)
            self.assertFalse(m_res['result']['isError'])
            self.assertEqual(m_res['result']['structuredContent']['summary']['valid_count'], 1)

            m_settle = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call',
                'params': {'name': 'gitbills_clear', 'arguments': {
                    'action': 'settle_residual',
                    'batch_sha256': batch['batch_sha256'],
                    'debtor_handle': 'alice-house',
                    'creditor_handle': 'bob-scout',
                    'amount_units': 25000,
                    'preimage': PREIMAGE,
                    'identity_file': id_alice,
                    'post': True,
                }},
            }, env=env)
            self.assertFalse(m_settle['result']['isError'])
            self.assertTrue(m_settle['result']['structuredContent']['posted'])

            m_vres = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call',
                'params': {'name': 'gitbills_clear', 'arguments': {
                    'action': 'verify_residual',
                    'settlement': m_settle['result']['structuredContent']['settlement'],
                }},
            }, env=env)
            self.assertFalse(m_vres['result']['isError'])
            self.assertTrue(m_vres['result']['structuredContent']['ok'])

            m_crun = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 8, 'method': 'tools/call',
                'params': {'name': 'gitbills_challenge', 'arguments': {
                    'action': 'run',
                    'attestation': mined['attestation'],
                    'test_cmd': test_cmd,
                    'repo_dir': repo_dir,
                    'identity_file': id_carol,
                    'post': False,
                }},
            }, env=env)
            self.assertFalse(m_crun['result']['isError'])
            self.assertEqual(m_crun['result']['structuredContent']['outcome'], 'corroborated')

            m_vcr = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call',
                'params': {'name': 'gitbills_scout', 'arguments': {
                    'action': 'verify_claim_ready',
                    'scout_bill': sb_top,
                    'attestation': mined['attestation'],
                }},
            }, env=env)
            self.assertFalse(m_vcr['result']['isError'])
            self.assertTrue(m_vcr['result']['structuredContent']['claim_ready'])

            m_missing_cmd = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 10, 'method': 'tools/call',
                'params': {'name': 'gitbills_scout', 'arguments': {'action': 'run', 'repo_dir': repo_dir}},
            }, env=env)
            self.assertTrue(m_missing_cmd['result']['isError'])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()
