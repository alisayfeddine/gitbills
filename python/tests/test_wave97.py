"""Wave 97 (v0.8.0) tests: Suffolk clearing tick (gitbills-clearing-tick/1), Suffolk Par Scorecards
(gitbills-par-scorecard/1), autonomous Proof-of-Useful-Work worker (gitbills-worker-feed/1, native + 404 fallback,
repo command map, Scout mining, 3rd-party Challenge corroboration, command_sha256 mismatch & self-dealing skips,
clearing bell), 14-tool MCP server, and Node.js byte parity (test/wave97.test.js).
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
    CLEARING_TICK_PROTOCOL,
    MCP_TOOLS,
    PAR_SCORECARD_PROTOCOL,
    VERSION,
    WORKER_FEED_PROTOCOL,
    ascii_json,
    compute_command_sha256,
    derive_public_key,
    fetchParScorecard,
    fetchWorkerFeed,
    fetch_par_scorecard,
    fetch_worker_feed,
    format_clearing_tick_terminal,
    format_par_scorecard_terminal,
    format_worker_feed_terminal,
    format_worker_run_terminal,
    generateIdentity,
    generate_identity,
    handle_mcp_message,
    loadRepoCommandMap,
    load_repo_command_map,
    normalize_clearing_tick,
    normalize_par_scorecard,
    normalize_worker_feed,
    prove_pull_request,
    runWorkerLoop,
    runWorkerTick,
    run_worker_loop,
    run_worker_tick,
    sign_attestation,
    sign_challenge,
    sign_scout_bill_post,
    solve_multilateral_clearing,
    tickClearing,
    tick_clearing,
    verify_challenge,
    verify_scout_claim_ready,
)
from gitbills.cli import main
from gitbills.mcp_server import MCP_TOOLS as MCP_SERVER_TOOLS
from gitbills.text import GitBillsError

SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1'
SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2'
SK_CAROL = '00000000000000000000000000000000000000000000000000000000000000c3'
SK_WORKER = '00000000000000000000000000000000000000000000000000000000000000e5'
BATCH_HASH = '5' * 64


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


class Wave97Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='gitbills-py-w97-')

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def test_protocols_aliases_scorecard_tick_and_repo_map(self):
        self.assertEqual(VERSION, '0.12.0')
        self.assertEqual(len(MCP_TOOLS), 21)
        self.assertIs(MCP_SERVER_TOOLS, MCP_TOOLS)
        self.assertIs(tickClearing, tick_clearing)
        self.assertIs(fetchParScorecard, fetch_par_scorecard)
        self.assertIs(fetchWorkerFeed, fetch_worker_feed)
        self.assertIs(loadRepoCommandMap, load_repo_command_map)
        self.assertIs(runWorkerTick, run_worker_tick)
        self.assertIs(runWorkerLoop, run_worker_loop)
        self.assertIs(generateIdentity, generate_identity)

        eph = generate_identity(handle='gh-actions-runner', created_at='2026-12-09T04:00:00.000Z')
        self.assertEqual(eph['handle'], 'gh-actions-runner')
        self.assertEqual(derive_public_key(eph['secret_key']), eph['pubkey'])

        tick = normalize_clearing_tick({
            'ok': True,
            'recorded_now': True,
            'already_recorded': False,
            'batch_sha256': BATCH_HASH,
            'obligation_count': 3,
            'cycle_count': 1,
            'residual_count': 0,
            'summary': {
                'gross_obligations_units': 300000,
                'total_extinguished_units': 300000,
                'net_residual_units': 0,
                'clearing_efficiency_bps': 10000,
            },
            'remaining_residual_units': 0,
            'full_finality_reached': True,
            'capital_multiplier': 10.0,
        }, 'https://gitbills.com')
        self.assertEqual(tick['protocol'], CLEARING_TICK_PROTOCOL)
        self.assertEqual(tick['capital_multiplier'], 10)
        self.assertTrue(isinstance(tick['capital_multiplier'], int))
        self.assertIn('full finality reached, 10x capital multiplier', format_clearing_tick_terminal(tick))

        sc = normalize_par_scorecard({
            'scorecards': [
                {'handle': 'alice-house', 'par_status': 'at_par', 'par_clearing_rate_bps': 10000,
                 'challenge_integrity_bps': 9900, 'obligations_cleared_count': 4},
            ],
        }, 'https://gitbills.com', '@alice-house')
        self.assertEqual(sc['protocol'], PAR_SCORECARD_PROTOCOL)
        self.assertEqual(sc['scorecard']['badge_url'], 'https://gitbills.com/badge/par/alice-house.svg')
        self.assertIn('@alice-house [at_par]', format_par_scorecard_terminal(sc))
        with self.assertRaises(GitBillsError) as ctx:
            normalize_par_scorecard({'scorecards': []}, handle='BAD!')
        self.assertEqual(ctx.exception.code, 'invalid_field')

        repo_a = self.path('repo-a')
        repo_b = self.path('repo-b')
        os.makedirs(repo_a)
        os.makedirs(repo_b)
        map_file = self.path('repos.json')
        with open(map_file, 'w', encoding='utf-8') as f:
            json.dump({'Octo/Repo-A': {'repo_dir': repo_a, 'test_cmd': 'pytest -q', 'timeout': 60}}, f)
        loaded = load_repo_command_map(
            repo_map_file=map_file,
            repo='Octo/Repo-B',
            repo_dir=repo_b,
            test_cmd='python -m unittest',
            cwd=self.dir,
        )
        self.assertEqual(sorted(loaded.keys()), ['octo/repo-a', 'octo/repo-b'])
        self.assertEqual(loaded['octo/repo-a']['timeout'], 60)
        with self.assertRaises(GitBillsError) as e1:
            load_repo_command_map(repo='octo/repo', repo_dir=repo_a, test_cmd='', cwd=self.dir)
        self.assertEqual(e1.exception.code, 'usage')
        with self.assertRaises(GitBillsError) as e2:
            load_repo_command_map(repo='octo/repo', repo_dir=self.path('nope'), test_cmd='pytest', cwd=self.dir)
        self.assertEqual(e2.exception.code, 'invalid_field')

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_e2e_worker_feed_fallback_run_clearing_scorecard_and_14_mcp_tools(self):
        repo_dir = self.path('repo')
        os.makedirs(os.path.join(repo_dir, 'pkg'))
        os.makedirs(os.path.join(repo_dir, 'tests'))

        def git(*args):
            return subprocess.run(
                ['git', *args], cwd=repo_dir, check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ).stdout.strip()

        git('init', '-q', '-b', 'main')
        for k, v in (('user.email', 'test@example.invalid'), ('user.name', 'Test'),
                     ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
            git('config', k, v)

        with open(os.path.join(repo_dir, 'pkg', '__init__.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def triple(n):\n    return n + 2\n')
        with open(os.path.join(repo_dir, 'tests', 'test_triple.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import unittest\nfrom pkg import triple\n\nclass T(unittest.TestCase):\n'
                    '    def test_one(self):\n        self.assertEqual(triple(1), 3)\n\n'
                    'if __name__ == "__main__":\n    unittest.main()\n')
        git('add', '.')
        git('commit', '-q', '-m', 'base')
        base_commit = git('rev-parse', 'HEAD')

        git('checkout', '-q', '-b', 'fix-triple')
        with open(os.path.join(repo_dir, 'pkg', '__init__.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def triple(n):\n    return n * 3\n')
        with open(os.path.join(repo_dir, 'tests', 'test_triple.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import unittest\nfrom pkg import triple\n\nclass T(unittest.TestCase):\n'
                    '    def test_four(self):\n        self.assertEqual(triple(4), 12)\n\n'
                    'if __name__ == "__main__":\n    unittest.main()\n')
        git('add', '.')
        git('commit', '-q', '-m', 'fix triple')
        fix_head = git('rev-parse', 'HEAD')
        git('checkout', '-q', 'main')

        test_cmd = '"%s" -m unittest discover -s tests' % sys.executable
        proof = prove_pull_request(
            cwd=repo_dir,
            base=base_commit,
            head=fix_head,
            shell_command=test_cmd,
            repo='octo/repo',
        )
        self.assertEqual(proof['verdict'], 'proven')

        id_worker = self.path('id-worker.json')
        _write_identity(id_worker, 'worker-py', SK_WORKER)

        sb_self = sign_scout_bill_post({
            'network': 'valun-testnet-1', 'scout_bill_id': 'gbs_aaaa000000000001',
            'issuer_handle': 'worker-py', 'repo': 'octo/repo', 'pr_number': 1,
            'target_head_sha': fix_head, 'target_diff_sha256': proof['diff_sha256'],
            'amount_units': 400000, 'backing_tier': 'credit',
            'created_at': '2026-12-09T01:00:00.000Z', 'expires_at': '2027-01-08T01:00:00.000Z',
        }, SK_WORKER, deterministic=True)

        sb_valid = sign_scout_bill_post({
            'network': 'valun-testnet-1', 'scout_bill_id': 'gbs_aaaa000000000002',
            'issuer_handle': 'alice-house', 'repo': 'octo/repo', 'pr_number': 2,
            'target_head_sha': fix_head, 'target_diff_sha256': proof['diff_sha256'],
            'amount_units': 180000, 'backing_tier': 'credit',
            'created_at': '2026-12-09T01:02:00.000Z', 'expires_at': '2027-01-08T01:02:00.000Z',
        }, SK_ALICE, deterministic=True)

        att_self = sign_attestation({
            'network': 'valun-testnet-1', 'attestation_id': 'gba_bbbb000000000001',
            'attester_handle': 'worker-py', 'repo': 'octo/repo', 'pr_number': 2,
            'base_sha': base_commit, 'head_sha': fix_head, 'diff_sha256': proof['diff_sha256'],
            'test_files': ['tests/test_triple.py'], 'test_command': test_cmd,
            'fail_before_exit': 1, 'pass_after_exit': 0, 'risk_grade': 'A',
            'created_at': '2026-12-09T01:10:00.000Z',
        }, SK_WORKER, deterministic=True)

        att_mismatch = sign_attestation({
            'network': 'valun-testnet-1', 'attestation_id': 'gba_bbbb000000000002',
            'attester_handle': 'bob-scout', 'repo': 'octo/repo', 'pr_number': 2,
            'base_sha': base_commit, 'head_sha': fix_head, 'diff_sha256': proof['diff_sha256'],
            'test_files': ['tests/test_triple.py'], 'test_command': 'echo different-cmd',
            'fail_before_exit': 1, 'pass_after_exit': 0, 'risk_grade': 'A',
            'created_at': '2026-12-09T01:11:00.000Z',
        }, SK_BOB, deterministic=True)

        att_challenged = sign_attestation({
            'network': 'valun-testnet-1', 'attestation_id': 'gba_bbbb000000000003',
            'attester_handle': 'bob-scout', 'repo': 'octo/repo', 'pr_number': 3,
            'base_sha': base_commit, 'head_sha': fix_head, 'diff_sha256': proof['diff_sha256'],
            'test_files': ['tests/test_triple.py'], 'test_command': test_cmd,
            'fail_before_exit': 1, 'pass_after_exit': 0, 'risk_grade': 'A',
            'created_at': '2026-12-09T01:12:00.000Z',
        }, SK_BOB, deterministic=True)

        existing_ch = sign_challenge({
            'target': att_challenged, 'network': 'valun-testnet-1',
            'challenge_id': 'gbc_cccc000000000001', 'challenger_handle': 'carol-auditor',
            'base_sha': base_commit, 'head_sha': fix_head, 'observed_diff_sha256': proof['diff_sha256'],
            'command_sha256': compute_command_sha256(test_cmd),
            'observed_fail_before_exit': 1, 'observed_pass_after_exit': 0,
            'created_at': '2026-12-09T01:15:00.000Z',
        }, SK_CAROL, deterministic=True)

        att_valid = sign_attestation({
            'network': 'valun-testnet-1', 'attestation_id': 'gba_bbbb000000000004',
            'attester_handle': 'bob-scout', 'repo': 'octo/repo', 'pr_number': 2,
            'base_sha': base_commit, 'head_sha': fix_head, 'diff_sha256': proof['diff_sha256'],
            'test_files': ['tests/test_triple.py'], 'test_command': test_cmd,
            'fail_before_exit': 1, 'pass_after_exit': 0, 'risk_grade': 'A',
            'created_at': '2026-12-09T01:13:00.000Z',
        }, SK_BOB, deterministic=True)

        live_clearing = solve_multilateral_clearing([
            {'obligation_id': 'ob-1', 'kind': 'scout_bill', 'debtor_handle': 'alice-house',
             'creditor_handle': 'bob-scout', 'amount_units': 100000, 'ref': 'octo/repo#1'},
            {'obligation_id': 'ob-2', 'kind': 'endorsement', 'debtor_handle': 'bob-scout',
             'creditor_handle': 'alice-house', 'amount_units': 100000, 'ref': 'octo/repo#2'},
        ])

        state = {
            'native_feed': True,
            'ticks': 0,
            'scout_bills': [
                dict(sb_self, status='open', attestation=None),
                dict(sb_valid, status='open', attestation=None),
            ],
            'attestations': [att_self, att_mismatch, att_challenged, att_valid],
            'challenges': [existing_ch],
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
                n = int(self.headers.get('Content-Length') or '0')
                return json.loads(self.rfile.read(n).decode('utf-8') or '{}')

            def do_GET(self):
                sp = urlsplit(self.path)
                qs = parse_qs(sp.query)
                if sp.path == '/pilot/v1/gitbills/worker-feed':
                    if not state['native_feed']:
                        return self._send(404, {'error': 'not_found'})
                    ch_ids = {c['target_attestation_id'] for c in state['challenges']}
                    return self._send(200, {
                        'protocol': WORKER_FEED_PROTOCOL,
                        'open_scout_bills': [b for b in state['scout_bills'] if b['status'] == 'open'],
                        'unchallenged_attestations': [a for a in state['attestations'] if a['attestation_id'] not in ch_ids],
                        'clearing_window': {
                            'clearable_now': True,
                            'obligation_count': live_clearing['obligation_count'],
                            'cycle_count': live_clearing['cycle_count'],
                            'residual_count': live_clearing['residual_count'],
                            'gross_obligations_units': live_clearing['gross_obligations_units'],
                            'total_extinguished_units': live_clearing['total_extinguished_units'],
                            'net_residual_units': live_clearing['net_residual_units'],
                            'clearing_efficiency_bps': live_clearing['clearing_efficiency_bps'],
                            'batch_sha256': live_clearing['batch_sha256'],
                        },
                    })
                if sp.path == '/pilot/v1/gitbills/scout-bills':
                    st = (qs.get('status') or [None])[0]
                    rows = [b for b in state['scout_bills'] if not st or b['status'] == st]
                    return self._send(200, {'protocol': 'gitbills-scout-bill/1', 'scout_bills': rows})
                if sp.path == '/pilot/v1/gitbills/attestations':
                    aid = (qs.get('attestation_id') or [None])[0]
                    if aid:
                        found = next((a for a in state['attestations'] if a['attestation_id'] == aid), None)
                        return self._send(200, {'attestation': found}) if found else self._send(404, {})
                    return self._send(200, {'protocol': 'gitbills-attestation/1', 'attestations': state['attestations']})
                if sp.path == '/pilot/v1/gitbills/challenges':
                    return self._send(200, {'protocol': 'gitbills-challenge/1', 'challenges': state['challenges']})
                if sp.path == '/pilot/v1/gitbills/clearing':
                    return self._send(200, live_clearing)
                if sp.path == '/pilot/v1/gitbills/par-scorecard':
                    h = (qs.get('handle') or [None])[0]
                    rows = [
                        {'handle': 'worker-py', 'par_status': 'at_par', 'par_clearing_rate_bps': 10000,
                         'challenge_integrity_bps': 10000, 'obligations_cleared_count': 2},
                        {'handle': 'alice-house', 'par_status': 'at_par', 'par_clearing_rate_bps': 9900,
                         'challenge_integrity_bps': 10000, 'obligations_cleared_count': 6},
                    ]
                    filtered = [r for r in rows if r['handle'] == h] if h else rows
                    return self._send(200, {'protocol': PAR_SCORECARD_PROTOCOL, 'scorecards': filtered})
                return self._send(404, {'error': 'not_found'})

            def do_POST(self):
                sp = urlsplit(self.path)
                body = self._body()
                if sp.path == '/pilot/v1/gitbills/scout-bills/claim':
                    bill = next((b for b in state['scout_bills']
                                 if b['scout_bill_id'] == body.get('scout_bill_id') and b['status'] == 'open'), None)
                    if not bill:
                        return self._send(404, {'error': 'not_found'})
                    chk = verify_scout_claim_ready({'scout_bill': bill, 'attestation': body.get('attestation')})
                    if not chk['ok'] or not chk['claim_ready']:
                        return self._send(400, {'error': chk.get('reason')})
                    bill['status'] = 'claimed_attested'
                    bill['attestation'] = body['attestation']
                    return self._send(200, {'ok': True, 'settled': True, 'scout_bill_id': bill['scout_bill_id']})
                if sp.path == '/pilot/v1/gitbills/challenges':
                    if not verify_challenge(body)['ok']:
                        return self._send(400, {'error': 'invalid_challenge'})
                    state['challenges'].append(body)
                    return self._send(201, {'ok': True, 'challenge_id': body['challenge_id']})
                if sp.path == '/pilot/v1/gitbills/clearing/tick':
                    state['ticks'] += 1
                    first = state['ticks'] == 1
                    return self._send(200, {
                        'ok': True,
                        'protocol': CLEARING_TICK_PROTOCOL,
                        'network': body.get('network') or 'valun-testnet-1',
                        'recorded_now': first,
                        'already_recorded': not first,
                        'batch_sha256': live_clearing['batch_sha256'],
                        'obligation_count': live_clearing['obligation_count'],
                        'cycle_count': live_clearing['cycle_count'],
                        'residual_count': 0,
                        'summary': live_clearing,
                        'remaining_residual_units': 0,
                        'full_finality_reached': True,
                        'capital_multiplier': 8,
                    })
                return self._send(404, {'error': 'not_found'})

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        origin = 'http://127.0.0.1:%d' % server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            env = dict(os.environ, GITBILLS_ORIGIN=origin)

            # 1. Native feed + 404 fallback parity
            native = fetch_worker_feed(identity_file=id_worker, origin=origin, cwd=self.dir, env=env)
            self.assertEqual(native['source'], 'worker_feed')
            self.assertEqual([b['scout_bill_id'] for b in native['open_scout_bills']], ['gbs_aaaa000000000002'])
            self.assertEqual([a['attestation_id'] for a in native['unchallenged_attestations']],
                             ['gba_bbbb000000000002', 'gba_bbbb000000000004'])
            self.assertIn('GitBills worker feed', format_worker_feed_terminal(native))

            state['native_feed'] = False
            fb = fetch_worker_feed(identity_file=id_worker, origin=origin, cwd=self.dir, env=env)
            self.assertEqual(fb['source'], 'synthesized_fallback')
            self.assertEqual([b['scout_bill_id'] for b in fb['open_scout_bills']], ['gbs_aaaa000000000002'])
            self.assertEqual([a['attestation_id'] for a in fb['unchallenged_attestations']],
                             ['gba_bbbb000000000002', 'gba_bbbb000000000004'])

            # 2. CLI worker run (Scout claim + Challenge corroboration + self_dealing + command_hash_mismatch + clear tick)
            state['native_feed'] = True
            code, w_out, err = _run_cli([
                'worker', 'run',
                '--repo', 'octo/repo',
                '--repo-dir', repo_dir,
                '--test-cmd', test_cmd,
                '--base', base_commit,
                '--clear-tick',
                '--id', id_worker,
                '--origin', origin,
                '--json',
            ], cwd=self.dir, env=env)
            self.assertEqual(code, 0, err)
            report = json.loads(w_out)
            self.assertEqual(report['summary'], {
                'scout_claimed_count': 1,
                'scout_failed_count': 0,
                'scout_skipped_count': 1,
                'challenges_posted_count': 1,
                'challenges_failed_count': 0,
                'challenges_skipped_count': 2,
                'verify_requests_fulfilled_count': 0,
                'verify_requests_skipped_count': 0,
                'verify_requests_failed_count': 0,
                'clearing_ticked': True,
            })
            self.assertEqual(
                {r['scout_bill_id']: ('claimed' if r['ok'] else r['reason']) for r in report['scout_results']},
                {'gbs_aaaa000000000001': 'self_dealing', 'gbs_aaaa000000000002': 'claimed'},
            )
            self.assertEqual(
                {r['attestation_id']: (r['outcome'] if r['ok'] else r['reason']) for r in report['challenge_results']},
                {
                    'gba_bbbb000000000001': 'self_dealing',
                    'gba_bbbb000000000002': 'command_hash_mismatch',
                    'gba_bbbb000000000004': 'corroborated',
                },
            )
            self.assertIn('1 Scout claim(s), 1 challenge(s), clearing ticked', format_worker_run_terminal(report))

            # 3. run_worker_loop (--watch)
            slept = []
            loop_res = run_worker_loop(
                watch=True, interval_seconds=1, max_ticks=2, clear_tick=True,
                identity_file=id_worker, origin=origin, cwd=self.dir, env=env,
                sleep_impl=slept.append,
            )
            self.assertEqual(loop_res['tick_count'], 2)
            self.assertEqual(slept, [1000])
            self.assertTrue(loop_res['clearing_tick']['already_recorded'])

            # 4. CLI clear tick & clear scorecard
            c1, t_out, e1 = _run_cli(['clear', 'tick', '--origin', origin, '--json'], cwd=self.dir, env=env)
            self.assertEqual(c1, 0, e1)
            self.assertTrue(json.loads(t_out)['already_recorded'])

            c2, s_out, e2 = _run_cli(['clear', 'scorecard', '--handle', '@worker-py', '--origin', origin, '--json'],
                                     cwd=self.dir, env=env)
            self.assertEqual(c2, 0, e2)
            self.assertEqual(json.loads(s_out)['scorecard']['badge_url'], '%s/badge/par/worker-py.svg' % origin)

            # 5. All 14 MCP tools
            m_list = handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}, env=env)
            self.assertEqual(len(m_list['result']['tools']), 21)

            m_feed = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                'params': {'name': 'gitbills_worker_feed', 'arguments': {'action': 'feed', 'identity_file': id_worker}},
            }, env=env)
            self.assertFalse(m_feed['result']['isError'])
            self.assertEqual(m_feed['result']['structuredContent']['protocol'], WORKER_FEED_PROTOCOL)

            m_par = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                'params': {'name': 'gitbills_par_scorecard', 'arguments': {'action': 'scorecard', 'handle': 'alice-house'}},
            }, env=env)
            self.assertFalse(m_par['result']['isError'])
            self.assertEqual(m_par['result']['structuredContent']['scorecard']['par_clearing_rate_bps'], 9900)

            m_tick = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
                'params': {'name': 'gitbills_par_scorecard', 'arguments': {'action': 'tick'}},
            }, env=env)
            self.assertFalse(m_tick['result']['isError'])
            self.assertEqual(m_tick['result']['structuredContent']['protocol'], CLEARING_TICK_PROTOCOL)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == '__main__':
    unittest.main()
