"""Wave 98 (v0.9.0) tests: zero-network Linux/WSL bwrap --unshare-net kernel sandbox runner (src/sandbox.js,
python/gitbills/sandbox.py), empirical sandbox execution observations (gitbills-observation/1, gbo_...),
Live Execution Observatory (gitbills-observatory/1), reciprocal peer verification requests (gitbills-verify-request/1,
gbrq_..., Suffolk 'verify_request' par cycle extinguishment), worker fulfillment, and 16-tool MCP parity.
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

import vectors  # noqa: F401
from gitbills import (
    CLEARING_TICK_PROTOCOL,
    MCP_TOOLS,
    OBLIGATION_KINDS,
    OBSERVATION_PROTOCOL,
    OBSERVATION_SANDBOX_MODES,
    OBSERVATION_VERDICTS,
    OBSERVATORY_PROTOCOL,
    PROOF_PROTOCOL,
    SANDBOX_CLI_MODES,
    SANDBOX_MODES,
    VERIFY_REQUEST_PROTOCOL,
    VERSION,
    WORKER_FEED_PROTOCOL,
    collect_verify_request_obligations,
    createObservationFromProof,
    createVerifyRequest,
    create_observation_from_proof,
    create_observation_id,
    create_verify_request,
    create_verify_request_id,
    derive_public_key,
    fetch_observations,
    fetch_observatory,
    fetch_verify_requests,
    fetch_worker_feed,
    format_observatory_terminal,
    format_observe_list_terminal,
    format_observe_run_terminal,
    format_observe_verify_terminal,
    format_verify_request_list_terminal,
    format_verify_request_post_terminal,
    format_verify_request_verify_terminal,
    handle_mcp_message,
    hasBwrapSandbox,
    has_bwrap_sandbox,
    observationStatement,
    observation_statement,
    prove_pull_request,
    resolve_sandbox_mode,
    sign_observation,
    solve_multilateral_clearing,
    verifyObservation,
    verifyRequestStatement,
    verifyVerifyRequest,
    verify_clearing_batch,
    verify_observation,
    verify_request_statement,
    verify_verify_request,
    wrapBwrapCommand,
    wrap_bwrap_command,
)
from gitbills.cli import main
from gitbills.mcp_server import MCP_TOOLS as MCP_SERVER_TOOLS
from gitbills.text import GitBillsError

SK_ALICE = '00000000000000000000000000000000000000000000000000000000000000a1'
SK_BOB = '00000000000000000000000000000000000000000000000000000000000000b2'
SK_CAROL = '00000000000000000000000000000000000000000000000000000000000000c3'
BASE_SHA = '1111111111111111111111111111111111111111'
HEAD_SHA = '2222222222222222222222222222222222222222'
DIFF_HASH = '3333333333333333333333333333333333333333333333333333333333333333'


def _write_identity(path: str, handle: str, sk: str, network: str = 'valun-testnet-1') -> dict:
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
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(rec, indent=2) + '\n')
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return rec


def _run_cli(argv, cwd=None, env=None, stdin_text=None):
    out, err = [], []
    base_env = {'PATH': os.environ.get('PATH', ''), 'SystemRoot': os.environ.get('SystemRoot', '')}
    if env:
        base_env.update(env)
    code = main(
        argv,
        out=out.append,
        err=err.append,
        cwd=cwd or os.getcwd(),
        env=base_env,
        read_stdin=lambda _m: {'bytes': (stdin_text or '').encode('utf-8')},
    )
    return code, '\n'.join(out), '\n'.join(err)


class Wave98Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='gitbills-py-w98-')

    def tearDown(self):
        def writable(func, p, _exc):
            try:
                os.chmod(p, 0o700)
                func(p)
            except OSError:
                pass
        kw = {'onexc': writable} if sys.version_info >= (3, 12) else {'onerror': writable}
        shutil.rmtree(self.dir, **kw)

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def test_observations_all_verdicts_and_invariants(self):
        self.assertEqual(VERSION, '0.11.2')
        self.assertEqual(len(MCP_TOOLS), 21)
        self.assertIs(MCP_SERVER_TOOLS, MCP_TOOLS)
        self.assertIs(observationStatement, observation_statement)
        self.assertIs(createObservationFromProof, create_observation_from_proof)
        self.assertIs(verifyObservation, verify_observation)
        self.assertEqual(OBSERVATION_SANDBOX_MODES, ('bwrap-no-net', 'docker-no-net', 'worktree'))
        self.assertEqual(OBSERVATION_VERDICTS, ('proven', 'tautological_test', 'fix_failed'))
        self.assertRegex(create_observation_id(), r'^gbo_[0-9a-f]{16}\Z')

        def make_proof(verdict, fb_code, pa_stage, sm='bwrap-no-net'):
            return {
                'protocol': PROOF_PROTOCOL,
                'verdict': verdict,
                'exit_code': 0 if verdict == 'proven' else 1,
                'base_sha': BASE_SHA,
                'head_sha': HEAD_SHA,
                'diff_sha256': DIFF_HASH,
                'repo': 'Octo/Repo',
                'test_command': 'pytest -q tests/test_fix.py',
                'test_files': ['tests/test_fix.py'],
                'impl_files': ['src/fix.py'],
                'fail_before': {'exit_code': fb_code, 'timed_out': False, 'duration_ms': 10, 'excerpt': 'fail'},
                'pass_after': pa_stage,
                'preflight': {'verdict': 'ready', 'risk_grade': 'A', 'signal_count': 0, 'slop_score': 0},
                'sandbox_mode': sm,
            }

        id_alice = {'handle': 'alice-house', 'secret_key': SK_ALICE, 'network': 'valun-testnet-1'}
        obs_proven = create_observation_from_proof(
            make_proof('proven', -15, {'exit_code': 0, 'timed_out': False, 'duration_ms': 8, 'excerpt': 'ok'}),
            id_alice,
            observation_id='gbo_1111222233334444',
            pr_number=42,
            created_at='2026-12-09T06:00:00.000Z',
            deterministic=True,
        )
        self.assertEqual(obs_proven['verdict'], 'proven')
        self.assertEqual((obs_proven['fail_before_exit'], obs_proven['pass_after_exit']), (15, 0))
        self.assertEqual(len(observation_statement(obs_proven).split('\n')), 18)
        self.assertTrue(verify_observation(obs_proven)['ok'])

        obs_taut = create_observation_from_proof(
            make_proof('tautological_test', 0, None, 'worktree'),
            id_alice,
            observation_id='gbo_2222333344445555',
            pr_number=43,
            created_at='2026-12-09T06:01:00.000Z',
            deterministic=True,
        )
        self.assertEqual((obs_taut['verdict'], obs_taut['fail_before_exit'], obs_taut['pass_after_exit']),
                         ('tautological_test', 0, 0))
        self.assertTrue(verify_observation(obs_taut)['ok'])

        obs_fail = create_observation_from_proof(
            make_proof('fix_failed', 1, {'exit_code': 3, 'timed_out': False, 'duration_ms': 9, 'excerpt': 'bad'}, 'docker-no-net'),
            id_alice,
            observation_id='gbo_3333444455556666',
            pr_number=44,
            created_at='2026-12-09T06:02:00.000Z',
            deterministic=True,
        )
        self.assertEqual((obs_fail['verdict'], obs_fail['fail_before_exit'], obs_fail['pass_after_exit']),
                         ('fix_failed', 1, 3))
        self.assertTrue(verify_observation(obs_fail)['ok'])

        for verdict, fb, pa in (('proven', 0, 0), ('proven', 1, 1), ('tautological_test', 1, 0),
                                ('tautological_test', 0, 1), ('fix_failed', 1, 0)):
            with self.assertRaises(GitBillsError):
                sign_observation({
                    'network': 'valun-testnet-1',
                    'observation_id': 'gbo_9999999999999999',
                    'observer_handle': 'alice-house',
                    'repo': 'octo/repo',
                    'pr_number': 1,
                    'base_sha': BASE_SHA,
                    'head_sha': HEAD_SHA,
                    'diff_sha256': DIFF_HASH,
                    'test_files': ['tests/test_fix.py'],
                    'test_command': 'pytest -q',
                    'sandbox_mode': 'worktree',
                    'verdict': verdict,
                    'fail_before_exit': fb,
                    'pass_after_exit': pa,
                    'risk_grade': 'A',
                    'created_at': '2026-12-09T06:00:00.000Z',
                }, SK_ALICE)
            tampered = dict(obs_proven, verdict=verdict, fail_before_exit=fb, pass_after_exit=pa)
            self.assertEqual(verify_observation(tampered)['reason'], 'verdict_exit_mismatch')

        self.assertIn('[proven]', format_observe_run_terminal({'protocol': OBSERVATION_PROTOCOL, 'observation': obs_proven, 'posted': False}))
        self.assertIn('valid (gitbills-observation/1)', format_observe_verify_terminal(verify_observation(obs_proven)))

    def test_verify_requests_and_suffolk_cycle_clearing(self):
        self.assertEqual(OBLIGATION_KINDS, ('issue_bill', 'scout_bill', 'endorsement', 'verify_request', 'peer_review'))
        self.assertIs(verifyRequestStatement, verify_request_statement)
        self.assertIs(createVerifyRequest, create_verify_request)
        self.assertIs(verifyVerifyRequest, verify_verify_request)
        self.assertRegex(create_verify_request_id(), r'^gbrq_[0-9a-f]{16}\Z')

        req_a = create_verify_request({
            'request_id': 'gbrq_aaaa111122223333',
            'requester_handle': 'alice-house',
            'repo': 'Octo/Repo-A',
            'pr_number': 11,
            'target_head_sha': HEAD_SHA,
            'target_diff_sha256': DIFF_HASH,
            'reward_units': 50_000,
            'created_at': '2026-12-09T06:00:00.000Z',
            'expires_at': '2026-12-23T06:00:00.000Z',
        }, SK_ALICE, deterministic=True)
        req_b = create_verify_request({
            'request_id': 'gbrq_bbbb111122223333',
            'requester_handle': 'bob-scout',
            'repo': 'octo/repo-b',
            'pr_number': 22,
            'target_head_sha': HEAD_SHA,
            'reward_units': 50_000,
            'created_at': '2026-12-09T06:01:00.000Z',
            'expires_at': '2026-12-23T06:01:00.000Z',
        }, SK_BOB, deterministic=True)
        req_c = create_verify_request({
            'request_id': 'gbrq_cccc111122223333',
            'requester_handle': 'carol-auditor',
            'repo': 'octo/repo-c',
            'pr_number': 33,
            'target_head_sha': HEAD_SHA,
            'reward_units': 50_000,
            'created_at': '2026-12-09T06:02:00.000Z',
            'expires_at': '2026-12-23T06:02:00.000Z',
        }, SK_CAROL, deterministic=True)

        self.assertEqual(len(verify_request_statement(req_a).split('\n')), 12)
        self.assertTrue(verify_verify_request(req_a)['ok'])
        self.assertIn('gbrq_aaaa', format_verify_request_post_terminal({'protocol': VERIFY_REQUEST_PROTOCOL, 'verify_request': req_a, 'posted': False}))
        self.assertIn('valid (gitbills-verify-request/1)', format_verify_request_verify_terminal(verify_verify_request(req_a)))

        obs = collect_verify_request_obligations([
            dict(req_a, status='fulfilled', fulfilled_by_handle='bob-scout'),
            dict(req_b, status='fulfilled', fulfilled_by_handle='carol-auditor'),
            dict(req_c, status='fulfilled', fulfilled_by_handle='alice-house'),
        ])
        self.assertEqual(len(obs), 3)
        batch = solve_multilateral_clearing(obs)
        self.assertEqual((batch['gross_obligations_units'], batch['total_extinguished_units'],
                          batch['net_residual_units'], batch['clearing_efficiency_bps']),
                         (150_000, 150_000, 0, 10_000))
        self.assertTrue(verify_clearing_batch(batch)['ok'])

    def test_wrap_bwrap_command_vector_and_bounds(self):
        self.assertEqual(SANDBOX_MODES, ('none', 'bwrap'))
        self.assertEqual(SANDBOX_CLI_MODES, ('none', 'bwrap', 'auto'))
        self.assertIs(wrapBwrapCommand, wrap_bwrap_command)
        self.assertIs(hasBwrapSandbox, has_bwrap_sandbox)
        self.assertEqual(resolve_sandbox_mode('none'), 'none')
        self.assertIn(resolve_sandbox_mode('auto'), ('none', 'bwrap'))

        wt = self.path('wt')
        ro = self.path('ro')
        os.makedirs(wt)
        os.makedirs(ro)
        argv = wrap_bwrap_command(
            ['/usr/bin/python3', '-m', 'unittest'],
            worktree_dir=wt,
            ro_binds=[ro],
            extra_path_dirs=['/opt/venv/bin'],
            env_vars={'CI': '1'},
            bwrap_path='/usr/bin/bwrap',
        )
        self.assertEqual(argv[0], '/usr/bin/bwrap')
        for flag in ('--unshare-net', '--unshare-pid', '--unshare-ipc', '--die-with-parent', '--clearenv'):
            self.assertIn(flag, argv)
        tmpfs_home_idx = next(i for i, x in enumerate(argv[:-1]) if x == '--tmpfs' and argv[i + 1] == '/home')
        ro_idx = next(i for i, x in enumerate(argv[:-1]) if x == '--ro-bind' and argv[i + 1] == os.path.abspath(ro))
        wt_idx = next(i for i, x in enumerate(argv[:-1]) if x == '--bind' and argv[i + 1] == os.path.abspath(wt))
        self.assertGreater(ro_idx, tmpfs_home_idx)
        self.assertGreater(wt_idx, tmpfs_home_idx)
        self.assertNotIn('/mnt', argv)
        self.assertNotIn('/etc/shadow', argv)
        sep = argv.index('--')
        self.assertEqual(argv[sep + 1:], ['/usr/bin/python3', '-m', 'unittest'])

        with self.assertRaises(GitBillsError):
            wrap_bwrap_command(['echo'], worktree_dir=wt, env_vars={'OPENAI_API_KEY': 'x'}, bwrap_path='/usr/bin/bwrap')

    @unittest.skipUnless(has_bwrap_sandbox() and shutil.which('git'), 'live Linux/WSL bwrap + git required')
    def test_live_bwrap_unshare_net_execution_and_prove_pull_request(self):
        py_bin = '/usr/bin/python3' if os.path.isfile('/usr/bin/python3') else sys.executable
        wt = self.path('live-wt')
        ro = self.path('live-ro')
        os.makedirs(wt)
        os.makedirs(ro)
        ro_file = os.path.join(ro, 'ro.txt')
        with open(ro_file, 'w', encoding='utf-8', newline='\n') as f:
            f.write('bwrap-live-ok\n')
        wrapped = wrap_bwrap_command(
            [
                py_bin, '-c',
                'import os, socket, sys; '
                'assert "mnt" not in os.listdir("/"); '
                'assert os.listdir("/home") == []; '
                's = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); '
                'assert s.connect_ex(("8.8.8.8", 53)) != 0; '
                'print("OK", open(sys.argv[1]).read().strip())',
                ro_file,
            ],
            worktree_dir=wt,
            ro_binds=[ro],
        )
        res = subprocess.run(wrapped, capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), 'OK bwrap-live-ok')

        repo_dir = self.path('bwrap-repo')
        os.makedirs(os.path.join(repo_dir, 'src'))
        os.makedirs(os.path.join(repo_dir, 'tests'))
        git = lambda *a: subprocess.run(['git', *a], cwd=repo_dir, capture_output=True, text=True, check=True).stdout.strip()
        git('init', '-q', '-b', 'main')
        for k, v in (('user.email', 't@example.invalid'), ('user.name', 'T'), ('commit.gpgsign', 'false')):
            git('config', k, v)
        with open(os.path.join(repo_dir, 'src', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def inc(x):\n    return x - 1\n')
        with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import sys; sys.path.insert(0, "src"); from calc import inc; assert inc(1) == 0\n')
        git('add', '.')
        git('commit', '-q', '-m', 'base')
        base_sha = git('rev-parse', 'HEAD')

        git('checkout', '-q', '-b', 'fix')
        with open(os.path.join(repo_dir, 'src', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def inc(x):\n    return x + 1\n')
        with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write(
                'import os, socket, sys\n'
                'sys.path.insert(0, "src")\n'
                'from calc import inc\n'
                's = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n'
                'assert s.connect_ex(("8.8.8.8", 53)) != 0\n'
                'assert "mnt" not in os.listdir("/")\n'
                'assert open(%r).read().strip() == "bwrap-live-ok"\n'
                'assert inc(4) == 5\n' % ro_file
            )
        git('add', '.')
        git('commit', '-q', '-m', 'fix')
        head_sha = git('rev-parse', 'HEAD')

        proof = prove_pull_request(
            cwd=repo_dir,
            base=base_sha,
            head=head_sha,
            command=[py_bin, '-B', 'tests/test_calc.py'],
            sandbox='bwrap',
            ro_binds=[ro],
            repo='octo/bwrap',
        )
        self.assertEqual(proof['verdict'], 'proven')
        self.assertEqual(proof['sandbox_mode'], 'bwrap-no-net')

        obs = create_observation_from_proof(proof, {'handle': 'alice-house', 'secret_key': SK_ALICE}, pr_number=7)
        self.assertEqual(obs['sandbox_mode'], 'bwrap-no-net')
        self.assertEqual(obs['verdict'], 'proven')
        self.assertTrue(verify_observation(obs)['ok'])

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_e2e_observatory_verify_requests_worker_and_16_mcp_tools(self):
        repo_dir = self.path('repo')
        os.makedirs(os.path.join(repo_dir, 'src'))
        os.makedirs(os.path.join(repo_dir, 'tests'))
        git = lambda *a: subprocess.run(['git', *a], cwd=repo_dir, capture_output=True, text=True, check=True).stdout.strip()
        git('init', '-q', '-b', 'main')
        for k, v in (('user.email', 't@example.invalid'), ('user.name', 'T'), ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
            git('config', k, v)
        with open(os.path.join(repo_dir, 'src', 'm.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def sq(n):\n    return n + n\n')
        with open(os.path.join(repo_dir, 'tests', 'test_m.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import sys; sys.path.insert(0, "src"); from m import sq; assert sq(2) == 4\n')
        git('add', '.')
        git('commit', '-q', '-m', 'base')
        base_commit = git('rev-parse', 'HEAD')

        git('checkout', '-q', '-b', 'fix-sq')
        with open(os.path.join(repo_dir, 'src', 'm.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('def sq(n):\n    return n * n\n')
        with open(os.path.join(repo_dir, 'tests', 'test_m.py'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('import sys; sys.path.insert(0, "src"); from m import sq; assert sq(5) == 25\n')
        git('add', '.')
        git('commit', '-q', '-m', 'fix sq')
        proven_head = git('rev-parse', 'HEAD')

        id_alice = self.path('id-alice.json')
        id_bob = self.path('id-bob.json')
        _write_identity(id_alice, 'alice-house', SK_ALICE)
        _write_identity(id_bob, 'bob-scout', SK_BOB)

        state = {'observations': [], 'requests': [], 'attestations': [], 'ticks': 0}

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
                p = urlsplit(self.path).path
                if p == '/pilot/v1/gitbills/observations':
                    return self._send(200, {'protocol': OBSERVATION_PROTOCOL, 'observations': state['observations']})
                if p == '/pilot/v1/gitbills/observatory':
                    return self._send(200, {
                        'protocol': OBSERVATORY_PROTOCOL,
                        'observations': state['observations'],
                        'open_verify_requests': [r for r in state['requests'] if r['status'] == 'open'],
                    })
                if p == '/pilot/v1/gitbills/verify-requests':
                    return self._send(200, {'protocol': VERIFY_REQUEST_PROTOCOL, 'verify_requests': state['requests']})
                if p == '/pilot/v1/gitbills/worker-feed':
                    return self._send(200, {
                        'protocol': WORKER_FEED_PROTOCOL,
                        'open_scout_bills': [],
                        'unchallenged_attestations': [],
                        'verification_requests': [r for r in state['requests'] if r['status'] == 'open'],
                        'clearing_window': {'clearable_now': False, 'cycle_count': 0},
                    })
                return self._send(404, {'error': 'not_found'})

            def do_POST(self):
                p = urlsplit(self.path).path
                b = self._body()
                if p == '/pilot/v1/gitbills/observations':
                    if not verify_observation(b)['ok']:
                        return self._send(400, {'error': 'invalid_observation'})
                    state['observations'].append(b)
                    for vr in state['requests']:
                        if (vr['status'] == 'open' and vr['repo'].lower() == b['repo'].lower()
                                and vr['pr_number'] == b['pr_number'] and vr['target_head_sha'] == b['head_sha']
                                and vr['requester_handle'] != b['observer_handle']):
                            vr['status'] = 'fulfilled'
                            vr['fulfilled_by_handle'] = b['observer_handle']
                    return self._send(201, {'ok': True, 'observation_id': b['observation_id']})
                if p == '/pilot/v1/gitbills/verify-requests':
                    if not verify_verify_request(b)['ok']:
                        return self._send(400, {'error': 'invalid_verify_request'})
                    state['requests'].append(dict(b, status='open', reciprocity_tier='reciprocal_peer'))
                    return self._send(201, {'ok': True, 'request_id': b['request_id']})
                if p == '/pilot/v1/gitbills/attestations':
                    state['attestations'].append(b)
                    return self._send(201, {'ok': True, 'attestation_id': b['attestation_id']})
                if p == '/pilot/v1/gitbills/clearing/tick':
                    state['ticks'] += 1
                    return self._send(200, {'ok': True, 'protocol': CLEARING_TICK_PROTOCOL, 'recorded_now': True,
                                            'cycle_count': 1, 'obligation_count': 1, 'residual_count': 0})
                return self._send(404, {'error': 'not_found'})

        srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            test_cmd = '"%s" -B tests/test_m.py' % sys.executable

            c1, vr_out, e1 = _run_cli([
                'verify-request', 'post', '--pr', 'octo/repo#9', '--head', proven_head, '--reward', '55000',
                '--id', id_alice, '--origin', origin, '--post', '--json',
            ], cwd=self.dir)
            self.assertEqual(c1, 0, e1)
            self.assertTrue(json.loads(vr_out)['posted'])

            feed = fetch_worker_feed(identity_file=id_bob, origin=origin)
            self.assertEqual(len(feed['verification_requests']), 1)

            c2, w_out, e2 = _run_cli([
                'worker', 'run', '--repo', 'octo/repo', '--repo-dir', repo_dir, '--base', base_commit,
                '--test-cmd', test_cmd, '--sandbox', 'auto', '--clear-tick', '--id', id_bob,
                '--origin', origin, '--json',
            ], cwd=self.dir)
            self.assertEqual(c2, 0, e2)
            w_rep = json.loads(w_out)
            self.assertEqual(w_rep['summary']['verify_requests_fulfilled_count'], 1)
            self.assertEqual(len(state['observations']), 1)
            self.assertEqual(len(state['attestations']), 1)
            self.assertEqual(state['ticks'], 1)

            obs_view = fetch_observatory(origin=origin)
            self.assertEqual(obs_view['summary']['total_observations'], 1)
            self.assertIn('Execution Observatory', format_observatory_terminal(obs_view))
            self.assertIn('1 observation(s)', format_observe_list_terminal(fetch_observations(origin=origin)))
            self.assertIn('fulfilled: 1', format_verify_request_list_terminal(fetch_verify_requests(origin=origin)))

            mcp_env = dict(os.environ, GITBILLS_ORIGIN=origin)
            m_obs = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                'params': {'name': 'gitbills_observatory', 'arguments': {'action': 'summary'}},
            }, env=mcp_env)
            self.assertFalse(m_obs['result']['isError'])
            self.assertEqual(m_obs['result']['structuredContent']['summary']['total_observations'], 1)

            m_vr = handle_mcp_message({
                'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                'params': {'name': 'gitbills_verify_request', 'arguments': {'action': 'list'}},
            }, env=mcp_env)
            self.assertFalse(m_vr['result']['isError'])
            self.assertEqual(m_vr['result']['structuredContent']['summary']['fulfilled_count'], 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == '__main__':
    unittest.main()
