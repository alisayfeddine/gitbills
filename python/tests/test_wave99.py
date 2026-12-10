"""Wave 99 (v0.10.3) tests: Permissionless Federated Acceptance Houses (gitbills-house/1), 1-command sovereign node
(gitbills node run), Observatory agent attribution & leaderboard, Ronny Policy Gate (pipeline_control_char_artifact,
binary diff skip, require-linked-issue), 18-tool MCP parity, and Dockerfile.node / release.yml checks.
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
    AGENT_ATTRIBUTIONS,
    HOUSE_AGENT_RUNTIMES,
    HOUSE_ECOSYSTEMS,
    HOUSE_PROTOCOL,
    MCP_TOOLS,
    OBSERVATION_ECOSYSTEMS,
    VERSION,
    create_house,
    create_house_id,
    create_verify_request,
    detect_control_char_artifacts,
    evaluate_policy,
    evaluate_preflight,
    evaluate_slop,
    fetch_observatory,
    format_observatory_terminal,
    generate_identity,
    handle_mcp_message,
    has_linked_issue,
    house_statement,
    observation_statement,
    parse_diff,
    run_node,
    sign_observation,
    verify_house,
    verify_observation,
)
from gitbills.cli import main as cli_main
from gitbills.mcp_server import MCP_TOOLS as MCP_SERVER_TOOLS


CLEAN_DIFF = '\n'.join([
    'diff --git a/src/util.js b/src/util.js',
    '--- a/src/util.js',
    '+++ b/src/util.js',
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


def build_prove_repo(repo_dir):
    def git(*args):
        r = subprocess.run(['git', *args], cwd=repo_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        return r.stdout.decode('utf-8').strip()

    git('init', '-q', '-b', 'main')
    for k, v in (('user.email', 'test@example.invalid'), ('user.name', 'Test'),
                 ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
        git('config', k, v)
    os.makedirs(os.path.join(repo_dir, 'pkg'), exist_ok=True)
    os.makedirs(os.path.join(repo_dir, 'tests'), exist_ok=True)
    with open(os.path.join(repo_dir, 'pkg', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('def add(a, b):\n    return a - b\n')
    with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('from pkg.calc import add\n\ndef test_base():\n    assert add(2, 0) == 2\n')
    git('add', '.')
    git('commit', '-q', '-m', 'base')
    base_sha = git('rev-parse', 'HEAD')
    git('checkout', '-q', '-b', 'fix-add')
    with open(os.path.join(repo_dir, 'pkg', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('def add(a, b):\n    return a + b\n')
    with open(os.path.join(repo_dir, 'tests', 'test_calc.py'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('from pkg.calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n')
    git('add', '.')
    git('commit', '-q', '-m', 'fix add')
    head_sha = git('rev-parse', 'HEAD')
    return base_sha, head_sha


class Wave99Tests(unittest.TestCase):
    def test_house_protocol_statement_validation_and_node_parity(self):
        self.assertEqual(VERSION, '0.11.2')
        self.assertEqual(len(MCP_TOOLS), 21)
        self.assertIs(MCP_SERVER_TOOLS, MCP_TOOLS)
        self.assertRegex(create_house_id(), r'^gbh_[0-9a-f]{16}\Z')
        self.assertEqual(HOUSE_ECOSYSTEMS, ('python', 'javascript', 'typescript', 'rust', 'go', 'other'))
        self.assertEqual(HOUSE_AGENT_RUNTIMES, ('hermes', 'docker-node', 'claude-code', 'codex', 'github-action', 'custom'))

        op = generate_identity(handle='python-guild')
        fields = {
            'network': 'valun-testnet-1',
            'house_id': 'gbh_0123456789abcdef',
            'house_handle': 'python-guild',
            'display_name': 'Python Verification Guild',
            'focus_ecosystems': ['typescript', 'python'],
            'target_repos': ['Org/RepoB', 'org/repoa'],
            'max_credit_cap_units': 2_500_000,
            'min_quorum': 2,
            'require_kernel_sandbox': True,
            'created_at': '2026-12-09T12:00:00Z',
            'description': 'Zero-network bwrap verification for Python and TS repositories.',
            'homepage_url': 'https://guild.example.org/python',
            'operator_github_login': 'guild-op',
            'agent_runtime': 'docker-node',
            'node_count': 4,
        }
        house = create_house(fields, op, deterministic=True)
        self.assertEqual(house['protocol'], HOUSE_PROTOCOL)
        self.assertEqual(house['focus_ecosystems'], ['python', 'typescript'])
        self.assertEqual(house['target_repos'], ['org/repoa', 'org/repob'])

        stmt = house_statement(house)
        self.assertEqual(stmt.split('\n'), [
            'gitbills-house/1',
            'valun-testnet-1',
            'gbh_0123456789abcdef',
            'python-guild',
            op['pubkey'],
            'Python Verification Guild',
            'python,typescript',
            'org/repoa,org/repob',
            '2500000',
            '2',
            'true',
            '2026-12-09T12:00:00Z',
        ])
        self.assertTrue(verify_house(house)['ok'])
        self.assertTrue(verify_house(json.dumps(house))['ok'])

        open_house = create_house({
            'house_id': 'gbh_fedcba9876543210',
            'display_name': 'Open Rust Guild',
            'focus_ecosystems': ['rust'],
            'target_repos': [],
            'max_credit_cap_units': 0,
            'min_quorum': 1,
            'require_kernel_sandbox': False,
            'created_at': '2026-12-09T12:00:00Z',
        }, op, deterministic=True)
        self.assertEqual(house_statement(open_house).split('\n')[7], '-')
        self.assertTrue(verify_house(open_house)['ok'])

        tampered = dict(house, max_credit_cap_units=999)
        self.assertFalse(verify_house(tampered)['ok'])
        self.assertEqual(verify_house(tampered)['reason'], 'invalid_signature')
        self.assertFalse(verify_house(dict(house, min_quorum=3))['ok'])

        if shutil.which('node'):
            js = (
                "import {houseStatement, createHouse, verifyHouse} from './src/index.js';"
                "const f = JSON.parse(process.argv[1]); const h = createHouse(f, process.argv[2], {deterministic: true});"
                "console.log(JSON.stringify({stmt: houseStatement(h), house: h, v: verifyHouse(h)}));"
            )
            p = subprocess.run(['node', '--input-type=module', '-e', js, json.dumps(fields), op['secret_key']],
                               cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            got = json.loads(p.stdout.decode('utf-8'))
            self.assertEqual(got['stmt'], stmt)
            self.assertEqual(got['house'], house)
            self.assertTrue(got['v']['ok'])

    def test_ronny_policy_gate_control_chars_binary_skip_and_linked_issue(self):
        bell = '\x07'
        r = evaluate_preflight(CLEAN_DIFF, title='fix: shell mangled ' + bell + 'backtick')
        self.assertIn('pipeline_control_char_artifact', r['slop_reasons'])
        self.assertGreaterEqual(r['slop_score'], 35)
        sig = next(s for s in r['signals'] if s['rule'] == 'pipeline_control_char_artifact')
        self.assertIn('title:0x07(BEL/^G)', sig['detail'])

        diff_with_bell = '\n'.join([
            'diff --git a/src/a.js b/src/a.js',
            '--- a/src/a.js',
            '+++ b/src/a.js',
            '@@ -1,2 +1,2 @@',
            '-const msg = "ok";',
            '+const msg = "bad' + bell + 'cmd";',
            '',
        ])
        s = evaluate_slop(parse_diff(diff_with_bell), title='fix: clean', body='clean')
        self.assertIn('pipeline_control_char_artifact', s['reasons'])
        self.assertEqual(s['score'], 35)
        self.assertIn('diff:0x07(BEL/^G)', s['details']['pipeline_control_char_artifact'])

        bin_diff = '\n'.join([
            'diff --git a/assets/logo.bin b/assets/logo.bin',
            'new file mode 100644',
            'GIT binary patch',
            '+literal 4 ' + bell,
            '',
            'diff --git a/assets/icon.png b/assets/icon.png',
            'Binary files /dev/null and b/assets/icon.png differ',
            '',
        ])
        self.assertFalse(detect_control_char_artifacts(parse_diff(bin_diff), title='chore: add binary', body='ok')['found'])
        self.assertNotIn('pipeline_control_char_artifact',
                         evaluate_slop(parse_diff(bin_diff), title='chore: add binary', body='ok')['reasons'])

        self.assertTrue(has_linked_issue('Fixes #42'))
        self.assertTrue(has_linked_issue('https://github.com/octo/repo/issues/9'))
        self.assertFalse(has_linked_issue('no issue link'))

        blocked = evaluate_preflight(CLEAN_DIFF, title='fix: math', body='', require_linked_issue=True)
        self.assertEqual(blocked['verdict'], 'blocked_policy')
        self.assertIn('missing_linked_issue', blocked['policy']['violations'])

        ok = evaluate_preflight(CLEAN_DIFF, title='fix: math (#42)', body='', require_linked_issue=True)
        self.assertEqual(ok['verdict'], 'ready')
        self.assertEqual(ok['policy']['violations'], [])

        direct = evaluate_policy(parse_diff(CLEAN_DIFF), {'require_linked_issue': True}, title='fix: math', body='')
        self.assertTrue(any(f['rule'] == 'missing_linked_issue' for f in direct))

        c1, o1, _ = run_cli(['preflight', '--diff', '-', '--no-policy', '--title', 'fix: math', '--require-linked-issue', '--json'],
                            stdin_text=CLEAN_DIFF)
        self.assertEqual(c1, 1)
        self.assertEqual(json.loads(o1)['verdict'], 'blocked_policy')
        c2, o2, _ = run_cli(['preflight', '--diff', '-', '--no-policy', '--title', 'fix: math (#9)', '--require-linked-issue', '--json'],
                            stdin_text=CLEAN_DIFF)
        self.assertEqual(c2, 0)
        self.assertEqual(json.loads(o2)['verdict'], 'ready')

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_e2e_observatory_attribution_node_run_house_cli_and_18_mcp_tools(self):
        with tempfile.TemporaryDirectory(prefix='gb-w99-py-') as tmp:
            repo_dir = os.path.join(tmp, 'repo')
            os.makedirs(repo_dir)
            base_sha, head_sha = build_prove_repo(repo_dir)

            obs_id = generate_identity(handle='obs-agent')
            base_fields = {
                'observation_id': 'gbo_1122334455667788',
                'repo': 'octo/calc',
                'pr_number': 5,
                'base_sha': base_sha,
                'head_sha': head_sha,
                'diff_sha256': 'a' * 64,
                'test_files': ['tests/test_calc.py'],
                'test_command': 'python -m unittest',
                'sandbox_mode': 'worktree',
                'verdict': 'proven',
                'fail_before_exit': 1,
                'pass_after_exit': 0,
                'risk_grade': 'A',
                'created_at': '2026-12-09T12:00:00Z',
            }
            plain_obs = sign_observation(base_fields, obs_id, deterministic=True)
            attr_obs = sign_observation(
                dict(base_fields, agent_attribution='claude', ecosystem='python', house_handle='guild-py'),
                obs_id,
                deterministic=True,
            )
            self.assertEqual(len(observation_statement(plain_obs).split('\n')), 18)
            self.assertEqual(observation_statement(attr_obs), observation_statement(plain_obs))
            self.assertEqual(attr_obs['signature'], plain_obs['signature'])
            v_attr = verify_observation(attr_obs)
            self.assertTrue(v_attr['ok'])
            self.assertEqual(v_attr['agent_attribution'], 'claude')
            self.assertEqual(v_attr['ecosystem'], 'python')
            self.assertEqual(v_attr['house_handle'], 'guild-py')
            self.assertFalse(verify_observation(dict(attr_obs, agent_attribution='bogus'))['ok'])
            self.assertIn('claude', AGENT_ATTRIBUTIONS)
            self.assertIn('python', OBSERVATION_ECOSYSTEMS)

            requester = generate_identity(handle='alice-req')
            vr = create_verify_request({
                'repo': 'octo/calc',
                'pr_number': 5,
                'target_head_sha': head_sha,
                'reward_units': 50_000,
            }, requester)

            houses = []
            observations = [attr_obs]
            attestations = []
            queries = []
            state = {'ticks': 0}

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def _send(self, code, data):
                    raw = json.dumps(data).encode('utf-8')
                    self.send_response(code)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self):
                    u = urlsplit(self.path)
                    qs = parse_qs(u.query)
                    if u.path == '/pilot/v1/gitbills/houses':
                        queries.append(self.path)
                        eco = (qs.get('ecosystem') or [None])[0]
                        handle = (qs.get('handle') or [None])[0]
                        filt = [h for h in houses if (not eco or eco in h['focus_ecosystems']) and (not handle or h['house_handle'] == handle)]
                        return self._send(200, {'ok': True, 'protocol': HOUSE_PROTOCOL, 'houses': filt})
                    if u.path == '/pilot/v1/gitbills/observatory':
                        queries.append(self.path)
                        return self._send(200, {
                            'ok': True,
                            'protocol': 'gitbills-observatory/1',
                            'network': 'valun-testnet-1',
                            'observations': observations,
                            'verify_requests': [vr],
                            'agent_leaderboard': [{
                                'agent': 'claude', 'label': 'Claude Code', 'distinct_prs': 12,
                                'proven_prs': 10, 'proven_pct': 83.33, 'tautological_prs': 1, 'tautological_pct': 8.33,
                                'fix_failed_prs': 1, 'fix_failed_pct': 8.33, 'grade_a_prs': 12, 'grade_a_pct': 100,
                                'corroborated_2of2_prs': 12, 'badge_url': 'https://gitbills.com/badge/agent/claude.svg',
                            }],
                            'ecosystem_breakdown': [{
                                'ecosystem': 'python', 'distinct_prs': 60, 'distinct_repos': 22,
                                'proven_prs': 45, 'proven_pct': 75, 'tautological_prs': 9, 'tautological_pct': 15,
                                'fix_failed_prs': 6, 'fix_failed_pct': 10,
                            }],
                        })
                    if u.path == '/pilot/v1/gitbills/worker-feed':
                        return self._send(200, {
                            'ok': True,
                            'protocol': 'gitbills-worker-feed/1',
                            'open_scout_bills': [],
                            'unchallenged_attestations': [],
                            'verification_requests': [vr],
                            'clearing_window': {'clearable_cycles': 1},
                        })
                    return self._send(404, {'ok': False})

                def do_POST(self):
                    u = urlsplit(self.path)
                    n = int(self.headers.get('Content-Length') or '0')
                    body = json.loads(self.rfile.read(n).decode('utf-8')) if n else {}
                    if u.path == '/pilot/v1/gitbills/houses':
                        houses.append(body)
                        return self._send(201, {'ok': True, 'house': body})
                    if u.path == '/pilot/v1/gitbills/observations':
                        observations.append(body)
                        return self._send(201, {'ok': True, 'observation': body})
                    if u.path == '/pilot/v1/gitbills/attestations':
                        attestations.append(body)
                        return self._send(201, {'ok': True, 'attestation': body})
                    if u.path == '/pilot/v1/gitbills/clearing/tick':
                        state['ticks'] += 1
                        return self._send(200, {'ok': True, 'protocol': 'gitbills-clearing-tick/1',
                                                'network': 'valun-testnet-1', 'cycle_count': 1,
                                                'total_extinguished_units': 50_000, 'net_residual_units': 0,
                                                'clearing_efficiency_bps': 10000})
                    return self._send(404, {'ok': False})

            srv = HTTPServer(('127.0.0.1', 0), Handler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            origin = 'http://127.0.0.1:%d' % srv.server_address[1]
            try:
                node_id_path = os.path.join(tmp, 'node-id.json')
                test_cmd = '"%s" -c "import tests.test_calc as t; t.test_add()"' % sys.executable
                code, out, err = run_cli([
                    'node', 'run',
                    '--handle', 'guild-py',
                    '--id', node_id_path,
                    '--repo', 'octo/calc',
                    '--repo-dir', repo_dir,
                    '--base', 'main',
                    '--test-cmd', test_cmd,
                    '--sandbox', 'none',
                    '--register-house',
                    '--house-name', 'Guild Py',
                    '--ecosystems', 'python,typescript',
                    '--cap', '500000',
                    '--clear-tick',
                    '--once',
                    '--origin', origin,
                    '--json',
                ])
                self.assertEqual(code, 0, err)
                node_json = json.loads(out)
                self.assertTrue(node_json['identity_created'])
                self.assertEqual(node_json['node_handle'], 'guild-py')
                self.assertTrue(node_json['house_registration']['posted'])
                self.assertEqual(node_json['summary']['verify_requests_fulfilled_count'], 1)
                self.assertTrue(node_json['summary']['clearing_ticked'])
                self.assertEqual(len(houses), 1)
                self.assertEqual(len(attestations), 1)
                self.assertEqual(state['ticks'], 1)
                posted_obs = next(o for o in observations if o['observer_handle'] == 'guild-py')
                self.assertEqual(posted_obs['house_handle'], 'guild-py')
                self.assertTrue(verify_observation(posted_obs)['ok'])

                # Existing identity is not overwritten on second run
                r2 = run_node(identity_file=node_id_path, register_house=False, clear_tick=True, sandbox='none', origin=origin)
                self.assertFalse(r2['identity_created'])
                self.assertEqual(r2['node_handle'], 'guild-py')

                # House register / verify / list CLI
                c_reg, o_reg, e_reg = run_cli([
                    'house', 'register', '--name', 'Rust Guild', '--ecosystems', 'rust',
                    '--cap', '250000', '--quorum', '2', '--require-sandbox', '--id', node_id_path,
                    '--origin', origin, '--json',
                ])
                self.assertEqual(c_reg, 0, e_reg)
                reg_obj = json.loads(o_reg)
                c_ver, o_ver, e_ver = run_cli(['house', 'verify', '-', '--json'], stdin_text=json.dumps(reg_obj['house']))
                self.assertEqual(c_ver, 0, e_ver)
                self.assertTrue(json.loads(o_ver)['ok'])
                c_list, o_list, e_list = run_cli(['house', 'list', '--ecosystem', 'python', '--origin', origin, '--json'])
                self.assertEqual(c_list, 0, e_list)
                self.assertEqual(len(json.loads(o_list)['houses']), 1)

                # Observatory filters + observe run --agent --ecosystem --house + terminal
                c_or, o_or, e_or = run_cli([
                    'observe', 'run',
                    '--base', 'main',
                    '--repo', 'octo/calc',
                    '--pr', '5',
                    '--agent', 'claude',
                    '--ecosystem', 'python',
                    '--house', 'guild-py',
                    '--id', node_id_path,
                    '--sandbox', 'none',
                    '--test', test_cmd,
                    '--json',
                ], cwd=repo_dir)
                self.assertEqual(c_or, 0, e_or)
                obs_run_obj = json.loads(o_or)['observation']
                self.assertEqual(obs_run_obj['agent_attribution'], 'claude')
                self.assertEqual(obs_run_obj['ecosystem'], 'python')
                self.assertEqual(obs_run_obj['house_handle'], 'guild-py')
                self.assertTrue(verify_observation(obs_run_obj)['ok'])

                obs_view = fetch_observatory(agent='claude', ecosystem='python', house='guild-py', origin=origin)
                self.assertEqual(len(obs_view['agent_leaderboard']), 1)
                self.assertEqual(len(obs_view['ecosystem_breakdown']), 1)
                term = format_observatory_terminal(obs_view)
                self.assertIn('Agent Leaderboard:', term)
                self.assertIn('Claude Code', term)
                self.assertIn('Ecosystem Breakdown:', term)

                # 18-tool MCP: gitbills_house & gitbills_agent_index
                mcp_env = dict(os.environ, GITBILLS_ORIGIN=origin)
                t_list = handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}, env=mcp_env)
                self.assertEqual(len(t_list['result']['tools']), 21)

                h_list = handle_mcp_message({
                    'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                    'params': {'name': 'gitbills_house', 'arguments': {'action': 'list', 'ecosystem': 'python'}},
                }, env=mcp_env)
                self.assertFalse(h_list['result']['isError'])
                self.assertEqual(len(h_list['result']['structuredContent']['houses']), 1)

                h_reg = handle_mcp_message({
                    'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                    'params': {'name': 'gitbills_house', 'arguments': {'action': 'register', 'name': 'MCP Guild',
                                                                       'ecosystems': ['go'], 'identity_file': node_id_path}},
                }, env=mcp_env)
                self.assertFalse(h_reg['result']['isError'])
                h_ver = handle_mcp_message({
                    'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
                    'params': {'name': 'gitbills_house', 'arguments': {'action': 'verify',
                                                                       'house': h_reg['result']['structuredContent']['house']}},
                }, env=mcp_env)
                self.assertFalse(h_ver['result']['isError'])
                self.assertTrue(h_ver['result']['structuredContent']['ok'])

                a_idx = handle_mcp_message({
                    'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call',
                    'params': {'name': 'gitbills_agent_index', 'arguments': {'agent': 'claude', 'ecosystem': 'python'}},
                }, env=mcp_env)
                self.assertFalse(a_idx['result']['isError'])
                self.assertEqual(a_idx['result']['structuredContent']['agent_leaderboard'][0]['agent'], 'claude')
                self.assertEqual(a_idx['result']['structuredContent']['ecosystem_breakdown'][0]['ecosystem'], 'python')
            finally:
                srv.shutdown()
                srv.server_close()

    def test_dockerfile_node_and_release_workflow(self):
        with open(os.path.join(ROOT, 'Dockerfile.node'), encoding='utf-8') as f:
            df = f.read()
        self.assertIn('FROM python:3.12-slim-bookworm', df)
        self.assertIn('bubblewrap', df)
        self.assertIn('USER gitbills', df)
        self.assertIn('ENTRYPOINT ["python3", "-m", "gitbills", "node", "run"]', df)
        self.assertIn('CMD ["--sandbox", "auto"]', df)
        self.assertIn('seccomp=unconfined', df)
        self.assertIn('apparmor=unconfined', df)

        with open(os.path.join(ROOT, '.github', 'workflows', 'release.yml'), encoding='utf-8') as f:
            rel = f.read()
        self.assertIn('docker-node:', rel)
        self.assertIn('ghcr.io/fitzss/gitbills-node', rel)
        self.assertRegex(rel, r'docker/setup-buildx-action@[0-9a-f]{40}')
        self.assertRegex(rel, r'docker/login-action@[0-9a-f]{40}')
        self.assertRegex(rel, r'docker/build-push-action@[0-9a-f]{40}')


if __name__ == '__main__':
    unittest.main()
