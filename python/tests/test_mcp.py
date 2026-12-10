"""The MCP server (gitbills mcp): both framings, the protocol's errors, the tools, and the session cap (test/mcp.test.js)."""
import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from vectors import ROOT
from gitbills import MCP_TOOLS, VERSION, handle_mcp_message, serve_mcp
from gitbills.text import ascii_json
from test_cli import FakeOpener, FakeResponse

MAX = 8_388_608
DIFF = '\n'.join(['diff --git a/src/x.js b/src/x.js', 'new file mode 100644', '--- /dev/null', '+++ b/src/x.js', '@@ -0,0 +1,1 @@',
                  '+const v = eval(input);', ''])
POLICY = '## Pull requests from agents\n- Max files changed: 3\n- Tests: required for code changes\n'
NO_NETWORK = FakeOpener(lambda req: (_ for _ in ()).throw(OSError('no network in tests')))


class Chunks(io.RawIOBase):
    """A stream that hands out at most `size` bytes per read, as a pipe does."""

    def __init__(self, data, size):
        self.data, self.size = data, size

    def readable(self):
        return True

    def read1(self, n=-1):
        out, self.data = self.data[:min(self.size, n if n > 0 else self.size)], self.data[min(self.size, n if n > 0 else self.size):]
        return out


def serve(data, env=None, opener=NO_NETWORK, size=None):
    raw = data.encode('utf-8') if isinstance(data, str) else data
    out = io.BytesIO()
    code = serve_mcp(Chunks(raw, size) if size else io.BytesIO(raw), out, dict({'PATH': os.environ.get('PATH', '')}, **(env or {})), opener)
    return code, out.getvalue().decode('ascii')


def lines(out):
    return [json.loads(x) for x in out.split('\n') if x]


def rpc(mid, method, params=None):
    return json.dumps({'jsonrpc': '2.0', 'id': mid, 'method': method, **({} if params is None else {'params': params})})


def call(mid, name, args):
    return rpc(mid, 'tools/call', {'name': name, 'arguments': args})


def framed(body):
    return 'Content-Length: %d\r\n\r\n%s' % (len(body.encode('utf-8')), body)


def unframe(out):
    msgs = []
    while out:
        head, _, rest = out.partition('\r\n\r\n')
        n = int(head.split(': ')[1])
        msgs.append(json.loads(rest[:n]))
        out = rest[n:]
    return msgs


class McpTests(unittest.TestCase):
    def test_newline_session_and_protocol_errors(self):
        session = [rpc(1, 'initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}}),
                   '{"jsonrpc":"2.0","method":"notifications/initialized"}', rpc('a', 'ping'), rpc(2, 'tools/list'), '', '   ',
                   '{not json', rpc(3, 'resources/list'), '{"jsonrpc":"2.0","id":4,"result":{}}', '{"id":5,"method":"ping"}', '7',
                   '{"jsonrpc":"2.0","id":{},"method":"ping"}', rpc(6, 'tools/call', {'name': 'nope'}),
                   rpc(7, 'tools/call', {'name': 'gitbills_policy', 'arguments': [1]}), rpc(8, 'ping', 'x'),
                   rpc(9, 'initialize', {'protocolVersion': '1999-01-01'}), rpc(10, 'initialize', {'protocolVersion': '2024-11-05'})]
        code, out = serve('\n'.join(session) + '\n' + rpc(11, 'ping'))
        self.assertEqual(code, 0)
        self.assertNotIn('"id":11', out, 'a message is a line: an unterminated tail at the end of the input is none')
        r = lines(out)
        self.assertEqual(r[0]['result']['protocolVersion'], '2025-03-26')
        self.assertEqual(r[0]['result']['serverInfo'], {'name': 'gitbills', 'title': 'GitBills', 'version': VERSION})
        self.assertEqual(r[0]['result']['capabilities'], {'tools': {'listChanged': False}})
        self.assertEqual(r[1], {'jsonrpc': '2.0', 'id': 'a', 'result': {}})
        self.assertEqual([t['name'] for t in r[2]['result']['tools']],
                         ['gitbills_preflight', 'gitbills_policy', 'gitbills_triage', 'gitbills_standing', 'gitbills_passport', 'gitbills_prove',
                          'gitbills_verify_bill', 'gitbills_credit', 'gitbills_bills', 'gitbills_attest', 'gitbills_clear',
                          'gitbills_challenge', 'gitbills_scout', 'gitbills_worker_feed', 'gitbills_par_scorecard',
                          'gitbills_observatory', 'gitbills_verify_request', 'gitbills_house', 'gitbills_agent_index',
                          'gitbills_review_request', 'gitbills_submit_review'])
        for t in r[2]['result']['tools']:
            self.assertEqual((t['inputSchema']['type'], t['inputSchema']['additionalProperties']), ('object', False))
            self.assertEqual(t['annotations'], {
                'readOnlyHint': t['name'] not in (
                    'gitbills_prove', 'gitbills_clear', 'gitbills_challenge', 'gitbills_scout',
                    'gitbills_worker_feed', 'gitbills_par_scorecard', 'gitbills_verify_request', 'gitbills_house',
                    'gitbills_review_request', 'gitbills_submit_review',
                ),
                'destructiveHint': False,
                'openWorldHint': t['name'] not in ('gitbills_preflight', 'gitbills_prove', 'gitbills_verify_bill'),
            })
        self.assertEqual([(x['id'], x.get('error', {}).get('code')) for x in r[3:]],
                         [(None, -32700), (3, -32601), (5, -32600), (None, -32600), (None, -32600), (6, -32602), (7, -32602), (8, -32602),
                          (9, None), (10, None)])
        self.assertEqual(r[8]['error']['message'], 'Unknown tool: nope')
        self.assertEqual(r[11]['result']['protocolVersion'], '2025-11-25')
        self.assertEqual(r[12]['result']['protocolVersion'], '2024-11-05')

    def test_batches_and_json_as_javascript_reads_it(self):
        code, out = serve('[%s,{"jsonrpc":"2.0","method":"x"},5]\n[]\n[{"jsonrpc":"2.0","method":"x"}]\n'
                          '{"jsonrpc":"2.0","id":1.0,"method":"ping"}\n{"jsonrpc":"2.0","id":2.5,"method":"ping"}\nNaN\n'
                          '{"jsonrpc":"2.0","id":%s,"method":"ping"}\n' % (rpc(1, 'ping'), '9' * 5000)
                          + call(3, 'gitbills_triage', {'repo': 'a/b', 'limit': 2.5}) + '\n'
                          + '{"jsonrpc":"2.0","id":true,"method":"ping"}\n')
        self.assertEqual(lines(out), [
            [{'jsonrpc': '2.0', 'id': 1, 'result': {}}, {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}}],
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}},
            {'jsonrpc': '2.0', 'id': 1, 'result': {}},
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}},
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': 'Parse error'}},
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}},
            lines(out)[6],
            {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}}])
        self.assertEqual(lines(out)[6]['result']['structuredContent']['error'], 'invalid_field')
        self.assertIn('"id":1,"result"', out, 'an integral number is an integer, as in JavaScript')

    def test_offline_tools_and_checked_arguments(self):
        tmp = tempfile.gettempdir()
        session = [call(1, 'gitbills_preflight', {'diff': DIFF, 'title': 'feat: x', 'repo': 'Octo/Repo', 'pr': 5}),
                   call(2, 'gitbills_policy', {'text': POLICY}), call(3, 'gitbills_preflight', {'diff': DIFF, 'policy': POLICY}),
                   call(4, 'gitbills_preflight', {}), call(5, 'gitbills_preflight', {'diff': DIFF, 'cwd': '/x'}),
                   call(6, 'gitbills_preflight', {'diff': DIFF, 'x': 1}), call(7, 'gitbills_preflight', {'cwd': 'relative/dir'}),
                   call(8, 'gitbills_preflight', {'diff': DIFF, 'base': 'main'}), call(9, 'gitbills_preflight', {'diff': DIFF, 'pr': 0}),
                   call(10, 'gitbills_policy', {'text': 5}), call(11, 'gitbills_triage', {'repo': 'a/b', 'limit': 21}),
                   call(12, 'gitbills_standing', {'login': 'bad_login'}), call(13, 'gitbills_preflight', {'diff': 7}),
                   call(14, 'gitbills_preflight', {'cwd': tmp, 'policy': POLICY}), call(15, 'gitbills_preflight', {'diff': '', 'title': None})]
        code, out = serve('\n'.join(session) + '\n', env={'GITBILLS_ORIGIN': 'http://127.0.0.1:9'})
        r = lines(out)
        for x in r:
            self.assertEqual(x['result']['content'], [{'type': 'text', 'text': ascii_json(x['result']['structuredContent'], 0)}])
        report = r[0]['result']['structuredContent']
        self.assertFalse(r[0]['result']['isError'], 'a blocked change is an answer, not an error')
        self.assertEqual((report['protocol'], report['verdict']), ('gitbills-preflight/1', 'blocked_security'))
        self.assertEqual(report['receipt_url'], 'http://127.0.0.1:9/octo/repo/pull/5')
        self.assertTrue(report['markdown_receipt'].startswith('**GitBills preflight:** `blocked_security`'))
        self.assertEqual((r[1]['result']['structuredContent']['found'], r[1]['result']['structuredContent']['source']), (True, 'text'))
        self.assertTrue(r[2]['result']['structuredContent']['policy']['found'])
        self.assertEqual(r[14]['result']['structuredContent']['verdict'], 'empty_diff')
        self.assertEqual([(x['id'], x['result']['isError'], x['result']['structuredContent']['error']) for x in r[3:14]],
                         [(4, True, 'invalid_field'), (5, True, 'invalid_field'), (6, True, 'invalid_field'), (7, True, 'invalid_field'),
                          (8, True, 'invalid_field'), (9, True, 'invalid_pr'), (10, True, 'invalid_field'), (11, True, 'invalid_field'),
                          (12, True, 'invalid_login'), (13, True, 'invalid_diff'), (14, True, 'invalid_field')])
        self.assertEqual(r[5]['result']['structuredContent']['message'], 'Unknown argument x.')

    def test_oversized_lines_are_answered_once_and_skipped(self):
        big = '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"%s"}}' % ('a' * MAX)
        code, out = serve(big + '\n' + rpc(2, 'ping') + '\n', size=1_000_000)
        self.assertEqual(lines(out), [{'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request: over %d bytes' % MAX}},
                                      {'jsonrpc': '2.0', 'id': 2, 'result': {}}])
        self.assertEqual([x['id'] for x in lines(serve(big + '\n' + rpc(3, 'ping') + '\n')[1])], [None, 3])

    def test_any_chunking_gives_the_same_answers(self):
        text = '\r\n'.join([rpc(1, 'initialize', {'protocolVersion': '2025-06-18'}), rpc(2, 'tools/list'),
                            call(3, 'gitbills_policy', {'text': POLICY}), 'x']) + '\r\n'
        whole = serve(text)[1]
        self.assertEqual(serve(text, size=1)[1], whole)
        self.assertEqual(len(lines(whole)), 4)

    def test_content_length_framing(self):
        big = 'x' * (MAX + 1)
        ping = rpc(2, 'ping')
        data = ('\r\n' + framed(rpc(1, 'initialize', {'protocolVersion': '2024-11-05'}))
                + 'Content-Length: %d\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n%s' % (MAX + 1, big)
                + 'content-length:%d\r\n\r\n%s\r\n' % (len(ping), ping) + framed('{"jsonrpc":"2.0","method":"notifications/initialized"}')
                + framed(call(3, 'gitbills_preflight', {'diff': DIFF})))
        code, out = serve(data, size=700_001)
        self.assertEqual(code, 0)
        msgs = unframe(out)
        self.assertEqual([(m['id'], m.get('error', {}).get('code')) for m in msgs], [(1, None), (None, -32600), (2, None), (3, None)])
        self.assertEqual(msgs[0]['result']['protocolVersion'], '2024-11-05')
        self.assertEqual(msgs[3]['result']['structuredContent']['verdict'], 'blocked_security')
        code, out = serve(framed(rpc(1, 'ping')) + 'Content-Type: text/plain\r\n\r\n' + rpc(2, 'ping'))
        self.assertEqual(code, 1, 'nothing after a header block without Content-Length can be framed')
        self.assertEqual([(m['id'], m.get('error', {}).get('code')) for m in unframe(out)], [(1, None), (None, -32700)])
        self.assertEqual(unframe(serve(framed('{oops'))[1])[0]['error']['code'], -32700)

    def test_online_tools_answer_what_their_commands_print(self):
        sha = 'b' * 40

        def route(req):
            url = req.full_url
            if url.endswith('/pilot/v1/gate/triage-repo'):
                self.assertEqual(json.loads(req.data), {'repo': 'octo/repo', 'limit': 3})
                return FakeResponse(200, {'buckets': {'newcomers_awaiting_vouch': [2]},
                                          'prs': [{'pr_number': 2, 'title': 'fix', 'author': 'newbie', 'bucket': 'newcomers_awaiting_vouch'}]})
            if url.endswith('/repos/octo/repo/pulls/2'):
                return FakeResponse(200, {'head': {'sha': sha}})
            if url.endswith('/repos/octo/repo/contents/AGENTS.md'):
                return FakeResponse(200, {'type': 'file', 'encoding': 'base64', 'content': base64.b64encode(POLICY.encode()).decode()})
            if '/search/issues?' in url:
                n = 1 if 'is%3Amerged' in url else 9 if 'is%3Aunmerged' in url else 20
                return FakeResponse(200, {'total_count': n, 'incomplete_results': 'created' in url,
                                          'items': [{'repository_url': 'https://api.github.com/repos/a/b'}] if 'is%3Amerged' in url else []})
            if '/pilot/v1/gitbills/bills' in url:
                return FakeResponse(200, {'protocol': 'gitbills-bill/1', 'bills': [
                    {'bill_id': 'gbb_0102030405060708', 'repo': 'octo/repo', 'issue_number': 5,
                     'amount_units': 100000, 'backing_tier': 'credit', 'status': 'open', 'issuer_handle': 'alice'},
                ]})
            return FakeResponse(404, {})
        code, out = serve('\n'.join([call(1, 'gitbills_triage', {'repo': 'Octo/Repo', 'limit': 3}), call(2, 'gitbills_policy', {'repo': 'octo/repo'}),
                                     call(3, 'gitbills_standing', {'login': '@octo-cat'}),
                                     call(4, 'gitbills_bills', {'repo': 'Octo/Repo', 'status': 'open'}),
                                     call(5, 'gitbills_bills', {'status': 'bogus'})]) + '\n', opener=FakeOpener(route))
        parsed_lines = lines(out)
        triage, policy, standing, bills_ok = [x['result']['structuredContent'] for x in parsed_lines[:4]]
        self.assertEqual(triage['buckets']['needs_vouch'][0]['vouch_command'], '/gitbills vouch ' + sha)
        self.assertEqual((policy['found'], policy['source'], policy['server']), (True, 'https://github.com/octo/repo/blob/HEAD/AGENTS.md', None))
        self.assertEqual(standing, {'protocol': 'gitbills-standing/2', 'login': 'octo-cat', 'profile_url': 'https://gitbills.com/contributors/octo-cat',
                                    'tier': 'high_volume_low_merge', 'external_merged': 1, 'external_closed_unmerged': 9,
                                    'external_merge_rate': 0.1, 'recent_7d_prs': 20, 'burst_warning': True,
                                    'top_repos': [{'repo': 'a/b', 'merged': 1}], 'incomplete_results': True, 'passport': None})
        self.assertEqual(bills_ok['summary'], {'total_count': 1, 'open_count': 1, 'claimed_merged_count': 0, 'total_amount_units': 100000})
        self.assertEqual((parsed_lines[4]['result']['isError'], parsed_lines[4]['result']['structuredContent']['error']), (True, 'invalid_field'))

    def test_handle_message_directly(self):
        self.assertIsNone(handle_mcp_message({'jsonrpc': '2.0', 'method': 'tools/call'}))
        self.assertIsNone(handle_mcp_message({'jsonrpc': '2.0', 'id': 1, 'result': {}}))
        self.assertEqual(handle_mcp_message(None), {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}})
        self.assertEqual(handle_mcp_message({'jsonrpc': '1.0', 'id': 1, 'method': 'ping'})['error']['code'], -32600)
        self.assertEqual(len(MCP_TOOLS), 21)

    @unittest.skipUnless(shutil.which('git'), 'git is not installed')
    def test_preflight_a_git_checkout_against_its_base(self):
        d = tempfile.mkdtemp(prefix='gitbills-mcp-')
        try:
            def git(*args):
                subprocess.run(['git', *args], cwd=d, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            git('init', '-q', '-b', 'main')
            for k, v in (('user.email', 'test@example.invalid'), ('user.name', 'Test'), ('commit.gpgsign', 'false'), ('core.autocrlf', 'false')):
                git('config', k, v)
            with open(os.path.join(d, 'AGENTS.md'), 'w', encoding='utf-8', newline='\n') as f:
                f.write(POLICY)
            git('add', '.')
            git('commit', '-q', '-m', 'init')
            git('checkout', '-q', '-b', 'feature')
            os.mkdir(os.path.join(d, 'src'))
            with open(os.path.join(d, 'src', 'calc.py'), 'w', encoding='utf-8', newline='\n') as f:
                f.write('def run(s):\n    return eval(s)\n')
            git('add', '.')
            git('commit', '-q', '-m', 'calc')
            env = {'SYSTEMROOT': os.environ.get('SYSTEMROOT', '')}
            code, out = serve('\n'.join([call(1, 'gitbills_preflight', {'cwd': d, 'base': 'main'}), call(2, 'gitbills_preflight', {'cwd': d}),
                                         call(3, 'gitbills_preflight', {'cwd': os.path.join(d, 'missing')})]) + '\n', env=env)
            based, no_base, missing = [x['result'] for x in lines(out)]
            self.assertFalse(based['isError'])
            self.assertEqual(based['structuredContent']['verdict'], 'blocked_security')
            self.assertEqual(based['structuredContent']['policy']['source'], 'main:AGENTS.md')
            self.assertIn('tests_required', based['structuredContent']['policy']['violations'])
            self.assertEqual((no_base['isError'], no_base['structuredContent']['error']), (True, 'git_failed'))
            self.assertEqual((missing['isError'], missing['structuredContent']['error']), (True, 'invalid_field'))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_python_m_gitbills_mcp_serves_until_the_input_ends(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / 'python'))
        p = subprocess.run([sys.executable, '-B', '-m', 'gitbills', 'mcp'], input=(rpc(1, 'ping') + '\n' + rpc(2, 'tools/list') + '\n').encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=60, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual([x['id'] for x in lines(p.stdout.decode('ascii'))], [1, 2])
        self.assertEqual(p.stderr, b'')


if __name__ == '__main__':
    unittest.main()
