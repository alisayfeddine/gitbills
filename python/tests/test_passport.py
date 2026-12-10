import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gitbills.cli import main
from gitbills.mcp import MCP_TOOLS, serve_mcp
from gitbills.remote import PASSPORT_PROTOCOL, fetch_passport, format_passport_markdown, format_passport_terminal


class FakeResponse:
    def __init__(self, status, data):
        self.status = status
        self._body = json.dumps(data).encode('utf-8')

    def read(self, n=-1):
        if n is None or n < 0:
            b, self._body = self._body, b''
            return b
        b, self._body = self._body[:n], self._body[n:]
        return b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self, fn):
        self._fn = fn

    def open(self, req, timeout=8):
        return self._fn(req, timeout)


class TestPassport(unittest.TestCase):
    def test_mcp_tool_registered_readonly(self):
        tools = [t for t in MCP_TOOLS if t['name'] == 'gitbills_passport']
        self.assertEqual(len(tools), 1)
        self.assertTrue(tools[0]['annotations']['readOnlyHint'])
        self.assertEqual(tools[0]['inputSchema']['required'], ['login'])

    def test_cli_json_markdown_terminal(self):
        payload = {
            'protocol': 'gitbills-standing/1',
            'login': 'octocat',
            'known': True,
            'github_bound': True,
            'verified_proofs_count': 7,
            'stats': {'merged_prs': 4},
            'passport_badge_url': 'https://gitbills.com/badge/contributor/octocat.svg',
        }
        seen = []

        def handle(req, timeout=8):
            seen.append(req.full_url)
            return FakeResponse(200, payload)

        opener = FakeOpener(handle)
        for flags, check in [
            (['--json'], lambda s: json.loads(s)['protocol'] == PASSPORT_PROTOCOL and json.loads(s)['verified_proofs_count'] == 7),
            (['--markdown'], lambda s: '[![GitBills Credibility Passport](https://gitbills.com/badge/contributor/octocat.svg)](https://gitbills.com/octocat)' in s and 'GitHub bound (yes)' in s),
            ([], lambda s: 'GitBills passport: @octocat' in s and 'Verified proofs: 7' in s),
        ]:
            out, err = [], []
            code = main(['passport', 'octocat'] + flags, out=out.append, err=err.append, env={}, opener=opener)
            self.assertEqual(code, 0, err)
            self.assertTrue(check('\n'.join(out)), out)
        self.assertEqual(seen[0], 'https://gitbills.com/contributors/octocat?format=json')

    def test_invalid_logins_rejected_cli_and_mcp(self):
        def no_net(req, timeout=8):
            raise AssertionError('network should not be called')

        opener = FakeOpener(no_net)
        for bad in ['../etc/passwd', 'alice/bob', 'alice\nbob', 'alice\x00', '-leading', 'trailing-', '']:
            out, err = [], []
            code = main(['passport', bad], out=out.append, err=err.append, env={}, opener=opener)
            self.assertEqual(code, 2, f'Expected exit 2 for {bad!r}')
            self.assertEqual(out, [])
            self.assertTrue(len(err) > 0)

        inp = io.BytesIO((
            json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'gitbills_passport', 'arguments': {'login': '../evil'}}}) + '\n'
            + json.dumps({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'gitbills_passport', 'arguments': {'login': 'bad\nlogin'}}}) + '\n'
        ).encode('utf-8'))
        out = io.BytesIO()
        serve_mcp(inp=inp, out=out, env={}, opener=opener)
        lines = [json.loads(l) for l in out.getvalue().decode('utf-8').splitlines() if l.strip()]
        self.assertTrue(lines[0]['result']['isError'])
        self.assertTrue(lines[1]['result']['isError'])

    def test_fallback_badge_and_formatters(self):
        def handle(req, timeout=8):
            self.assertEqual(req.full_url, 'https://gitbills.com/contributors/octocat?format=json')
            return FakeResponse(200, {'known': False, 'github_bound': False, 'verified_proofs_count': 0})

        p = fetch_passport('@octocat', 'https://gitbills.com', opener=FakeOpener(handle))
        self.assertEqual(p['login'], 'octocat')
        self.assertEqual(p['passport_badge_url'], 'https://gitbills.com/badge/contributor/octocat.svg')
        self.assertIn('GitHub bound: no', format_passport_terminal(p))
        self.assertTrue(format_passport_markdown(p).startswith('[![GitBills Credibility Passport](https://gitbills.com/badge/contributor/octocat.svg)](https://gitbills.com/octocat)'))


if __name__ == '__main__':
    unittest.main()
