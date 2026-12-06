"""Repository-wide guarantees: zero forbidden jargon in every file, plain ASCII, matching versions, one skill."""
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vectors import ROOT
from gitbills import VERSION, normalize_triage
from gitbills.remote import breaker_health, request_json
from gitbills.text import GitBillsError

SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.pytest_cache', 'dist', 'build'}


def all_files():
    out = []
    stack = [ROOT]
    while stack:
        d = stack.pop()
        for p in sorted(d.iterdir()):
            if p.is_dir():
                if p.name not in SKIP_DIRS and not p.name.endswith('.egg-info'):
                    stack.append(p)
            else:
                out.append(p)
    return out


FILES = all_files()
# The words are assembled from pieces so that this file does not match itself.
FORBIDDEN = re.compile('|'.join(['er' + 'go', 'nano' + 'erg', 'te' + 'rg', 'zc' + 'ash', 'av' + r'l\.js', '@fitz' + r'doud\/va' + 'lun']), re.I)
JARGON = re.compile('|'.join(['va' + 'lun', 'bit' + 'coin', 'block' + 'chain', 'wal' + 'let', r'\bto' + r'kens\b']), re.I)


def rel(p):
    return p.relative_to(ROOT).as_posix()


class RepoTests(unittest.TestCase):
    def test_zero_forbidden_jargon_in_every_file(self):
        self.assertGreater(len(FILES), 40)
        hits = [rel(p) for p in FILES if FORBIDDEN.search(p.read_bytes().decode('latin-1'))]
        self.assertEqual(hits, [])

    def test_zero_product_jargon_from_elsewhere(self):
        self.assertEqual([rel(p) for p in FILES if JARGON.search(p.read_bytes().decode('latin-1'))], [])

    def test_every_file_is_plain_ascii(self):
        bad = [rel(p) for p in FILES if re.search(rb'[^\x09\x0a\x0d\x20-\x7e]', p.read_bytes())]
        self.assertEqual(bad, [])

    def test_versions_and_zero_dependencies(self):
        pkg = json.loads((ROOT / 'package.json').read_text(encoding='utf-8'))
        self.assertEqual(pkg['name'], 'gitbills')
        self.assertEqual(pkg['version'], VERSION)
        self.assertEqual(pkg['dependencies'], {})
        py = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertRegex(py, r'(?m)^version = "%s"$' % re.escape(VERSION))
        self.assertRegex(py, r'(?m)^dependencies = \[\]$')
        self.assertIn("export const VERSION = '%s';" % VERSION, (ROOT / 'src' / 'remote.js').read_text(encoding='utf-8'))
        feature = json.loads((ROOT / 'devcontainer-features/src/gitbills/devcontainer-feature.json').read_text(encoding='utf-8'))
        self.assertEqual(feature['version'], VERSION)

    def test_one_skill_in_two_places(self):
        a = (ROOT / 'SKILL.md').read_bytes()
        self.assertEqual(a, (ROOT / 'skills' / 'gitbills' / 'SKILL.md').read_bytes())
        head = a.decode('ascii').split('---\n')[1]
        self.assertIn('name: gitbills\n', head)
        self.assertIn('version: %s\n' % VERSION, head)
        self.assertIn('tags: [github, pull-requests, security, code-review, agents-md, standing]\n', head)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', 'https://evil.example/')
            self.end_headers()
            return
        body = b'x' * 5000 if self.path == '/big' else json.dumps({'ua': self.headers.get('User-Agent')}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class RemoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        cls.base = 'http://127.0.0.1:%d' % cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_requests_are_bounded_and_refuse_redirects(self):
        self.assertEqual(request_json(self.base + '/ok')['json']['ua'], 'gitbills-cli/%s' % VERSION)
        with self.assertRaises(GitBillsError) as e:
            request_json(self.base + '/redirect')
        self.assertEqual(e.exception.code, 'network_error')
        with self.assertRaises(GitBillsError) as e:
            request_json(self.base + '/big', max_bytes=1000)
        self.assertEqual(e.exception.code, 'response_too_large')

    def test_hostile_triage_and_the_breaker(self):
        t = normalize_triage({'buckets': {'__proto__': [1], 'ready_for_review': [3]},
                              'prs': [{'pr_number': 3, 'title': 'x' * 500, 'author': 'bad login!', 'bucket_reasons': ['ok_reason', 'Bad']}]},
                             'octo/repo', 'https://gitbills.com/octo/repo')
        row = t['buckets']['ready_for_review'][0]
        self.assertEqual(len(row['title']), 123)
        self.assertIsNone(row['author'])
        self.assertEqual(row['reasons'], ['ok_reason'])
        self.assertEqual(breaker_health(25, 5), {'status': 'healthy', 'fault_pct': 20})
        self.assertEqual(breaker_health(30, 7), {'status': 'tripped', 'fault_pct': 23.3})
        self.assertEqual(breaker_health(10, 5), {'status': 'warming_up', 'fault_pct': 50})


if __name__ == '__main__':
    unittest.main()
