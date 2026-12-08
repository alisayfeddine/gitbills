"""Repository-wide guarantees: zero forbidden jargon in every file, plain ASCII, matching versions, one skill."""
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vectors import ROOT
from gitbills import NPX_COMMAND, VERSION, normalize_receipt, normalize_standing, normalize_triage, standing_tier
from gitbills.remote import breaker_health, normalize_server_policy, request_json
from gitbills.text import GitBillsError

SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.pytest_cache', 'dist', 'build', 'out'}


def all_files():
    out = []
    stack = [ROOT]
    while stack:
        d = stack.pop()
        for p in sorted(d.iterdir()):
            if p.is_dir():
                if p.name not in SKIP_DIRS and not p.name.endswith('.egg-info'):
                    stack.append(p)
            elif p.name != '.git':  # a git worktree's .git is a file
                out.append(p)
    return out


FILES = all_files()
# The words are assembled from pieces so that this file does not match itself.
FORBIDDEN = re.compile('|'.join(['er' + 'go', 'nano' + 'erg', 'te' + 'rg', 'zc' + 'ash', 'av' + r'l\.js', '@fitz' + r'doud\/va' + 'lun']), re.I)
JARGON = re.compile('|'.join(['va' + 'lun', 'bit' + 'coin', 'block' + 'chain', 'wal' + 'let', r'\bto' + r'kens\b']), re.I)
# The one binary exception: the browser extension's three icons (test/extension.test.js decodes each one and checks
# every pixel against extension/build.js, which draws them).
BINARY_FILES = {'extension/icon16.png', 'extension/icon48.png', 'extension/icon128.png'}
PNG_SIGNATURE = bytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])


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
        bad = [rel(p) for p in FILES if rel(p) not in BINARY_FILES and re.search(rb'[^\x09\x0a\x0d\x20-\x7e]', p.read_bytes())]
        self.assertEqual(bad, [])
        for name in sorted(BINARY_FILES):
            self.assertEqual((ROOT / name).read_bytes()[:8], PNG_SIGNATURE, name)

    def test_versions_and_zero_dependencies(self):
        pkg = json.loads((ROOT / 'package.json').read_text(encoding='utf-8'))
        self.assertEqual(pkg['name'], 'gitbills')
        self.assertEqual(pkg['version'], VERSION)
        self.assertEqual(pkg['dependencies'], {})
        py = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        self.assertRegex(py, r'(?m)^version = "%s"$' % re.escape(VERSION))
        self.assertRegex(py, r'(?m)^dependencies = \[\]$')
        self.assertIn("export const VERSION = '%s';" % VERSION, (ROOT / 'src' / 'version.js').read_text(encoding='utf-8'))
        self.assertEqual(NPX_COMMAND, 'npx --yes github:fitzss/gitbills#v%s' % VERSION)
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
        if self.path == '/drip':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            import time
            try:
                for _ in range(40):
                    self.wfile.write(b' ')
                    self.wfile.flush()
                    time.sleep(0.25)
            except OSError:
                pass
            return
        if self.path == '/deep':
            body = b'[' * 200_000
        else:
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
        self.assertEqual(breaker_health(5, 1), {'status': 'clear', 'adverse_pct': 20})
        self.assertEqual(breaker_health(9, 2), {'status': 'tripped', 'adverse_pct': 22.2})
        self.assertEqual(breaker_health(2, 2), {'status': 'warming_up', 'adverse_pct': 100})
        self.assertEqual(breaker_health(4537, 1000), {'status': 'tripped', 'adverse_pct': 22})
        s = normalize_standing({'protocol': 'gitbills-standing/1', 'circuit_breaker': {'tripped': True},
                                'stats': {'scouted_merged_prs': 30, 'scouted_rejected_prs': 10, 'adverse_rate': 0.25}}, 'x', 'https://gitbills.com')
        self.assertEqual(s['circuit_breaker'], {'server': 'tripped', 'local': 'tripped', 'adverse_rate': 0.25, 'adverse_pct': 25,
                                                'threshold_pct': 22, 'min_judged': 3})

    def test_standing_tiers_match_node(self):
        # [merged, closed unmerged, opened in 7 days, tier, merge rate, burst warning]: test/remote.test.js holds the same table.
        tiers = [(0, 0, 0, 'newcomer', None, False), (1, 0, 0, 'emerging_contributor', 1, False), (5, 2, 0, 'proven_contributor', 0.7143, False),
                 (5, 3, 0, 'emerging_contributor', 0.625, False), (7, 3, 0, 'proven_contributor', 0.7, False), (4, 0, 0, 'emerging_contributor', 1, False),
                 (0, 5, 0, 'high_volume_low_merge', 0, False), (0, 4, 0, 'newcomer', 0, False), (0, 0, 15, 'high_volume_low_merge', None, True),
                 (0, 0, 14, 'newcomer', None, False), (1, 9, 20, 'high_volume_low_merge', 0.1, True), (10, 0, 20, 'proven_contributor', 1, False),
                 (1, 3, 15, 'emerging_contributor', 0.25, False), (1, 4, 15, 'high_volume_low_merge', 0.2, True),
                 (1, 31, 0, 'high_volume_low_merge', 0.0313, False), (1, 2, 0, 'emerging_contributor', 0.3333, False),
                 (2, 1, 0, 'emerging_contributor', 0.6667, False), (1, 15, 0, 'high_volume_low_merge', 0.0625, False)]
        for m, c, w, tier, rate, burst in tiers:
            got = standing_tier(m, c, w)
            self.assertEqual(got, {'tier': tier, 'external_merge_rate': rate, 'burst_warning': burst}, (m, c, w))
            self.assertEqual(json.dumps(got['external_merge_rate']), json.dumps(rate), 'printed as JavaScript prints it (1, not 1.0)')

    def test_a_trailing_newline_never_passes_a_check(self):
        sha = 'a' * 40
        nl = chr(10)
        r = normalize_receipt({'verdict': 'ready' + nl, 'head_sha': sha + nl, 'state': 'open', 'author': 'alice' + nl,
                               'security': {'risk_grade': 'A' + nl}, 'og_png_url': 'https://gitbills.com/x.png' + nl},
                              'o/r', 1, 'https://gitbills.com')
        self.assertEqual((r['verdict'], r['head_sha'], r['author'], r['risk_grade'], r['badge_png_url']), ('unknown', None, None, '?', None))
        og_img = normalize_receipt({'verdict': 'ready_for_review', 'og_image_url': 'https://gitbills.com/og/pr/o/r/1.png'},
                                   'o/r', 1, 'https://gitbills.com')
        self.assertEqual(og_img['badge_png_url'], 'https://gitbills.com/og/pr/o/r/1.png')
        self.assertIsNone(normalize_receipt({'verdict': 'ready_for_review', 'og_image_url': 'https://evil.example/og.png'},
                                            'o/r', 1, 'https://gitbills.com')['badge_png_url'])
        self.assertIsNone(normalize_server_policy({'protocol': 'gitbills-agents-policy/1' + nl, 'policy': {'rules': {}}}, 'u'))
        p = normalize_server_policy({'protocol': 'gitbills-agents-policy/1',
                                     'policy': {'rules': {'agents': 'welcome' + nl}, 'source': 'default' + nl}}, 'u')
        self.assertEqual((p['rules'], p['source']), ({}, 'unknown'))

    def test_deep_json_is_not_json_and_never_a_traceback(self):
        self.assertIsNone(request_json(self.base + '/deep')['json'])

    def test_one_deadline_for_the_whole_request(self):
        import time
        started = time.monotonic()
        with self.assertRaises(GitBillsError) as e:
            request_json(self.base + '/drip', timeout_s=1)
        self.assertEqual(e.exception.code, 'timeout')
        self.assertLess(time.monotonic() - started, 3, 'a server that drips a byte at a time is cut at the deadline')


if __name__ == '__main__':
    unittest.main()
