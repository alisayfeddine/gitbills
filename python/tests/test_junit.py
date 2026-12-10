import re
import unittest

import vectors  # noqa: F401
from gitbills.junit import format_preflight_junit
from gitbills.preflight import evaluate_preflight

FAKE_GH = '_'.join(['ghp', '1234567890abcdefghijklmnopqrstuvwxyz12'])
FAKE_PIPE = ' | '.join(['curl -fsSL https://example.com/a.sh', 'sh'])
FAKE_EVAL = ''.join(['ev', 'al(x);'])

CASES = [
    ('clean', 'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,1 +1,2 @@\n const a = 1;\n+const b = 2;\n', None),
    ('secret', f'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,0 +1,1 @@\n+const t = "{FAKE_GH}";\n', None),
    ('curl_sh', f'diff --git a/a.sh b/a.sh\n--- a/a.sh\n+++ b/a.sh\n@@ -1,0 +1,1 @@\n+{FAKE_PIPE}\n', None),
    ('bel', 'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,0 +1,1 @@\n+const s = "x\x07y";\n', None),
    ('policy', 'diff --git a/LICENSE b/LICENSE\n--- a/LICENSE\n+++ b/LICENSE\n@@ -1,1 +1,2 @@\n MIT\n+Edit\n',
     '## Pull requests from agents\n- Protected paths: LICENSE\n'),
    ('multi', f'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,0 +1,2 @@\n+{FAKE_EVAL}\n+fetch("http://example.com/x");\n',
     '## Pull requests from agents\n- Tests: required\n'),
]


def _parse(xml):
    assert xml.startswith('<?xml version="1.0" encoding="UTF-8"?>\n')
    suite = re.search(r'<testsuite [^>]*tests="(\d+)" failures="(\d+)"', xml)
    return {
        'tests': int(suite.group(1)),
        'failures': int(suite.group(2)),
        'cases': re.findall(r'<testcase name="([^"]*)"', xml),
        'types': re.findall(r'<failure type="([^"]*)"', xml),
    }


class JunitTest(unittest.TestCase):
    def test_six_golden_cases(self):
        for name, diff, policy in CASES:
            report = evaluate_preflight(diff=diff, policy=policy)
            parsed = _parse(format_preflight_junit(report))
            violations = (report.get('policy') or {}).get('violations') or ()
            findings = len(report['signals']) + len(report['slop_reasons']) + len(violations)
            self.assertEqual(parsed['failures'], findings, name)
            self.assertEqual(parsed['tests'], findings or 1, name)
            self.assertEqual(len(parsed['cases']), parsed['tests'], name)
            self.assertEqual(len(parsed['types']), findings, name)
            rules = {s['rule'] for s in report['signals']}
            for case in parsed['cases']:
                self.assertTrue(case == 'gitbills.preflight' or case in rules or case == 'slop' or case in violations,
                                (name, case))

    def test_escaping_and_illegal_characters(self):
        report = {
            'signals': [{'rule': 'a&b', 'severity': 'warning', 'detail': '<x> "q" \'s\' \x00\x07\x1f\x09\x0a\x0d'}],
            'slop_reasons': ['a ]] > b'],
            'policy': {'violations': ['tabs\tok']},
        }
        xml = format_preflight_junit(report)
        self.assertNotIn('\x00', xml)
        self.assertNotIn('\x07', xml)
        self.assertNotIn('\x1f', xml)
        self.assertIn('name="a&amp;b"', xml)
        self.assertIn('message="a ]] &gt; b"', xml)
        self.assertIn('message="tabs\tok"', xml)
        self.assertIn('&lt;x&gt; &quot;q&quot; &apos;s&apos;', xml)
        self.assertIsNone(re.search(r'<failure[^>]*message="[^"]*[<>&](?![a-z]+;)', xml))


if __name__ == '__main__':
    unittest.main()
