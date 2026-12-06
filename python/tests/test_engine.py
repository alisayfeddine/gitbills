import time
import unittest

import vectors  # noqa: F401  (puts python/ on sys.path)
from gitbills import (POLICY_BLOCK, RULE_IDS, RULES, append_policy_block, clean_login, clean_repo, clean_sha,
                      evaluate_preflight, is_unsafe_path, lookup_vouched_td, looks_fake_secret, matches_protected,
                      parse_diff, parse_policy, parse_pr_ref, parse_vouch_comment, parse_vouched_td, scan_diff,
                      vouch_command)
from gitbills.diff import unquote_path
from gitbills.text import GitBillsError, display_text, js_len, js_slice

SHA = '0123456789abcdef0123456789abcdef01234567'


def file_diff(path, lines):
    return '\n'.join(['diff --git a/%s b/%s' % (path, path), 'new file mode 100644', '--- /dev/null', '+++ b/%s' % path,
                      '@@ -0,0 +1,%d @@' % len(lines)] + ['+' + line for line in lines]) + '\n'


def scan(path, lines):
    return scan_diff(parse_diff(file_diff(path, lines)))['signals']


class ScanTests(unittest.TestCase):
    def test_fourteen_rules_and_a_consistent_table(self):
        self.assertEqual(len(RULE_IDS), 14)
        self.assertEqual(len({r['variant'] for r in RULES}), len(RULES))
        for r in RULES:
            self.assertIn(r['rule'], RULE_IDS)
            self.assertIn(r['severity'], ('critical', 'high', 'medium', 'low', 'info'))

    def test_tag_characters_and_flags(self):
        tags = ''.join(chr(0xE0000 + ord(c)) for c in 'override')
        self.assertTrue(any(s['detail'] == 'hidden_unicode' for s in scan('src/a.js', ['// ok' + tags])))
        scotland = ''.join(chr(c) for c in (0x1F3F4, 0xE0067, 0xE0062, 0xE0073, 0xE0063, 0xE0074, 0xE007F))
        self.assertEqual(scan('src/a.js', ['const flag = "%s";' % scotland]), [])

    def test_long_lines_are_flagged_and_scanned_to_the_cap(self):
        s = scan('dist/app.js', ['eval(x); ' + 'a' * 9000])
        self.assertTrue(any(x['rule'] == 'line_too_long' for x in s))
        self.assertTrue(any(x['rule'] == 'dangerous_eval' for x in s))

    def test_linear_time_on_a_hostile_diff(self):
        lines = ['(' * 40 + 'curl ' + 'x' * 30 + ' SELECT ' + 'a ' * 10 for _ in range(6000)]
        started = time.perf_counter()
        scan_diff(parse_diff(file_diff('src/big.js', lines)))
        self.assertLess(time.perf_counter() - started, 15)

    def test_signals_never_echo_the_matched_text(self):
        key = ''.join(['gh', 'p_', 'Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8'])
        report = evaluate_preflight(file_diff('src/a.js', ['const t = "%s";' % key]))
        self.assertEqual(report['verdict'], 'blocked_security')
        self.assertNotIn(key[4:], repr(report))

    def test_fake_keys_and_unsafe_paths(self):
        self.assertTrue(looks_fake_secret('sk-ant-must-not-be-used'))
        self.assertFalse(looks_fake_secret(''.join(['gh', 'p_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'])))
        for p in ('/etc/passwd', '../x', 'C:/x', 'a\\b', '.git/config', 'x/.GIT/hooks', 'git~1/x', 'a//b'):
            self.assertTrue(is_unsafe_path(p), p)
        for p in ('src/a.js', 'docs/.gitkeep', 'a.git/x'):
            self.assertFalse(is_unsafe_path(p), p)

    def test_quoted_paths(self):
        self.assertEqual(unquote_path('"b/caf\\303\\251.txt"'), 'caf\u00e9.txt')
        self.assertIsNone(unquote_path('/dev/null'))
        self.assertEqual(unquote_path('b/x.txt\t2026-01-01'), 'x.txt')

    def test_javascript_string_measures(self):
        self.assertEqual(js_len('a\U0001F600'), 3)
        self.assertEqual(js_slice('ab\U0001F600c', 3), 'ab\ud83d')
        self.assertEqual(display_text('a\u200bb\tc'), 'a[U+200B]b c')
        self.assertEqual(display_text('x' * 5, 3), 'xxx...')

    def test_input_limits(self):
        with self.assertRaises(GitBillsError) as e:
            evaluate_preflight('x' * (1_048_576 + 1))
        self.assertEqual(e.exception.code, 'diff_too_large')
        with self.assertRaises(GitBillsError):
            evaluate_preflight(file_diff('a.txt', ['x']), title='t' * 1001)
        self.assertEqual(evaluate_preflight(None, allow_empty=True)['verdict'], 'empty_diff')


class PolicyTests(unittest.TestCase):
    def test_block_reads_back(self):
        self.assertEqual(len(POLICY_BLOCK.split('\n')), 6)
        p = parse_policy(POLICY_BLOCK)
        self.assertTrue(p['found'])
        self.assertEqual(p['rules']['max_files_changed'], 25)
        self.assertEqual(p['rules']['protected_paths'], ['.github/workflows/', 'LICENSE'])
        self.assertEqual(p['unrecognized'], [])

    def test_bold_keys_fences_and_headings(self):
        text = '\n'.join(['```md', '## Pull requests from agents', '- Max files changed: 1', '```',
                          '### Pull Requests From AI Agents', '- **Max changed files:** 7', '- Forbidden paths: `**/*.pem`',
                          '- Constructor: x', '## Next', '- Max lines changed: 3'])
        p = parse_policy(text)
        self.assertEqual(p['heading_line'], 5)
        self.assertEqual(p['rules']['max_files_changed'], 7)
        self.assertIsNone(p['rules']['max_lines_changed'])
        self.assertEqual(p['rules']['protected_paths'], ['**/*.pem'])
        self.assertEqual(p['unrecognized'], ['Constructor: x'])

    def test_append_and_globs(self):
        self.assertEqual(append_policy_block('# Rules'), '# Rules\n\n' + POLICY_BLOCK + '\n')
        with self.assertRaises(ValueError):
            append_policy_block(POLICY_BLOCK)
        self.assertTrue(matches_protected('a/b/key.pem', '**/*.pem'))
        self.assertTrue(matches_protected('infra/main.tf', 'infra'))
        self.assertFalse(matches_protected('LICENSE.md', 'LICENSE'))


class VouchTests(unittest.TestCase):
    def test_vouched_td(self):
        td = '\n'.join(['# trusted', 'alice', '@Bob details', 'github:carol', 'gitlab:dave', '-mallory', 'mallory',
                        'al\u200bice2', '-mal\u200blory2', '\u2013trudy'])
        p = parse_vouched_td(td)
        self.assertEqual(p['vouched'], ['alice', 'bob', 'carol'])
        self.assertEqual(p['denounced'], ['mallory', 'mallory2', 'trudy'])
        self.assertEqual(p['unsafe_lines'], 2)
        self.assertEqual(lookup_vouched_td(td, '@ALICE'), 'vouched')
        self.assertEqual(lookup_vouched_td(p, 'mallory'), 'denounced')

    def test_commands_and_syntax(self):
        self.assertEqual(vouch_command(SHA.upper(), True), '/gitbills vouch %s --scout' % SHA)
        with self.assertRaises(GitBillsError) as e:
            clean_sha('0123456')
        self.assertIn('short SHA', e.exception.message)
        self.assertEqual(parse_vouch_comment('\n /gitbills vouch %s\nok' % SHA), {'sha': SHA, 'scout': False})
        self.assertIsNone(parse_vouch_comment('LGTM\n/gitbills vouch %s' % SHA))
        self.assertEqual(clean_repo('https://github.com/Octo/Repo.git'), 'octo/repo')
        self.assertEqual(parse_pr_ref('https://github.com/octo/repo/pull/7/files'), ('octo/repo', 7))
        self.assertEqual(clean_login('@octo-cat'), 'octo-cat')
        for bad in ('octo', 'octo/..', 'octo/repo.git', '-x/y'):
            with self.assertRaises(GitBillsError):
                clean_repo(bad)


if __name__ == '__main__':
    unittest.main()
