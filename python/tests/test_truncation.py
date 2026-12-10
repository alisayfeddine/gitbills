from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
if str(ROOT / 'python') not in sys.path:
    sys.path.insert(0, str(ROOT / 'python'))

from gitbills.diff import parse_diff
from gitbills.slop import evaluate_slop


def _lines(prefix: str, count: int) -> str:
    return '\n'.join(f'{prefix}const v_{i} = {i};' for i in range(count))


def _truncated_cli_diff(rem: int = 300, add: int = 5) -> str:
    return '\n'.join([
        'diff --git a/src/cli.js b/src/cli.js',
        'index 1111111..2222222 100644',
        '--- a/src/cli.js',
        '+++ b/src/cli.js',
        f'@@ -1,{rem} +1,{add} @@',
        _lines('-', rem),
        _lines('+', add),
        '',
    ])


class TruncationTests(unittest.TestCase):
    def test_catches_wipe_and_allows_refactor_or_extraction(self) -> None:
        wiped = evaluate_slop(
            parse_diff(_truncated_cli_diff(300, 5)),
            title='feat: Add JUnit XML output format (--junit)',
            body='Fixes #22.',
        )
        self.assertTrue(wiped['slop_detected'])
        self.assertIn('catastrophic_file_truncation', wiped['reasons'])

        extracted_diff = _truncated_cli_diff(300, 5) + '\n'.join([
            'diff --git a/src/junit.js b/src/junit.js',
            'new file mode 100644',
            'index 0000000..3333333',
            '--- /dev/null',
            '+++ b/src/junit.js',
            '@@ -0,0 +1,220 @@',
            _lines('+', 220),
            '',
        ])
        extracted = evaluate_slop(
            parse_diff(extracted_diff),
            title='feat: Add JUnit XML output format (--junit)',
            body='Fixes #22.',
        )
        self.assertFalse(extracted['slop_detected'])
        self.assertNotIn('catastrophic_file_truncation', extracted['reasons'])

        refactored = evaluate_slop(
            parse_diff(_truncated_cli_diff(300, 5)),
            title='refactor: remove legacy command parser',
            body='Dead code cleanup.',
        )
        self.assertFalse(refactored['slop_detected'])
        self.assertNotIn('catastrophic_file_truncation', refactored['reasons'])


if __name__ == '__main__':
    unittest.main()
