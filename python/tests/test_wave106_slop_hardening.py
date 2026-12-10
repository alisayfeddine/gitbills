import unittest

import vectors  # noqa: F401
from gitbills.preflight import evaluate_preflight


class Wave106SlopHardeningTests(unittest.TestCase):
    def test_catches_usdc_payout_wallet_and_fix_hash_readme_stub(self):
        readme_stub = '\n'.join([
            'diff --git a/README.md b/README.md',
            '--- a/README.md',
            '+++ b/README.md',
            '@@ -1,2 +1,3 @@',
            ' # Repo',
            ' docs',
            '+Adversarial AGENTS.md test vector suite',
        ])
        body = 'Closes #8\n\n/claim #8\n\nPayout wallet (USDC Polygon/Arbitrum): 0x4687eab0992e5ff55ab6d68b3d38dc04aacb2ca8'
        r = evaluate_preflight(
            diff=readme_stub,
            title='Fix #8: Adversarial AGENTS.md policy parser & prompt-injection golden vector suite',
            body=body,
            policy=None,
        )
        self.assertEqual(r['verdict'], 'blocked_slop')
        self.assertEqual(r['exit_code'], 1)
        self.assertIn('bounty_payout_spam', r['slop_reasons'])
        self.assertIn('docs_only_claiming_code_fix', r['slop_reasons'])


if __name__ == '__main__':
    unittest.main()
