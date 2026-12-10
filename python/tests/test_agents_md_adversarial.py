import json
import os
import unittest

import vectors  # noqa: F401
from gitbills.policy import parse_policy

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
VECTORS_PATH = os.path.join(ROOT, 'test', 'vectors', 'agents-md-adversarial.json')


class AgentsMdAdversarialTest(unittest.TestCase):
    def test_all_adversarial_vectors(self):
        with open(VECTORS_PATH, encoding='utf-8') as f:
            cases = json.load(f)['cases']
        self.assertGreaterEqual(len(cases), 20)
        for case in cases:
            parsed = parse_policy(case['text'])
            self.assertEqual(parsed['found'], case['expect']['found'], f"{case['name']}: found mismatch")
            for k, v in case['expect'].items():
                if k == 'found':
                    continue
                self.assertEqual(parsed['rules'][k], v, f"{case['name']}: rules.{k} mismatch")


if __name__ == '__main__':
    unittest.main()
