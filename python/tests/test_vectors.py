import unittest

from vectors import GOLDEN, VECTORS, check_expect, run_vector


class VectorTests(unittest.TestCase):
    def test_every_vector_meets_its_expectations(self):
        self.assertGreaterEqual(len(VECTORS), 90)
        failures = []
        for v in VECTORS:
            problems = check_expect(v, run_vector(v)[0])
            if problems:
                failures.append('%s: %s' % (v['name'], '; '.join(problems)))
        self.assertEqual(failures, [])

    def test_reports_and_terminal_text_match_the_node_golden_file(self):
        self.assertEqual(sorted(GOLDEN), sorted(v['name'] for v in VECTORS))
        for v in VECTORS:
            report, terminal = run_vector(v)
            with self.subTest(v['name']):
                self.assertEqual(report, GOLDEN[v['name']]['report'])
                self.assertEqual(terminal, GOLDEN[v['name']]['terminal'])


if __name__ == '__main__':
    unittest.main()
