import unittest

from evaluate_testbed import evaluation_exit_code


class EvaluationExitCodeTests(unittest.TestCase):
    def test_inconclusive_results_return_two(self):
        rows = [
            {"outcome": "correct"},
            {"outcome": "inconclusive"},
        ]

        self.assertEqual(evaluation_exit_code(rows), 2)

    def test_wrong_verdict_takes_precedence_over_inconclusive(self):
        rows = [
            {"outcome": "inconclusive"},
            {"outcome": "WRONG"},
        ]

        self.assertEqual(evaluation_exit_code(rows), 1)

    def test_all_decided_correct_results_return_zero(self):
        self.assertEqual(evaluation_exit_code([{"outcome": "correct"}]), 0)


if __name__ == "__main__":
    unittest.main()
