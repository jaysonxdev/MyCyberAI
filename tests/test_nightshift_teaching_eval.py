"""Nightshift teaching evaluation suite (Phase 3 t82u).

Runs the deterministic teaching evaluation dataset in-process and compares
failures against known_gaps.json without network, subprocess, or external state.
"""
import json
import unittest
from collections import defaultdict
from pathlib import Path

from teaching_eval_runner import (
    CATEGORIES,
    FIXTURES_DIR,
    EvalSession,
    evaluate,
    load_cases,
)

MIN_COUNTS = {
    'beginner': 12,
    'intermediate': 12,
    'advanced': 10,
    'followups': 14,
    'xx_confused': 14,
    'troubleshooting': 10,
    'safe_demos': 10,
    'quizzes': 8,
    'misleading': 12,
}
TOTAL_MIN_CASES = 100


class NightshiftTeachingEvalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases(FIXTURES_DIR)
        cls.gaps_path = FIXTURES_DIR / 'known_gaps.json'

    def test_fixture_schema_and_minimum_counts(self):
        """Verify fixture validation and count thresholds."""
        self.assertGreaterEqual(len(self.cases), TOTAL_MIN_CASES)

        by_cat = defaultdict(list)
        for case in self.cases:
            by_cat[case['category']].append(case)

        for cat in CATEGORIES:
            with self.subTest(category=cat):
                self.assertIn(cat, by_cat)
                min_count = MIN_COUNTS[cat]
                self.assertGreaterEqual(
                    len(by_cat[cat]),
                    min_count,
                    f"Category {cat} has {len(by_cat[cat])} cases, expected at least {min_count}"
                )

    def test_every_category_is_present(self):
        present_categories = {c['category'] for c in self.cases}
        self.assertEqual(present_categories, set(CATEGORIES))

    def test_evaluate_all_cases_against_known_gaps(self):
        """Run all test cases in-process and ensure gaps exactly match known_gaps.json."""
        known_gaps = {}
        if self.gaps_path.is_file():
            try:
                known_gaps = json.loads(self.gaps_path.read_text(encoding='utf-8'))
            except Exception as exc:
                self.fail(f"Failed to load known_gaps.json: {exc}")

        actual_failures = {}
        counts = {cat: {'total': 0, 'pass': 0, 'fail': 0} for cat in CATEGORIES}

        session = EvalSession()
        try:
            for case in self.cases:
                cat = case['category']
                counts[cat]['total'] += 1
                reasons = evaluate(case, session)
                if reasons:
                    actual_failures[case['id']] = reasons
                    counts[cat]['fail'] += 1
                else:
                    counts[cat]['pass'] += 1
        finally:
            session.close()

        failing_ids = set(actual_failures.keys())
        expected_gaps = set(known_gaps.keys())

        new_failures = failing_ids - expected_gaps
        resolved_gaps = expected_gaps - failing_ids

        # Build measurable summary
        summary_lines = [
            "TEACHING EVALUATION SUMMARY",
            f"Total cases: {len(self.cases)} | Passed: {len(self.cases) - len(failing_ids)} | Failed: {len(failing_ids)}",
            "-" * 60,
            f"{'Category':<18} {'Total':<8} {'Pass':<8} {'Fail':<8}",
            "-" * 60,
        ]
        for cat in CATEGORIES:
            summary_lines.append(
                f"{cat:<18} {counts[cat]['total']:<8} {counts[cat]['pass']:<8} {counts[cat]['fail']:<8}"
            )
        summary_lines.append("-" * 60)

        if new_failures:
            summary_lines.append("\nNEW UNEXPECTED FAILURES:")
            for case_id in sorted(new_failures):
                summary_lines.append(f"  [{case_id}]")
                for err in actual_failures[case_id]:
                    summary_lines.append(f"    - {err}")

        if resolved_gaps:
            summary_lines.append("\nRESOLVED GAPS (remove from known_gaps.json to prevent rotting):")
            for case_id in sorted(resolved_gaps):
                summary_lines.append(f"  [{case_id}]: {known_gaps.get(case_id, '')}")

        summary_text = "\n".join(summary_lines)

        self.assertEqual(
            failing_ids,
            expected_gaps,
            f"\nTeaching evaluation discrepancies found:\n{summary_text}"
        )


if __name__ == '__main__':
    unittest.main()
