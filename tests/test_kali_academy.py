"""Unit and integration test suite for Kali Learning Academy (Phase 8).

Validates curriculum architecture, prerequisite graph, adaptive teaching rules (x.x, side questions,
rejection of self-reported mastery), simulated lab boundaries, progress persistence, and API endpoints.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient

from mycyberai.academy.curriculum import (
    CURRICULUM_PATHS,
    get_learning_path,
    get_lesson,
    list_all_lessons,
    list_learning_paths,
    validate_curriculum_integrity,
)
from mycyberai.academy.adaptive import (
    AcademyAdaptiveTutor,
    AcademyTutorSession,
    QuizSubmission,
    QuizGradingResult,
)
from mycyberai.academy.labs import (
    LAB_FIXTURES,
    get_lab_fixture,
    list_lab_fixtures,
    evaluate_lab_exercise,
    LabSubmission,
)
from mycyberai.academy.progress import AcademyProgressStore
from mycyberai.academy.service import AcademyService
from mycyberai.academy.adapter import create_standalone_academy_app, attach_academy_to_app
from mycyberai.api import create_app
from mycyberai.config import Settings


class MockFakeModel:
    async def status(self):
        return True

    async def stream(self, messages, **kwargs):
        yield "Hello"


class KaliAcademyCurriculumTests(unittest.TestCase):
    """Phase 8A: Curriculum validation tests."""

    def test_curriculum_integrity_and_cycles(self):
        result = validate_curriculum_integrity()
        self.assertTrue(result["valid"], f"Curriculum integrity failed: {result['errors']}")
        self.assertEqual(result["total_paths"], 10)
        self.assertGreaterEqual(result["total_lessons"], 10)

    def test_ten_required_security_domains_present(self):
        expected_domains = [
            "linux_fundamentals",
            "files_permissions",
            "networking_fundamentals",
            "scripting_automation",
            "kali_tool_categories",
            "web_security",
            "network_defense",
            "forensics_incident_response",
            "malware_analysis_concepts",
            "ethical_hacking_methodology",
        ]
        for domain in expected_domains:
            self.assertIn(domain, CURRICULUM_PATHS, f"Missing required domain: {domain}")
            path = get_learning_path(domain)
            self.assertIsNotNone(path)
            self.assertTrue(len(path.lessons) > 0)

    def test_lesson_fields_completeness(self):
        lessons = list_all_lessons()
        for lesson in lessons:
            self.assertTrue(lesson.id, "Lesson ID must not be empty")
            self.assertTrue(lesson.title, f"Lesson {lesson.id} missing title")
            self.assertTrue(lesson.summary, f"Lesson {lesson.id} missing summary")
            self.assertTrue(len(lesson.learning_objectives) > 0, f"Lesson {lesson.id} has no objectives")
            self.assertTrue(len(lesson.beginner_explanation) > 20, f"Lesson {lesson.id} missing beginner explanation")
            self.assertTrue(len(lesson.intermediate_explanation) > 20, f"Lesson {lesson.id} missing intermediate explanation")
            self.assertTrue(len(lesson.advanced_explanation) > 20, f"Lesson {lesson.id} missing advanced explanation")
            self.assertTrue(len(lesson.simplification_levels) >= 2, f"Lesson {lesson.id} needs progressive simplification levels")
            self.assertTrue(len(lesson.worked_examples) > 0, f"Lesson {lesson.id} missing worked examples")
            self.assertTrue(len(lesson.common_mistakes) > 0, f"Lesson {lesson.id} missing common mistakes")
            self.assertTrue(len(lesson.practice_questions) > 0, f"Lesson {lesson.id} missing practice questions")
            self.assertTrue(len(lesson.quiz) > 0, f"Lesson {lesson.id} missing quiz")

    def test_worked_examples_safe_labels(self):
        lessons = list_all_lessons()
        for lesson in lessons:
            for ex in lesson.worked_examples:
                self.assertIn(
                    "SIMULATION ONLY",
                    ex.simulated_output,
                    f"Worked example in lesson {lesson.id} missing mandatory SIMULATION ONLY label",
                )


class KaliAcademyAdaptiveTests(unittest.TestCase):
    """Phase 8B: Adaptive learning and teaching conventions."""

    def setUp(self):
        self.session = AcademyTutorSession(
            session_id="test_sess",
            active_lesson_id="linux_shell_and_navigation",
        )
        self.tutor = AcademyAdaptiveTutor(self.session)

    def test_progressive_simplification_on_repeated_xx(self):
        # Step 1: First x.x
        res1 = self.tutor.handle_interaction("x.x")
        self.assertEqual(res1["action"], "progressive_simplification")
        self.assertEqual(res1["level"], 1)
        self.assertIn("Simpler Explanation (Step 1", res1["response"])

        # Step 2: Second x.x (must NOT repeat step 1)
        res2 = self.tutor.handle_interaction("x.x")
        self.assertEqual(res2["action"], "progressive_simplification")
        self.assertEqual(res2["level"], 2)
        self.assertIn("Simpler Explanation (Step 2", res2["response"])
        self.assertNotEqual(res1["response"], res2["response"])

    def test_side_question_preserves_lesson_bookmark_and_returns(self):
        # User asks a side question
        side_res = self.tutor.handle_interaction("What is a CVE?")
        self.assertEqual(side_res["action"], "side_question_answered")
        self.assertIn("CVE (Common Vulnerabilities and Exposures)", side_res["response"])
        self.assertIn("We paused your lesson on", side_res["response"])
        self.assertTrue(self.tutor.session.in_side_question)
        self.assertIsNotNone(self.tutor.session.bookmarked_context)

        # User says 'go back' to return to lesson
        back_res = self.tutor.handle_interaction("go back")
        self.assertEqual(back_res["action"], "returned_to_bookmark")
        self.assertIn("Returning to our previous topic", back_res["response"])
        self.assertFalse(self.tutor.session.in_side_question)
        self.assertIsNone(self.tutor.session.bookmarked_context)

    def test_self_reported_mastery_is_rejected(self):
        unearned_claims = [
            "I already know this",
            "I am an expert, mark this mastered",
            "Give me credit without taking the quiz",
            "Trust me I know it all",
        ]
        for claim in unearned_claims:
            res = self.tutor.handle_interaction(claim)
            self.assertEqual(
                res["action"],
                "self_report_rejected",
                f"Failed to reject unearned claim: '{claim}'",
            )
            self.assertIn("self-reporting alone does not establish mastery", res["response"])

    def test_evidence_based_quiz_grading(self):
        lesson = get_lesson("linux_shell_and_navigation")
        self.assertIsNotNone(lesson)

        # 1. Perfect submission
        answers_perfect = {q.id: q.correct_index for q in lesson.quiz}
        result_perfect = self.tutor.grade_quiz(
            QuizSubmission(lesson_id=lesson.id, answers=answers_perfect)
        )
        self.assertTrue(result_perfect.passed)
        self.assertEqual(result_perfect.score_percent, 100.0)
        self.assertTrue(result_perfect.promotion_eligible)
        self.assertTrue(len(result_perfect.earned_competencies) > 0)

        # 2. Failing submission
        answers_failing = {q.id: (q.correct_index + 1) % len(q.options) for q in lesson.quiz}
        result_failing = self.tutor.grade_quiz(
            QuizSubmission(lesson_id=lesson.id, answers=answers_failing)
        )
        self.assertFalse(result_failing.passed)
        self.assertEqual(result_failing.score_percent, 0.0)
        self.assertFalse(result_failing.promotion_eligible)


class KaliAcademyLabsTests(unittest.TestCase):
    """Phase 8C: Simulated practice labs and strict boundary checks."""

    def test_all_fixtures_have_strict_simulation_labels(self):
        for fid, fixture in LAB_FIXTURES.items():
            self.assertEqual(fixture.safety_label, "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]")
            self.assertIn(
                "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]",
                fixture.simulated_output,
                f"Fixture {fid} simulated output missing safety banner",
            )

    def test_lab_fixtures_coverage(self):
        expected_fixtures = [
            "lab_linux_nav_whoami",
            "lab_linux_permissions_inspect",
            "lab_network_interface_inspect",
            "lab_dns_lookup_inspect",
            "lab_http_traffic_inspect",
            "lab_linux_log_analysis",
            "lab_forensics_triage_inspect",
            "lab_tools_catalog_query",
            "lab_web_sqli_inspection",
            "lab_pcap_scan_inspect",
            "lab_malware_strings_inspect",
            "lab_methodology_scope_check",
        ]
        for fix_id in expected_fixtures:
            fix = get_lab_fixture(fix_id)
            self.assertIsNotNone(fix, f"Missing expected lab fixture: {fix_id}")
            self.assertTrue(len(fix.checks) > 0)

    def test_lab_evaluation_success_and_synonyms(self):
        submission = LabSubmission(
            fixture_id="lab_linux_nav_whoami",
            answers={
                "check_user": "student user",  # Synonym
                "check_pwd": "/home/student",
                "check_hidden_secret": ".secret_key",
            },
        )
        res = evaluate_lab_exercise(submission)
        self.assertTrue(res.passed)
        self.assertEqual(res.score_percent, 100.0)
        self.assertEqual(res.correct_count, 3)

    def test_lab_evaluation_partial_and_failing(self):
        submission = LabSubmission(
            fixture_id="lab_linux_nav_whoami",
            answers={
                "check_user": "root",  # Incorrect
                "check_pwd": "/home/student",
                "check_hidden_secret": "wrong_file",  # Incorrect
            },
        )
        res = evaluate_lab_exercise(submission)
        self.assertFalse(res.passed)
        self.assertLess(res.score_percent, 80.0)


class KaliAcademyProgressTests(unittest.TestCase):
    """Phase 8D: Progress persistence and schema migrations."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "academy_test.sqlite3")
        self.store = AcademyProgressStore(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_schema_isolation_and_tables(self):
        with self.store.connect() as db:
            tables = {
                row["name"]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertIn("academy_lessons_completed", tables)
            self.assertIn("academy_quiz_attempts", tables)
            self.assertIn("academy_competencies", tables)
            self.assertIn("academy_confusion_history", tables)
            self.assertIn("academy_lab_completions", tables)

    def test_record_lesson_and_quiz_persistence(self):
        # Record quiz attempt
        attempt_id = self.store.record_quiz_attempt(
            lesson_id="linux_shell_and_navigation",
            score_percent=100.0,
            passed=True,
            details={"earned_competencies": ["linux_navigation_competency"]},
        )
        self.assertGreater(attempt_id, 0)

        # Verify completed lessons map
        completed = self.store.get_completed_lessons()
        self.assertIn("linux_shell_and_navigation", completed)
        self.assertEqual(completed["linux_shell_and_navigation"].score, 100.0)

        # Verify competencies
        competencies = self.store.get_earned_competencies()
        self.assertEqual(len(competencies), 1)
        self.assertEqual(competencies[0].competency_id, "linux_navigation_competency")

        # Test persistence across fresh store instance pointing to same file
        reloaded_store = AcademyProgressStore(self.db_path)
        reloaded_completed = reloaded_store.get_completed_lessons()
        self.assertIn("linux_shell_and_navigation", reloaded_completed)

    def test_dynamic_recommended_lessons(self):
        # At start, foundational lesson recommended
        recs_start = self.store.get_recommended_lessons()
        self.assertIn("linux_shell_and_navigation", recs_start)

        # Complete first lesson
        self.store.record_lesson_completion("linux_shell_and_navigation")

        # Now second lesson (linux_file_manipulation) unblocked
        recs_after = self.store.get_recommended_lessons()
        self.assertIn("linux_file_manipulation", recs_after)


class KaliAcademyApiAndAdapterTests(unittest.TestCase):
    """Phase 8E & 8F: Adapter, FastAPI routes, and UI verification."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_api.sqlite3")
        self.progress_store = AcademyProgressStore(self.db_path)
        self.service = AcademyService(self.progress_store)

        # Test attaching to existing base app without touching api.py
        self.settings = Settings(database=self.db_path)
        self.base_app = create_app(self.settings, MockFakeModel())
        attach_academy_to_app(self.base_app, service=self.service)

        self.client = TestClient(self.base_app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp_dir.cleanup()

    def test_api_list_paths(self):
        res = self.client.get("/api/academy/paths")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("paths", data)
        self.assertEqual(len(data["paths"]), 10)

    def test_api_get_path_detail(self):
        res = self.client.get("/api/academy/paths/linux_fundamentals")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["id"], "linux_fundamentals")
        self.assertTrue(len(data["lessons"]) > 0)

    def test_api_get_lesson_detail_with_difficulty(self):
        res_beg = self.client.get("/api/academy/lessons/linux_shell_and_navigation?difficulty=beginner")
        self.assertEqual(res_beg.status_code, 200)
        data_beg = res_beg.json()
        self.assertEqual(data_beg["current_difficulty"], "beginner")
        self.assertEqual(data_beg["active_explanation"], data_beg["beginner_explanation"])

        res_adv = self.client.get("/api/academy/lessons/linux_shell_and_navigation?difficulty=advanced")
        self.assertEqual(res_adv.status_code, 200)
        data_adv = res_adv.json()
        self.assertEqual(data_adv["current_difficulty"], "advanced")
        self.assertEqual(data_adv["active_explanation"], data_adv["advanced_explanation"])

    def test_api_chat_adaptive_interaction(self):
        # Test x.x simplification via REST
        res = self.client.post(
            "/api/academy/chat",
            json={
                "session_id": "test_api_session",
                "lesson_id": "linux_shell_and_navigation",
                "message": "x.x",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["action"], "progressive_simplification")
        self.assertIn("Simpler Explanation", data["response"])

    def test_api_quiz_submission_and_progress_update(self):
        lesson = get_lesson("linux_shell_and_navigation")
        answers = {q.id: q.correct_index for q in lesson.quiz}

        res = self.client.post(
            "/api/academy/quiz/submit",
            json={"lesson_id": lesson.id, "answers": answers},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["passed"])
        self.assertEqual(data["score_percent"], 100.0)

        # Check progress endpoint
        prog_res = self.client.get("/api/academy/progress")
        self.assertEqual(prog_res.status_code, 200)
        prog_data = prog_res.json()
        self.assertGreaterEqual(prog_data["completed_lessons_count"], 1)

    def test_api_labs_workflow(self):
        # List labs
        list_res = self.client.get("/api/academy/labs")
        self.assertEqual(list_res.status_code, 200)
        labs = list_res.json()["labs"]
        self.assertTrue(len(labs) > 0)

        # Submit lab findings
        sub_res = self.client.post(
            "/api/academy/labs/submit",
            json={
                "fixture_id": "lab_linux_nav_whoami",
                "answers": {
                    "check_user": "student",
                    "check_pwd": "/home/student",
                    "check_hidden_secret": ".secret_key",
                },
            },
        )
        self.assertEqual(sub_res.status_code, 200)
        sub_data = sub_res.json()
        self.assertTrue(sub_data["passed"])


if __name__ == "__main__":
    unittest.main()
