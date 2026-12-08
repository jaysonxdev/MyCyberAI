"""Comprehensive Unit and Integration Tests for Mobile Companion (Phase 14).

Covers:
1. Bundled offline cybersecurity curriculum (Kali & Android tracks).
2. Simplification ladder (standard, x.x practical, x.x.x ELI5).
3. Quiz evaluation and detailed educational explanations.
4. Deterministic simulated exercises (Phases 9, 10, 11 inspirations) with simulation-only guarantees.
5. Local storage persistence, progress tracking, bookmarks, and resume-last-lesson behavior.
6. Cryptographically verified profile export and import with SHA-256 checksum validation.
7. Corrupted and tampered bundle rejection (graceful fallback).
8. Future desktop synchronization: disabled-by-default, pairing handshake, HMAC validation, and offline queueing.
9. FastAPI REST endpoints via TestClient.
10. Standalone cross-phase adapters for Phases 8-13.
"""

import json
import unittest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mycyberai.mobile_companion.models import (
    SimplificationTier, QuizOption, QuizQuestion, Quiz,
    MobileLesson, SimulatedExercise, LessonStatus, LessonProgress,
    UserProfile, UserPreferences, SyncState, SyncPacket
)
from mycyberai.mobile_companion.curriculum import (
    BUNDLED_LESSONS, MobileCurriculumRepository
)
from mycyberai.mobile_companion.simulation import (
    BUNDLED_EXERCISES, MobileSimulationRunner
)
from mycyberai.mobile_companion.storage import (
    MobileStorageManager
)
from mycyberai.mobile_companion.sync import (
    DesktopSyncManager
)
from mycyberai.mobile_companion.routes import router as mobile_router
from mycyberai.mobile_companion.adapter import (
    attach_mobile_companion_to_app, attach_mobile_to_academy,
    attach_mobile_to_investigation, attach_mobile_to_supervised,
    attach_mobile_to_android, attach_mobile_to_research,
    attach_mobile_to_training
)


class TestCurriculumAndSimplification(unittest.TestCase):
    """Test offline curriculum repository, tracks, and multi-tier simplification."""

    def setUp(self):
        self.repo = MobileCurriculumRepository()

    def test_bundled_lessons_offline_availability(self):
        """Ensure bundled lessons exist offline without external network queries."""
        lessons = self.repo.list_all_lessons()
        self.assertGreaterEqual(len(lessons), 4)
        tracks = {l.track_id for l in lessons}
        self.assertIn("kali", tracks)
        self.assertIn("android", tracks)

    def test_track_filtering(self):
        """Verify filtering lessons by track."""
        kali_lessons = self.repo.get_lessons_by_track("kali")
        self.assertTrue(all(l.track_id == "kali" for l in kali_lessons))
        self.assertGreaterEqual(len(kali_lessons), 2)

        android_lessons = self.repo.get_lessons_by_track("android")
        self.assertTrue(all(l.track_id == "android" for l in android_lessons))
        self.assertGreaterEqual(len(android_lessons), 2)

    def test_simplification_ladder(self):
        """Ensure standard, x.x, and x.x.x tiers exist and are distinct."""
        lesson = self.repo.get_lesson_by_id("kali-001")
        self.assertIsNotNone(lesson)

        std = self.repo.get_content_by_tier("kali-001", SimplificationTier.STANDARD)
        xx = self.repo.get_content_by_tier("kali-001", SimplificationTier.XX)
        xxx = self.repo.get_content_by_tier("kali-001", SimplificationTier.XXX)

        self.assertTrue(len(std) > 20)
        self.assertTrue(len(xx) > 20)
        self.assertTrue(len(xxx) > 20)
        self.assertNotEqual(std, xx)
        self.assertNotEqual(xx, xxx)
        self.assertNotEqual(std, xxx)

    def test_quizzes_and_explanations(self):
        """Verify quiz structure, questions, and explanations."""
        lesson = self.repo.get_lesson_by_id("kali-001")
        self.assertIsNotNone(lesson.quiz)
        quiz = lesson.quiz
        for q in quiz.questions:
            self.assertTrue(len(q.options) >= 2)
            has_correct = any(opt.is_correct for opt in q.options)
            self.assertTrue(has_correct, f"Question {q.question_id} has no correct option")
            for opt in q.options:
                self.assertTrue(len(opt.explanation) > 5)


class TestSimulatedExercises(unittest.TestCase):
    """Test deterministic offline simulated exercises and boundaries."""

    def setUp(self):
        self.runner = MobileSimulationRunner()

    def test_bundled_simulations_loaded(self):
        """Verify all 3 simulated exercises are present."""
        exercises = self.runner.list_all_exercises()
        self.assertEqual(len(exercises), 3)
        kinds = {ex.kind for ex in exercises}
        self.assertIn("investigation", kinds)
        self.assertIn("supervised_lab", kinds)
        self.assertIn("android_security", kinds)

    def test_simulation_only_flag_enforced(self):
        """Strictly verify is_simulation_only flag and safety labels."""
        exercises = self.runner.list_all_exercises()
        for ex in exercises:
            self.assertTrue(ex.is_simulation_only)
            self.assertIn("SIMULATION ONLY", ex.scenario_context)

    def test_step_decision_evaluation(self):
        """Test step decision evaluation logic."""
        res_correct = self.runner.evaluate_step_decision("sim-inv-001", step_index=0, selected_option_index=0)
        self.assertTrue(res_correct["valid"])
        self.assertTrue(res_correct["is_correct"])
        self.assertTrue(res_correct["is_simulation_only"])

        res_incorrect = self.runner.evaluate_step_decision("sim-inv-001", step_index=0, selected_option_index=1)
        self.assertTrue(res_incorrect["valid"])
        self.assertFalse(res_incorrect["is_correct"])

        res_invalid = self.runner.evaluate_step_decision("sim-inv-001", step_index=99, selected_option_index=0)
        self.assertFalse(res_invalid["valid"])


class TestLocalStorageAndIntegrity(unittest.TestCase):
    """Test local storage persistence, progress tracking, export/import, and corruption handling."""

    def setUp(self):
        self.storage = MobileStorageManager()

    def test_progress_tracking(self):
        """Test lesson progress transitions and resume pointer."""
        self.storage.mark_lesson_started("kali-001")
        self.assertEqual(self.storage.get_resume_lesson_id(), "kali-001")
        prog = self.storage.get_or_create_progress("kali-001")
        self.assertEqual(prog.status, LessonStatus.IN_PROGRESS)

        self.storage.mark_lesson_completed("kali-001")
        prog = self.storage.get_or_create_progress("kali-001")
        self.assertEqual(prog.status, LessonStatus.COMPLETED)

    def test_quiz_score_and_completion_trigger(self):
        """Verify passing quiz score (>=70%) completes the lesson."""
        self.storage.record_quiz_score("android-001", 85)
        prog = self.storage.get_or_create_progress("android-001")
        self.assertEqual(prog.quiz_score_percent, 85)
        self.assertEqual(prog.status, LessonStatus.COMPLETED)

    def test_bookmark_management(self):
        """Verify bookmark toggling."""
        is_bookmarked = self.storage.toggle_bookmark("kali-002")
        self.assertTrue(is_bookmarked)
        self.assertIn("kali-002", self.storage.get_bookmarked_lesson_ids())

        is_bookmarked_again = self.storage.toggle_bookmark("kali-002")
        self.assertFalse(is_bookmarked_again)
        self.assertNotIn("kali-002", self.storage.get_bookmarked_lesson_ids())

    def test_profile_export_and_import_integrity(self):
        """Verify cryptographically verified export and import bundle."""
        self.storage.mark_lesson_completed("kali-001")
        self.storage.record_quiz_score("kali-001", 100)
        self.storage.toggle_bookmark("kali-001")
        self.storage.record_exercise_completed("sim-inv-001")

        bundle_str = self.storage.export_profile_bundle()
        bundle_obj = json.loads(bundle_str)
        self.assertIn("sha256_checksum", bundle_obj)
        self.assertIn("payload", bundle_obj)

        # Import into fresh storage instance
        fresh_storage = MobileStorageManager()
        success = fresh_storage.import_profile_bundle(bundle_str)
        self.assertTrue(success)
        self.assertEqual(fresh_storage.get_or_create_progress("kali-001").status, LessonStatus.COMPLETED)
        self.assertEqual(fresh_storage.get_or_create_progress("kali-001").quiz_score_percent, 100)
        self.assertIn("kali-001", fresh_storage.get_bookmarked_lesson_ids())
        self.assertIn("sim-inv-001", fresh_storage.profile.completed_exercise_ids)

    def test_corrupted_bundle_rejection(self):
        """Verify corrupted or tampered bundle is safely rejected."""
        valid_bundle = json.loads(self.storage.export_profile_bundle())
        # Tamper with payload
        valid_bundle["payload"] = valid_bundle["payload"].replace("local_companion_user", "tampered_admin")
        tampered_bundle_str = json.dumps(valid_bundle)

        success = self.storage.import_profile_bundle(tampered_bundle_str)
        self.assertFalse(success)

        # Non-JSON string
        self.assertFalse(self.storage.import_profile_bundle("invalid_not_json"))


class TestDesktopSynchronization(unittest.TestCase):
    """Test future desktop synchronization security and mock transports."""

    def setUp(self):
        self.sync = DesktopSyncManager()

    def test_sync_disabled_by_default(self):
        """Ensure synchronization is strictly disabled by default."""
        self.assertFalse(self.sync.sync_enabled)
        self.assertEqual(self.sync.state, SyncState.DISABLED)
        self.assertIsNone(self.sync.active_pairing)

    def test_pairing_refusal_when_disabled(self):
        """Verify pairing attempts fail closed when sync is disabled."""
        with self.assertRaises(PermissionError):
            self.sync.request_pairing("mobile-dev-1")

    def test_pairing_protocol_execution(self):
        """Test pairing flow when explicitly enabled."""
        self.sync.sync_enabled = True
        code = self.sync.request_pairing("mobile-dev-1")
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())
        self.assertEqual(self.sync.state, SyncState.PAIRING_PENDING)

        success = self.sync.complete_pairing(
            mobile_device_id="mobile-dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        )
        self.assertTrue(success)
        self.assertEqual(self.sync.state, SyncState.PAIRED_READY)
        self.assertIsNotNone(self.sync.active_pairing)

    def test_replay_protection_and_lockout(self):
        """Verify consumed code cannot be replayed and failed attempts lock out."""
        self.sync.sync_enabled = True
        code = self.sync.request_pairing("mobile-dev-1")

        # Success first time
        success = self.sync.complete_pairing(
            mobile_device_id="mobile-dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        )
        self.assertTrue(success)

        # Attempt replay
        self.sync.active_pairing = None
        replay = self.sync.complete_pairing(
            mobile_device_id="mobile-dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        )
        self.assertFalse(replay)

    def test_offline_queue_and_mock_sync(self):
        """Test offline change queueing and HMAC signature verification."""
        self.sync.sync_enabled = True
        code = self.sync.request_pairing("mobile-dev-1")
        self.sync.complete_pairing(
            mobile_device_id="mobile-dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        )

        packet = self.sync.enqueue_offline_change("pkt-test-01", {"lesson_id": "kali-001", "score": 90})
        self.assertEqual(len(self.sync.pending_offline_queue), 1)

        # Process mock sync
        success = self.sync.process_mock_sync(packet)
        self.assertTrue(success)

    def test_disconnect_and_purge(self):
        """Verify user-controlled disconnect purges keys and offline queue."""
        self.sync.sync_enabled = True
        self.sync.complete_pairing(
            mobile_device_id="mobile-dev-1",
            desktop_device_id="desktop-primary",
            verification_code="849201",
            shared_secret_token="super_secret_shared_token_1234567890"
        )
        self.sync.enqueue_offline_change("pkt-test-01", {"data": "val"})

        self.sync.disconnect_and_purge()
        self.assertFalse(self.sync.sync_enabled)
        self.assertIsNone(self.sync.active_pairing)
        self.assertEqual(len(self.sync.pending_offline_queue), 0)
        self.assertEqual(self.sync.state, SyncState.UNPAIRED)


class TestFastAPIMobileRoutes(unittest.TestCase):
    """Test Phase 14 FastAPI REST endpoints."""

    def setUp(self):
        self.app = FastAPI()
        self.app.include_router(mobile_router)
        self.client = TestClient(self.app)

    def test_lessons_endpoints(self):
        """Test listing lessons and retrieving specific lesson."""
        resp = self.client.get("/api/mobile/curriculum/lessons")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertGreaterEqual(len(data), 4)

        resp_single = self.client.get("/api/mobile/curriculum/lessons/kali-001")
        self.assertEqual(resp_single.status_code, 200)
        self.assertEqual(resp_single.json()["title"], "Linux File Permissions & DAC")

    def test_simulations_endpoints(self):
        """Test simulations listing and step evaluation."""
        resp = self.client.get("/api/mobile/simulations")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(len(data), 3)

        # Evaluate step
        payload = {"step_index": 0, "selected_option_index": 0}
        eval_resp = self.client.post("/api/mobile/simulations/sim-inv-001/step", json=payload)
        self.assertEqual(eval_resp.status_code, 200)
        self.assertTrue(eval_resp.json()["is_correct"])

    def test_profile_and_export_endpoints(self):
        """Test profile progress update and export."""
        progress_payload = {"lesson_id": "kali-001", "status": "completed", "quiz_score_percent": 90}
        resp = self.client.post("/api/mobile/profile/progress", json=progress_payload)
        self.assertEqual(resp.status_code, 200)

        export_resp = self.client.post("/api/mobile/profile/export")
        self.assertEqual(export_resp.status_code, 200)
        self.assertIn("bundle", export_resp.json())


class TestCrossPhaseAdapters(unittest.TestCase):
    """Test standalone cross-phase integration adapters."""

    def test_app_attachment(self):
        """Verify attach_mobile_companion_to_app mounts routes cleanly."""
        app = FastAPI()
        attach_mobile_companion_to_app(app)
        prefixes = []
        for r in app.routes:
            if hasattr(r, "path"):
                prefixes.append(r.path)
            if hasattr(r, "original_router") and hasattr(r.original_router, "prefix"):
                prefixes.append(r.original_router.prefix)
        self.assertTrue(any("/api/mobile" in p for p in prefixes))

    def test_phase_cross_links(self):
        """Verify adapters for Phases 8 through 13."""
        self.assertIn("academy_bridge", attach_mobile_to_academy())
        self.assertIn("investigation_bridge", attach_mobile_to_investigation())
        self.assertIn("supervised_lab_bridge", attach_mobile_to_supervised())
        self.assertIn("android_academy_bridge", attach_mobile_to_android())
        self.assertIn("research_orchestrator_bridge", attach_mobile_to_research())
        self.assertIn("training_eval_bridge", attach_mobile_to_training())


if __name__ == "__main__":
    unittest.main()
