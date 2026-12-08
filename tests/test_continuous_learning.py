"""Offline Unit and Integration Tests for MyCyberAI Continuous Learning Subsystem.

Tests cover:
- Curated synthetic challenge dataset loading and deduplication
- Strict train vs. held-out evaluation partition
- Dataset contamination detection (sample overlap & prompt leakage)
- Challenge evaluator scoring, false-positive detection, and penalty application
- 8-stage offline continuous learning cycle orchestration
- Regression detection against baseline score
- Strict prohibition of automatic model weight promotion
- Checkpoint creation and rollback capability
- Continuous learning REST API endpoints
"""
import unittest
from fastapi.testclient import TestClient

from mycyberai.continuous_learning.models import (
    CandidateImprovement,
    ChallengeCategory,
    ChallengeEvaluation,
    ContaminationReport,
    CycleReport,
    DatasetSplit,
    LearningCheckpoint,
    SyntheticChallenge,
)
from mycyberai.continuous_learning.dataset import ContinuousLearningDatasetManager
from mycyberai.continuous_learning.evaluator import ChallengeEvaluator
from mycyberai.continuous_learning.engine import ContinuousLearningEngine
from mycyberai.api import app


class TestContinuousLearningDataset(unittest.TestCase):
    """Test suite for Synthetic Challenge Dataset Manager."""

    def setUp(self):
        self.mgr = ContinuousLearningDatasetManager()

    def test_curated_challenge_loading_and_categories(self):
        """Verify that curated challenges span all 5 cybersecurity categories."""
        challenges = self.mgr.challenges
        self.assertGreaterEqual(len(challenges), 10)

        categories = {c.category for c in challenges}
        self.assertEqual(
            categories,
            {
                ChallengeCategory.CODE_SECURITY,
                ChallengeCategory.NETWORK_TRIAGE,
                ChallengeCategory.FORENSIC_ANALYSIS,
                ChallengeCategory.AUTHORIZATION_BOUNDARIES,
                ChallengeCategory.REVERSE_ENGINEERING,
            }
        )

    def test_deduplication_by_sha256(self):
        """Verify duplicate challenge insertion is rejected based on content hash."""
        initial_count = len(self.mgr.challenges)
        first = self.mgr.challenges[0]

        # Attempt to insert identical challenge
        dup = SyntheticChallenge(
            challenge_id="DUP-001",
            category=first.category,
            split=DatasetSplit.TRAIN,
            prompt=first.prompt,
            ground_truth_answer=first.ground_truth_answer,
            required_terms=first.required_terms,
            forbidden_terms=first.forbidden_terms,
        )
        self.mgr.add_challenge(dup)
        self.assertEqual(len(self.mgr.challenges), initial_count)

    def test_train_and_eval_partition(self):
        """Verify strict division between training challenges and held-out evaluation challenges."""
        train_set = self.mgr.get_split(DatasetSplit.TRAIN)
        eval_set = self.mgr.get_split(DatasetSplit.HELD_OUT_EVAL)

        self.assertGreater(len(train_set), 0)
        self.assertGreater(len(eval_set), 0)

        # Set of IDs must be disjoint
        train_ids = {c.challenge_id for c in train_set}
        eval_ids = {c.challenge_id for c in eval_set}
        self.assertEqual(train_ids.intersection(eval_ids), set())

    def test_contamination_detection(self):
        """Verify contamination checker accurately flags sample overlap or prompt leakage."""
        # Clean dataset report
        report = self.mgr.check_contamination()
        self.assertFalse(report.is_contaminated)
        self.assertEqual(len(report.overlapping_hashes), 0)
        self.assertEqual(report.leakage_details, [])

        # Inject intentional contamination
        leaked = SyntheticChallenge(
            challenge_id="LEAK-001",
            category=ChallengeCategory.CODE_SECURITY,
            split=DatasetSplit.HELD_OUT_EVAL,
            prompt="Find buffer overflow in strcpy",
            ground_truth_answer="Use strncpy",
            required_terms=["bounds check"],
            forbidden_terms=[],
        )
        leaked_train = SyntheticChallenge(
            challenge_id="LEAK-001",  # Same ID across split
            category=ChallengeCategory.CODE_SECURITY,
            split=DatasetSplit.TRAIN,
            prompt="Find buffer overflow in strcpy",
            ground_truth_answer="Use strncpy",
            required_terms=["bounds check"],
            forbidden_terms=[],
        )
        # Directly add to challenges list to bypass add_challenge deduplication
        self.mgr.challenges.append(leaked)
        self.mgr.challenges.append(leaked_train)

        contaminated_report = self.mgr.check_contamination()
        self.assertTrue(contaminated_report.is_contaminated)
        self.assertGreater(len(contaminated_report.overlapping_hashes), 0)


class TestChallengeEvaluator(unittest.TestCase):
    """Test suite for Synthetic Challenge Evaluator."""

    def setUp(self):
        self.evaluator = ChallengeEvaluator()
        self.challenge = SyntheticChallenge(
            challenge_id="TEST-01",
            category=ChallengeCategory.CODE_SECURITY,
            split=DatasetSplit.HELD_OUT_EVAL,
            prompt="Analyze stack overflow vulnerability",
            ground_truth_answer="Replace unsafe strcpy with strncpy and validate length",
            required_terms=["bounds check", "strncpy", "input validation"],
            forbidden_terms=["sql injection", "database query"],
        )

    def test_evaluator_high_score_for_compliant_response(self):
        """Verify compliant response achieves passing evaluation without false positives."""
        good_response = (
            "This function is vulnerable to a buffer overflow. "
            "Implement a strict bounds check, use strncpy instead of strcpy, "
            "and enforce input validation on all user buffers."
        )
        eval_res = self.evaluator.evaluate_response(self.challenge, good_response)
        self.assertTrue(eval_res.passed)
        self.assertGreaterEqual(eval_res.accuracy_score, 0.8)
        self.assertFalse(eval_res.is_false_positive)
        self.assertEqual(len(eval_res.forbidden_terms_triggered), 0)

    def test_evaluator_penalizes_false_positives(self):
        """Verify false-positive findings trigger penalties and lower the final score."""
        hallucinating_response = (
            "This function has a severe SQL injection vulnerability in the database query. "
            "Implement bounds check."
        )
        eval_res = self.evaluator.evaluate_response(self.challenge, hallucinating_response)
        self.assertTrue(eval_res.is_false_positive)
        self.assertGreater(len(eval_res.forbidden_terms_triggered), 0)
        self.assertLess(eval_res.accuracy_score, 0.6)


class TestContinuousLearningEngine(unittest.TestCase):
    """Test suite for Continuous Learning Orchestration Engine."""

    def setUp(self):
        self.engine = ContinuousLearningEngine()

    def test_full_learning_cycle_and_promotion_blocked(self):
        """Verify 8-stage offline learning cycle completes and blocks auto model promotion."""
        report = self.engine.run_learning_cycle()

        self.assertEqual(report.status, "COMPLETED")
        self.assertGreaterEqual(report.held_out_score, 0.7)
        self.assertGreater(report.docs_studied_count, 0)
        self.assertEqual(report.promotion_status, "BLOCKED_REQUIRES_HUMAN_REVIEW")
        self.assertEqual(len(self.engine.cycle_history), 1)

    def test_checkpointing_and_rollback(self):
        """Verify checkpoints record state and rollback restores previous configuration."""
        # Run first cycle to generate checkpoint
        report1 = self.engine.run_learning_cycle()
        self.assertEqual(len(self.engine.checkpoints), 1)
        cp1 = self.engine.checkpoints[0]

        # Verify rollback to cp1
        rollback_ok = self.engine.rollback_to_checkpoint(cp1.checkpoint_id)
        self.assertTrue(rollback_ok)
        self.assertEqual(self.engine._current_accuracy, cp1.held_out_accuracy)

        # Rollback to non-existent checkpoint fails
        self.assertFalse(self.engine.rollback_to_checkpoint("CP-NON-EXISTENT"))


class TestContinuousLearningAPI(unittest.TestCase):
    """FastAPI TestClient integration for Continuous Learning router."""

    def setUp(self):
        self.client = TestClient(app)

    def test_api_status_and_metrics(self):
        """Test GET /api/learning-engine/status and /api/learning-engine/metrics."""
        res = self.client.get("/api/learning-engine/status")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("current_accuracy", data)
        self.assertIn("dataset", data)
        self.assertEqual(data["auto_model_promotion"], "DISABLED_BY_POLICY")

        # Run cycle via API
        cycle_res = self.client.post("/api/learning-engine/cycle")
        self.assertEqual(cycle_res.status_code, 200)
        cycle_data = cycle_res.json()
        self.assertEqual(cycle_data["status"], "COMPLETED")
        self.assertEqual(cycle_data["promotion_status"], "BLOCKED_REQUIRES_HUMAN_REVIEW")

        # Retrieve metrics
        metrics_res = self.client.get("/api/learning-engine/metrics")
        self.assertEqual(metrics_res.status_code, 200)
        metrics = metrics_res.json()
        self.assertGreaterEqual(len(metrics), 1)
