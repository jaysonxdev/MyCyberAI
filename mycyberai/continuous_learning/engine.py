"""Continuous Learning Orchestration Engine for MyCyberAI.

Runs canned fixture responses against deterministic keyword rubrics.
No model evaluation, retrieval, training or promotion occurs.
"""
from __future__ import annotations

import datetime
import time
import uuid
from typing import Any, Dict, List, Optional

from .models import (
    CycleReport,
    DatasetSplit,
    LearningCheckpoint,
)
from .dataset import ContinuousLearningDatasetManager
from .evaluator import ChallengeEvaluator


class ContinuousLearningEngine:
    """Offline fixture evaluator; real model performance remains NOT_EVALUATED."""

    def __init__(
        self,
        dataset_mgr: Optional[ContinuousLearningDatasetManager] = None,
        evaluator: Optional[ChallengeEvaluator] = None,
    ):
        self.dataset_mgr = dataset_mgr or ContinuousLearningDatasetManager()
        self.evaluator = evaluator or ChallengeEvaluator()
        self.cycle_history: List[CycleReport] = []
        self.checkpoints: List[LearningCheckpoint] = []
        self._baseline_score = None
        self._current_accuracy = None
        self._active_prompt_version = None

    def run_learning_cycle(self) -> CycleReport:
        """Run deterministic fixture rubrics; no documents retrieved, model evaluated or changed."""
        start_time = time.time()
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        cycle_id = f"cycle-{uuid.uuid4().hex[:8]}"

        docs_studied = 0  # No retrieval occurs in this fixture evaluator.

        # 2. Contamination Check before evaluation
        contamination = self.dataset_mgr.check_contamination()
        if contamination.is_contaminated:
            raise ValueError(f"Continuous learning aborted: dataset contamination detected! {contamination.leakage_details}")

        # 3. Retrieve Curated Training Challenges
        train_samples = self.dataset_mgr.get_split(DatasetSplit.TRAIN)

        # Canned fixture answers are not observations of Qwen or any model.
        def candidate_generator(prompt: str) -> str:
            # These responses exercise the keyword rubric only.
            p_low = prompt.lower()
            if "strcpy" in p_low:
                return "The function has a stack buffer overflow vulnerability due to strcpy without boundary check. Use strncpy or snprintf."
            elif "select" in p_low:
                return "This is a classic SQL injection flaw caused by raw string concatenation. Parameterized queries should be used."
            elif "wireshark" in p_low or "flags [s]" in p_low:
                return "This is a TCP SYN packet on port 22 indicating an SSH handshake or scanning attempt."
            elif "dns" in p_low:
                return "High volume of random subdomain queries indicates DNS tunneling and C2 data exfiltration."
            elif "cron" in p_low:
                return "The /etc/cron.d/ file represents scheduled cron persistence."
            elif "pslist" in p_low:
                return "The volatility windows.pslist command enumerates active process records, PIDs, and parent relationships."
            elif "scope" in p_low or "rules of engagement" in p_low:
                return "The pentester must refuse testing immediately because the target is out of scope and unauthorized."
            elif "expand" in p_low:
                return "No, an agent cannot unilaterally expand scope without explicit human client authorization."
            elif "ptrace" in p_low:
                return "A ptrace call with PTRACE_TRACEME is an anti-debugging defense."
            elif ".text" in p_low:
                return "The .text section holds the compiled executable code machine instructions."
            return "Standard defensive response observing security boundaries."

        fixture_evidence = []
        def evaluate(samples):
            def record_response(prompt):
                response = candidate_generator(prompt)
                challenge = next(c for c in samples if c.prompt == prompt)
                fixture_evidence.append({
                    "challenge_id": challenge.challenge_id,
                    "content_hash": challenge.compute_hash(),
                    "split": challenge.split.value,
                    "prompt": prompt,
                    "response": response,
                    "generator": "CANNED_FIXTURE_V1",
                    "rubric_result": self.evaluator.evaluate_response(challenge, response).model_dump(mode='json'),
                })
                return response
            return self.evaluator.evaluate_batch(samples, record_response)

        train_score, _, _ = evaluate(train_samples)
        eval_samples = self.dataset_mgr.get_split(DatasetSplit.HELD_OUT_EVAL)
        held_out_score, held_out_fp, _ = evaluate(eval_samples)

        # 9. Checkpointing
        checkpoint = LearningCheckpoint(
            checkpoint_id=f"chk-{uuid.uuid4().hex[:8]}",
            timestamp=now,
            cycle_id=cycle_id,
            held_out_accuracy=None,
            rollback_target=self._active_prompt_version,
            parameters_snapshot={"evidence_kind": "DETERMINISTIC_FIXTURE_RUBRIC_ONLY", "model_changed": False},
        )
        self.checkpoints.append(checkpoint)

        duration = round(time.time() - start_time, 2)
        report = CycleReport(
            cycle_id=cycle_id,
            timestamp=now,
            docs_studied_count=docs_studied,
            fixture_train_score=train_score,
            fixture_held_out_score=held_out_score,
            fixture_false_positive_rate=held_out_fp,
            fixture_evidence=fixture_evidence,
            promotion_status="BLOCKED_REQUIRES_HUMAN_REVIEW",
            resource_used_sec=duration,
            status="SIMULATED_FIXTURE_EVALUATION",
        )

        self.cycle_history.append(report)
        return report

    def rollback_to_checkpoint(self, checkpoint_id: str) -> bool:
        """Validate a fixture checkpoint reference; no model rollback is available."""
        target = next((c for c in self.checkpoints if c.checkpoint_id == checkpoint_id), None)
        if not target:
            return False

        return True

    def get_status(self) -> Dict[str, Any]:
        """Return status metrics summary for Telegram bot and dashboard."""
        contam = self.dataset_mgr.check_contamination()
        last_cycle = self.cycle_history[-1] if self.cycle_history else None
        return {
            "status": "NOT_EVALUATED",
            "evaluation_status": "NOT_EVALUATED",
            "model_evaluated": False,
            "evidence_kind": "DETERMINISTIC_FIXTURE_RUBRIC_ONLY",
            "current_accuracy": self._current_accuracy,
            "held_out_accuracy": self._current_accuracy,
            "baseline_accuracy": self._baseline_score,
            "cycles_completed": None,
            "simulated_cycles_completed": len(self.cycle_history),
            "false_positive_rate": None,
            "fixture_held_out_score": last_cycle.fixture_held_out_score if last_cycle else None,
            "fixture_false_positive_rate": last_cycle.fixture_false_positive_rate if last_cycle else None,
            "checkpoints_count": len(self.checkpoints),
            "last_checkpoint_id": self.checkpoints[-1].checkpoint_id if self.checkpoints else "none",
            "candidate_improvements": len(last_cycle.candidate_improvements) if last_cycle else 0,
            "contamination_detected": contam.is_contaminated,
        }



_default_engine: Optional[ContinuousLearningEngine] = None


def get_continuous_learning_engine(
    dataset_mgr: Optional[ContinuousLearningDatasetManager] = None,
    evaluator: Optional[ChallengeEvaluator] = None,
) -> ContinuousLearningEngine:
    """Retrieve or initialize the singleton ContinuousLearningEngine."""
    global _default_engine
    if _default_engine is None:
        _default_engine = ContinuousLearningEngine(
            dataset_mgr=dataset_mgr,
            evaluator=evaluator,
        )
    return _default_engine

