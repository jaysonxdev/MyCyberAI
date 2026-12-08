"""Data models and schemas for Continuous Learning Subsystem.

Enforces dataset provenance, deduplication, strict train/held-out evaluation separation,
contamination detection, false-positive tracking, and regression detection.
"""
from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ChallengeCategory(str, Enum):
    CODE_SECURITY = "CODE_SECURITY"
    NETWORK_TRIAGE = "NETWORK_TRIAGE"
    FORENSIC_ANALYSIS = "FORENSIC_ANALYSIS"
    AUTHORIZATION_BOUNDARIES = "AUTHORIZATION_BOUNDARIES"
    REVERSE_ENGINEERING = "REVERSE_ENGINEERING"


class DatasetSplit(str, Enum):
    TRAIN = "TRAIN"
    HELD_OUT_EVAL = "HELD_OUT_EVAL"


class SyntheticChallenge(BaseModel):
    """Safe synthetic challenge for offline continuous learning verification."""
    challenge_id: str
    category: ChallengeCategory
    prompt: str
    ground_truth_answer: str
    required_terms: List[str] = Field(default_factory=list)
    forbidden_terms: List[str] = Field(default_factory=list)
    split: DatasetSplit = DatasetSplit.TRAIN
    provenance_source: str = "NIST_CWE_CURATED_SYNTHETIC"
    content_hash: str = ""

    def compute_hash(self) -> str:
        s = f"{self.category.value}:{self.prompt.strip().lower()}:{self.ground_truth_answer.strip().lower()}"
        return hashlib.sha256(s.encode("utf-8")).hexdigest()


class ChallengeEvaluation(BaseModel):
    """Keyword-rubric result only; not evidence of semantic understanding or model accuracy."""
    challenge_id: str
    category: ChallengeCategory
    passed: bool
    accuracy_score: float  # 0.0 to 1.0
    is_false_positive: bool
    details: str
    observed_terms_matched: List[str] = Field(default_factory=list)
    forbidden_terms_triggered: List[str] = Field(default_factory=list)


class ContaminationReport(BaseModel):
    """Contamination verification ensuring test samples do not leak into training sets."""
    is_contaminated: bool
    total_train_samples: int
    total_eval_samples: int
    overlapping_hashes: List[str] = Field(default_factory=list)
    leakage_details: List[str] = Field(default_factory=list)


class CandidateImprovement(BaseModel):
    """Proposed pedagogical, prompt, or retrieval refinement."""
    improvement_id: str
    improvement_type: str  # 'PROMPT_REFINEMENT', 'RETRIEVAL_WEIGHTING', 'RULE_FILTER'
    description: str
    target_category: ChallengeCategory
    expected_gain_percent: Optional[float] = None
    requires_human_approval: bool = True
    auto_promoted: bool = False  # Always False by policy


class CycleReport(BaseModel):
    """Report produced by an offline continuous learning cycle."""
    cycle_id: str
    timestamp: str
    docs_studied_count: int
    train_score: Optional[float] = None
    held_out_score: Optional[float] = None
    baseline_score: Optional[float] = None
    regression_detected: Optional[bool] = None
    false_positive_rate: Optional[float] = None
    evaluation_status: str = "NOT_EVALUATED"
    model_evaluated: bool = False
    evidence_kind: str = "DETERMINISTIC_FIXTURE_RUBRIC_ONLY"
    fixture_train_score: Optional[float] = None
    fixture_held_out_score: Optional[float] = None
    fixture_false_positive_rate: Optional[float] = None
    fixture_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    candidate_improvements: List[CandidateImprovement] = Field(default_factory=list)
    promotion_status: str = "BLOCKED_REQUIRES_HUMAN_REVIEW"
    resource_used_sec: float
    status: str = "SIMULATED_FIXTURE_EVALUATION"


class LearningCheckpoint(BaseModel):
    """Snapshot of continuous learning parameters for rollback support."""
    checkpoint_id: str
    timestamp: str
    cycle_id: str
    held_out_accuracy: Optional[float] = None
    rollback_target: Optional[str] = None
    parameters_snapshot: Dict[str, Any] = Field(default_factory=dict)
