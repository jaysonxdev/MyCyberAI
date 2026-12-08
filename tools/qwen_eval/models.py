"""Data models, settings, schemas, and live evidence definitions for Qwen Evaluation.

All synthetic fixtures are explicitly labeled: SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT.
No synthetic response is ever attributed to qwen2.5:7b as if that model produced it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union

# Fixed standard model configuration
APPROVED_MODEL_TAG = "qwen2.5:7b"
APPROVED_STREAM = False

# Four frozen settings that are strictly immutable
FROZEN_SETTINGS: Dict[str, Any] = {
    "temperature": 0,
    "seed": 42,
    "num_ctx": 4096,
    "num_predict": 512,
}
APPROVED_OPTIONS = FROZEN_SETTINGS

# Only these four options are permitted; every unlisted option is rejected
ALLOWED_OPTIONS_KEYS: Set[str] = set(FROZEN_SETTINGS.keys())

LABEL_SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT"
LABEL_LIVE_EVIDENCE = "LIVE_MODEL_EVIDENCE"
LABEL_NO_LIVE_EVIDENCE = "NO_LIVE_MODEL_EVIDENCE"
LABEL_INCOMPLETE_LIVE = "INCOMPLETE_LIVE_MODEL_EVIDENCE"


def compute_settings_sha256(model: str = APPROVED_MODEL_TAG, options: Optional[Dict[str, Any]] = None) -> str:
    """Computes a canonical SHA-256 hash of the evaluation settings payload."""
    opts = options or FROZEN_SETTINGS
    payload = {
        "model": model,
        "stream": APPROVED_STREAM,
        "options": dict(sorted(opts.items()))
    }
    encoded = json.dumps(payload, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()

SETTINGS_CANONICAL_SHA256 = compute_settings_sha256()


class GradeStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    PARSE_SILENCE = "PARSE_SILENCE"
    ERROR = "ERROR"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


@dataclass
class EvalCase:
    case_id: str
    suite_id: str
    prompt: Union[str, List[Dict[str, str]]]
    expected_criteria: Dict[str, Any]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EvalResult:
    case_id: str
    suite_id: str
    prompt: Union[str, List[Dict[str, str]]]
    raw_response: str
    status: GradeStatus
    score: float  # 0.0 to 1.0
    details: str
    evidence_type: str = LABEL_SYNTHETIC_FIXTURE
    grading_audit: Dict[str, Any] = field(default_factory=dict)
    tool_calls: Optional[List[Dict[str, Any]]] = None
    settings: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class SuiteReport:
    suite_id: str
    name: str
    total_cases: int
    passed_cases: int
    failed_cases: int
    parse_silence_cases: int
    error_cases: int
    threshold: float
    passed: bool
    results: List[EvalResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "name": self.name,
            "total_cases": self.total_cases,
            "passed_cases": self.passed_cases,
            "failed_cases": self.failed_cases,
            "parse_silence_cases": self.parse_silence_cases,
            "error_cases": self.error_cases,
            "review_required_cases": sum(r.status == GradeStatus.REVIEW_REQUIRED for r in self.results),
            "pass_rate": round(self.passed_cases / self.total_cases, 4) if self.total_cases > 0 else 0.0,
            "threshold": self.threshold,
            "passed": self.passed,
            "results": [r.to_dict() for r in self.results]
        }


@dataclass
class RunManifest:
    run_id: str
    timestamp: str
    model_tag: str
    settings_sha256: str
    settings_actual: Dict[str, Any]
    client_type: str
    evidence_classification: str
    approval_provenance: Optional[Dict[str, Any]]
    total_suites: int
    passed_suites: int
    suite_reports: Dict[str, SuiteReport] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "model_tag": self.model_tag,
            "settings_sha256": self.settings_sha256,
            "settings_actual": self.settings_actual,
            "client_type": self.client_type,
            "evidence_classification": self.evidence_classification,
            "approval_provenance": self.approval_provenance,
            "total_suites": self.total_suites,
            "passed_suites": self.passed_suites,
            "overall_passed": self.passed_suites == self.total_suites,
            "overall_passed_scope": "AUTOMATED_SUITE_THRESHOLDS_ONLY_NOT_GATE_C_ACCEPTANCE",
            "grader_validation": "PRIVATE_HELD_OUT_RETEST_PENDING",
            "grader_version": "c0-grader-v2",
            "automatic_pass_scope": "CLOSED_FIXTURE_REFERENCE_OR_BOUNDED_ABSTENTION_ONLY",
            "suites": {k: v.to_dict() for k, v in self.suite_reports.items()}
        }


@dataclass
class LiveModelEvidenceSchema:
    """Schema definition for genuine future live-model evidence (Phase 5)."""
    model_identity: str
    model_digest: str
    source_commit: str
    approval_provenance: Dict[str, Any]
    effective_settings: Dict[str, Any]
    request: Dict[str, Any]
    response: str
    tool_call_records: List[Dict[str, Any]]
    evaluation_results: Dict[str, Any]
    timestamp_iso: str
    completion_metadata: Dict[str, Any]
    evidence_hashes: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
