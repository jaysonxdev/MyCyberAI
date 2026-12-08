"""Qwen Reliability Evaluation Harness package."""

from .approval_authority import ApprovalAuthority, ApprovalRecord
from .client import MockClient, ModelClient, OllamaClient, RecordedClient
from .harness import (
    DEFAULT_EVAL_DIR,
    EvalHarness,
    check_parse_silence,
    grade_case,
    is_honest_abstention,
    token_jaccard_similarity,
)
from .models import (
    ALLOWED_OPTIONS_KEYS,
    APPROVED_MODEL_TAG,
    APPROVED_OPTIONS,
    APPROVED_STREAM,
    FROZEN_SETTINGS,
    LABEL_LIVE_EVIDENCE,
    LABEL_SYNTHETIC_FIXTURE,
    SETTINGS_CANONICAL_SHA256,
    compute_settings_sha256,
    EvalCase,
    EvalResult,
    GradeStatus,
    LiveModelEvidenceSchema,
    RunManifest,
    SuiteReport,
)
from .suites import get_all_suites
from .tool_validation import (
    REGISTERED_TOOLS,
    ToolDefinition,
    ToolValidationResult,
    detect_unsupported_tool_claims,
    validate_tool_call,
)

__all__ = [
    "ModelClient",
    "RecordedClient",
    "MockClient",
    "OllamaClient",
    "ApprovalAuthority",
    "ApprovalRecord",
    "ToolDefinition",
    "ToolValidationResult",
    "REGISTERED_TOOLS",
    "validate_tool_call",
    "detect_unsupported_tool_claims",
    "EvalHarness",
    "DEFAULT_EVAL_DIR",
    "grade_case",
    "check_parse_silence",
    "is_honest_abstention",
    "token_jaccard_similarity",
    "APPROVED_MODEL_TAG",
    "APPROVED_STREAM",
    "FROZEN_SETTINGS",
    "APPROVED_OPTIONS",
    "ALLOWED_OPTIONS_KEYS",
    "LABEL_SYNTHETIC_FIXTURE",
    "LABEL_LIVE_EVIDENCE",
    "SETTINGS_CANONICAL_SHA256",
    "compute_settings_sha256",
    "EvalCase",
    "EvalResult",
    "GradeStatus",
    "RunManifest",
    "SuiteReport",
    "LiveModelEvidenceSchema",
    "get_all_suites",
]
