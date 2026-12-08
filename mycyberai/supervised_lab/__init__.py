"""Supervised Cybersecurity Lab package for MyCyberAI (Phase 10).

Provides a fail-closed, simulation-only practical cybersecurity lab framework
with explicit human approval controls, target scope validation, append-only
cryptographic audit chaining, and offline synthetic execution.
"""

from .models import (
    SessionStatus,
    RiskClassification,
    ApprovalStatus,
    AuditAction,
    TargetScope,
    PredefinedAction,
    ExerciseDefinition,
    LabSession,
    ActionProposal,
    SimulationResult,
    AuditRecord,
    AuditVerificationResult,
)
from .exercises import (
    get_all_exercises,
    get_exercise,
    SIMULATION_BANNER,
    EXERCISE_CATALOG,
    SIMULATED_FIXTURES,
)
from .audit import AuditJournal
from .approval import (
    ApprovalManager,
    ScopeViolationError,
    ApprovalExpiredError,
    ApprovalRevokedError,
    ApprovalReplayError,
    ApprovalMismatchError,
)
from .simulator import SimulationEngine
from .session import (
    LabSessionManager,
    SessionExpiredError,
    SessionTerminatedError,
    RateLimitExceededError,
    ActionLimitExceededError,
)
from .adaptive import SupervisedLabTutor
from .progress import SupervisedLabStore
from .adapter import (
    attach_supervised_to_app,
    create_standalone_supervised_app,
    AcademySupervisedBridge,
    InvestigationSupervisedBridge,
)

__all__ = [
    "SessionStatus",
    "RiskClassification",
    "ApprovalStatus",
    "AuditAction",
    "TargetScope",
    "PredefinedAction",
    "ExerciseDefinition",
    "LabSession",
    "ActionProposal",
    "SimulationResult",
    "AuditRecord",
    "AuditVerificationResult",
    "get_all_exercises",
    "get_exercise",
    "SIMULATION_BANNER",
    "EXERCISE_CATALOG",
    "SIMULATED_FIXTURES",
    "AuditJournal",
    "ApprovalManager",
    "ScopeViolationError",
    "ApprovalExpiredError",
    "ApprovalRevokedError",
    "ApprovalReplayError",
    "ApprovalMismatchError",
    "SimulationEngine",
    "LabSessionManager",
    "SessionExpiredError",
    "SessionTerminatedError",
    "RateLimitExceededError",
    "ActionLimitExceededError",
    "SupervisedLabTutor",
    "SupervisedLabStore",
    "attach_supervised_to_app",
    "create_standalone_supervised_app",
    "AcademySupervisedBridge",
    "InvestigationSupervisedBridge",
]
