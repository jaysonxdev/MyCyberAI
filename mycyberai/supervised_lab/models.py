"""Domain models for the Supervised Cybersecurity Lab (Phase 10).

Defines structured authorization contracts, risk classifications, scopes,
append-only audit structures, proposals, and simulation results.
"""

from __future__ import annotations

import enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SessionStatus(str, enum.Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"
    TERMINATED = "TERMINATED"


class RiskClassification(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ApprovalStatus(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    CONSUMED = "CONSUMED"


class AuditAction(str, enum.Enum):
    SESSION_CREATED = "SESSION_CREATED"
    SESSION_PAUSED = "SESSION_PAUSED"
    SESSION_RESUMED = "SESSION_RESUMED"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    SESSION_CANCELLED = "SESSION_CANCELLED"
    SESSION_TERMINATED = "SESSION_TERMINATED"
    ACTION_PROPOSED = "ACTION_PROPOSED"
    SCOPE_CHECK_PASSED = "SCOPE_CHECK_PASSED"
    SCOPE_CHECK_FAILED = "SCOPE_CHECK_FAILED"
    APPROVAL_GRANTED = "APPROVAL_GRANTED"
    APPROVAL_DENIED = "APPROVAL_DENIED"
    APPROVAL_REVOKED = "APPROVAL_REVOKED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    REPLAY_ATTEMPT_BLOCKED = "REPLAY_ATTEMPT_BLOCKED"
    SIMULATION_EXECUTED = "SIMULATION_EXECUTED"
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    ERROR = "ERROR"


class TargetScope(BaseModel):
    """Explicitly authorized boundary for a supervised lab exercise."""
    allowed_hosts: List[str] = Field(default_factory=list)  # e.g. ["internal-linux-node-1", "192.0.2.10"]
    allowed_cidrs: List[str] = Field(default_factory=list)  # e.g. ["192.0.2.0/24"]
    allowed_ports: List[int] = Field(default_factory=list)  # e.g. [22, 80, 443, 8080]
    allowed_paths: List[str] = Field(default_factory=list)  # e.g. ["/etc/nginx/", "/var/log/mock/"]
    forbidden_targets: List[str] = Field(default_factory=list)  # e.g. ["*", "external", "169.254.169.254"]


class PredefinedAction(BaseModel):
    """Template for a permissible educational simulated action."""
    action_type: str  # e.g. "fs_list", "perm_check", "net_sockets", "config_read", "http_request", "log_grep"
    title: str
    description: str
    target: str
    command_preview: str
    risk_level: RiskClassification = RiskClassification.LOW
    parameters: Dict[str, Any] = Field(default_factory=dict)
    simplification_levels: List[str] = Field(default_factory=list)


class ExerciseDefinition(BaseModel):
    """Complete specification of an authorized practical cybersecurity exercise."""
    exercise_id: str
    title: str
    category: str
    description: str
    difficulty: str  # beginner, intermediate, advanced
    scope: TargetScope
    learning_objectives: List[str]
    allowed_action_types: List[str]
    predefined_actions: List[PredefinedAction] = Field(default_factory=list)


class LabSession(BaseModel):
    """Persistent state of a supervised cybersecurity lab session."""
    session_id: str
    user_id: str
    exercise_id: str
    exercise_title: str
    status: SessionStatus = SessionStatus.ACTIVE
    execution_mode: str = "SIMULATION_ONLY"
    scope: TargetScope
    created_at: str
    expires_at: str
    updated_at: str
    action_count: int = 0
    max_actions: int = 50
    rate_limit_per_minute: int = 15
    active_proposal_id: Optional[str] = None


class ActionProposal(BaseModel):
    """A specific practical action proposed for user review and explicit approval."""
    proposal_id: str
    session_id: str
    user_id: str
    exercise_id: str
    action_type: str
    title: str
    command_preview: str
    target: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    action_hash: str  # Canonical SHA-256 of immutable proposal fields, command and lifetime
    risk_level: RiskClassification
    created_at: str
    valid_until: str  # Expiry timestamp
    approval_status: ApprovalStatus = ApprovalStatus.PENDING
    approval_token: Optional[str] = None  # Single-use authorization nonce
    decision_reason: Optional[str] = None
    decided_at: Optional[str] = None


class SimulationResult(BaseModel):
    """Safe, synthetic simulation output resulting from an authorized action."""
    execution_id: str
    proposal_id: str
    session_id: str
    action_type: str
    command_executed: str
    status: str  # SUCCESS, FAILED
    simulated_output: str  # Inert fixture with simulation banner
    return_code: int = 0
    duration_ms: int = 45
    executed_at: str


class AuditRecord(BaseModel):
    """An immutable, cryptographically chained audit journal entry."""
    audit_id: str
    sequence_number: int
    timestamp: str
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    action: AuditAction
    correlation_id: str
    reason_code: str
    details: Dict[str, Any] = Field(default_factory=dict)
    previous_hash: str
    entry_hash: str


class AuditVerificationResult(BaseModel):
    """Report produced by cryptographically verifying the audit chain."""
    total_records: int
    is_valid: bool
    tampered: bool
    tampered_sequence_number: Optional[int] = None
    mismatch_details: Optional[str] = None
    verified_at: str
