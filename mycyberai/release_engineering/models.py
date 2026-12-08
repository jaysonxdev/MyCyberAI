"""Data models for Phase 15: Release Engineering & Final Audit Framework.

Provides structured models for:
- Release progression states (FEATURE_BUILT, INTEGRATED, TESTED, AUDITED, RELEASE_APPROVED).
- Automated security audit findings and severity levels.
- Deterministic test execution receipts and skipped test inventories.
- Subsystem integration tracking across Phases 8-15.
- Offline rollback records and procedures.
- Release manifests and final audit checklists.
"""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field
import datetime
import uuid


class ReleaseState(str, Enum):
    FEATURE_BUILT = "FEATURE_BUILT"
    INTEGRATED = "INTEGRATED"
    TESTED = "TESTED"
    AUDITED = "AUDITED"
    RELEASE_APPROVED = "RELEASE_APPROVED"


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class AuditFindingStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    RESOLVED = "RESOLVED"
    OBSERVATION = "OBSERVATION"
    UNKNOWN = "UNKNOWN"
    MITIGATED = "MITIGATED"


class SecurityAuditFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: f"SEC-{uuid.uuid4().hex[:6].upper()}")
    category: str
    severity: SeverityLevel
    title: str
    location: str
    description: str
    remediation: str
    status: AuditFindingStatus = AuditFindingStatus.OBSERVATION
    inspection_kind: str = "STATIC_INSPECTION_NOT_EXECUTION"
    evidence: Dict[str, Any] = Field(default_factory=dict)
    discovered_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class TestRunResult(BaseModel):
    run_id: str = Field(default_factory=lambda: f"run-{uuid.uuid4().hex[:8]}")
    suite_name: str
    runner_type: str  # python, dart, js, qa, security
    command: str
    commit_hash: str
    environment: str = "UNREPORTED"
    verification_status: str = "UNVERIFIED_SELF_REPORT"
    execution_kind: str = "REPORTED_NOT_OBSERVED"
    artifacts: List[Dict[str, str]] = Field(default_factory=list)
    duration_seconds: float
    exit_code: int
    total_tests: int
    passed_tests: int
    failed_tests: int
    skipped_tests: int
    skipped_test_names: List[str] = Field(default_factory=list)
    failure_details: List[str] = Field(default_factory=list)
    executed_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class PhaseIntegrationRecord(BaseModel):
    phase_number: int
    phase_name: str
    feature_branch: str
    source_commit: str
    worktree_path: str
    current_state: ReleaseState
    test_count: int = 0
    pass_count: int = 0
    fail_count: int = 0
    skip_count: int = 0
    security_findings_count: int = 0
    human_review_status: str = "PENDING_MAX_AUDIT"
    real_model_validation: str = "NOT_RUN"
    browser_validation: str = "NOT_RUN"
    android_validation: str = "NOT_RUN"
    release_blockers: List[str] = Field(default_factory=list)


class RollbackRecord(BaseModel):
    rollback_id: str = Field(default_factory=lambda: f"rbk-{uuid.uuid4().hex[:6]}")
    subsystem: str  # config, db_schema, model_registry, learning_progress, research_jobs, mobile_profile
    target_version: str
    backup_reference: str
    procedure_steps: List[str]
    verification_hash: str
    execution_mode: str = "SIMULATED_PLAN_NOT_EXECUTED"
    outcome: str = "PLAN_ONLY"
    actor_authenticated: bool = False
    evidence: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class ChecklistItem(BaseModel):
    item_id: str
    criterion: str
    category: str
    status: str = "PENDING"  # PASS, FAIL, PENDING, WAIVED
    evidence: str = ""
    assigned_auditor: str = "Codex / Max"


class ReleaseManifest(BaseModel):
    manifest_id: str = Field(default_factory=lambda: f"REL-MANIFEST-{uuid.uuid4().hex[:8].upper()}")
    generated_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    target_version: str = "v1.0.0-rc1"
    base_commit: str
    active_commit: str
    phase_records: Dict[str, PhaseIntegrationRecord]
    test_runs: List[TestRunResult]
    security_findings: List[SecurityAuditFinding]
    dependency_versions: Dict[str, str]
    build_artifacts: List[Dict[str, Any]]
    rollback_inventory: List[RollbackRecord]
    readiness_decision: str = "REJECTED_FOR_DEPLOYMENT_PENDING_INTEGRATION_AND_MAX_AUDIT"
    required_approvals: List[str] = Field(
        default_factory=lambda: [
            "Codex Sequential Integration Verification",
            "Max Independent Security and Code Audit",
            "Operator Release Sign-Off"
        ]
    )
    is_release_approved: bool = False
