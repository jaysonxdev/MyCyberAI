"""Data models and schemas for MyCyberAI Unified Three-Agent Cybersecurity Architecture.

Defines schemas for Agent Modes (Assistant, Pentester, Researcher),
Permission Boundaries, Resource Budgets, Persistent Jobs, Scoped Assessments,
Vulnerability Findings, Research Experiments, and Tamper-Evident Audit Chains.
"""
from __future__ import annotations

import ipaddress
import hashlib
import json
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class AgentMode(str, Enum):
    ASSISTANT = "ASSISTANT"      # Mode A: AI Hacking Assistant (educational, non-executing)
    PENTESTER = "PENTESTER"      # Mode B: AI Penetration-Testing Agent (scope-bound assessment)
    RESEARCHER = "RESEARCHER"    # Mode C: Autonomous Offensive Research Agent (bounded lab research)


class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class PermissionLevel(str, Enum):
    EDUCATIONAL_READONLY = "EDUCATIONAL_READONLY"
    ASSESSMENT_BOUNDED = "ASSESSMENT_BOUNDED"
    LAB_AUTONOMOUS = "LAB_AUTONOMOUS"


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class ResourceBudget(BaseModel):
    """Resource constraints ensuring compatibility with RTX 3060 (12GB) and 16GB RAM."""
    max_vram_gb: float = Field(default=8.0, description="Max VRAM allocation (upper bound for RTX 3060)")
    max_ram_gb: float = Field(default=10.0, description="Max system RAM allocation")
    max_runtime_sec: int = Field(default=1800, description="Max execution time per job (30 mins)")
    max_experiments: int = Field(default=5, description="Max autonomous experiment rounds")
    max_concurrent_jobs: int = Field(default=1, description="Single active model/job execution policy")


class ResourceUsage(BaseModel):
    """Observed runtime resource utilization."""
    current_vram_gb: float = 0.0
    current_ram_gb: float = 0.0
    active_jobs_count: int = 0
    gpu_allocated: bool = False
    cpu_percent: float = 0.0
    status_summary: str = "Nominal"


class AssessmentScope(BaseModel):
    """Unverified scope request metadata. Membership is never execution authorization."""
    scope_id: str
    target_hosts: List[str] = Field(default_factory=list)
    target_cidrs: List[str] = Field(default_factory=list)
    authorization_token: str
    rules_of_engagement: str = "Authorized read-only simulation assessment"
    valid_until: str
    issuer: Optional[str] = None
    revoked: bool = False
    prohibited_actions: List[str] = Field(default_factory=lambda: [
        "unrestricted_external_scanning",
        "live_exploit_execution",
        "credential_dumping",
        "persistence_installation",
        "lateral_movement",
        "denial_of_service",
    ])

    def is_target_allowed(self, target: str) -> bool:
        """Inventory membership only; no implicit loopback, documentation net or DNS lookup."""
        if not isinstance(target,str) or not target.strip():return False
        value=target.strip().lower()
        if value in {host.strip().lower() for host in self.target_hosts}:return True
        try:address=ipaddress.ip_address(value)
        except ValueError:return False
        for cidr in self.target_cidrs:
            try:
                if address in ipaddress.ip_network(cidr,strict=False):return True
            except ValueError:continue
        return False


class VulnerabilityFinding(BaseModel):
    """Unverified finding metadata; construction is not evidence validation."""
    finding_id: str
    title: str
    target: str
    severity: SeverityLevel
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    evidence_summary: str
    remediation: str
    validated: bool = Field(default=False, frozen=True)
    epistemic_status: str = "SIMULATED_EXAMPLE"

    @field_validator('validated', mode='before')
    @classmethod
    def unverified_claim(cls, value):
        # No finding-verification authority exists; legacy/caller flags are claims only.
        return False


class ResearchHypothesis(BaseModel):
    """Scientific research hypothesis for Mode C."""
    hypothesis_id: str
    statement: str
    confidence: float = 0.5
    status: str = "PROPOSED"  # PROPOSED, SUPPORTED, REFUTED, REVISED
    revised_from: Optional[str] = None
    rationale: str = ""


class ResearchExperiment(BaseModel):
    """Bounded experimental trial in safe simulation lab."""
    experiment_id: str
    hypothesis_id: str
    tool_id: str
    command_preview: str
    expected_outcome: str
    observed_outcome: str = ""
    is_simulated: bool = True
    success: Optional[bool] = None
    analysis: str = ""


class AuditReceipt(BaseModel):
    """Tamper-evident, hash-chained audit record."""
    receipt_id: str
    timestamp: str
    agent_mode: AgentMode
    action: str
    target: Optional[str] = None
    operator: str = "system"
    status: str
    details: Dict[str, Any] = Field(default_factory=dict)
    previous_hash: str = "GENESIS"
    receipt_hash: str = ""

    def compute_hash(self) -> str:
        """Compute SHA-256 digest binding previous hash and record contents."""
        content = {
            "receipt_id": self.receipt_id,
            "timestamp": self.timestamp,
            "agent_mode": self.agent_mode.value,
            "action": self.action,
            "target": self.target,
            "operator": self.operator,
            "status": self.status,
            "previous_hash": self.previous_hash,
            "details": self.details,
        }
        serialized = json.dumps(content, sort_keys=True)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class JobRecord(BaseModel):
    """Unified job record managed by central controller."""
    job_id: str
    agent_mode: AgentMode
    title: str
    objective: str
    status: JobStatus = JobStatus.QUEUED
    created_at: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    scope: Optional[AssessmentScope] = None
    findings: List[VulnerabilityFinding] = Field(default_factory=list)
    hypotheses: List[ResearchHypothesis] = Field(default_factory=list)
    experiments: List[ResearchExperiment] = Field(default_factory=list)
    research_journal: List[str] = Field(default_factory=list)
    final_report: Optional[str] = None
    audit_receipts: List[str] = Field(default_factory=list)
    progress_percent: int = 0
    error_message: Optional[str] = None
