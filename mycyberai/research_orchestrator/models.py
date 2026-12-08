"""Data models for Autonomous Cybersecurity Research & Reporting."""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field
import datetime
import uuid


class SourceType(str, Enum):
    OFFLINE_CACHE = "OFFLINE_CACHE"
    SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
    LOCAL_DOCUMENT = "LOCAL_DOCUMENT"
    OFFICIAL_ADVISORY_CACHE = "OFFICIAL_ADVISORY_CACHE"


class EvidenceConfidence(str, Enum):
    CONFIRMED_FACT = "CONFIRMED_FACT"
    INFERENCE = "INFERENCE"
    SIMULATION = "SIMULATION"
    UNVERIFIED_HYPOTHESIS = "UNVERIFIED_HYPOTHESIS"


class HumanReviewStatus(str, Enum):
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"


class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"


class EvidenceRecord(BaseModel):
    source_id: str
    original_doc_ref: str
    collected_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    content_hash: str
    source_type: SourceType
    extraction_method: str = "OFFLINE_EXTRACT"
    title: str
    excerpt: str
    confidence: EvidenceConfidence
    declared_confidence: Optional[EvidenceConfidence] = None
    limitations: str
    provenance_watermark: str = "[OFFLINE RESEARCH - LOCAL SOURCES ONLY]"


class ResearchFinding(BaseModel):
    claim_kind: str = "UNCLASSIFIED_LOCAL_CLAIM"
    finding_id: str
    claim: str
    confidence: EvidenceConfidence
    evidence_hashes: List[str] = Field(default_factory=list)
    reasoning: str
    uncertainty_notes: Optional[str] = None


class ContradictionRecord(BaseModel):
    topic: str
    claim_a: str
    source_a_ref: str
    claim_b: str
    source_b_ref: str
    resolution_or_uncertainty: str


class ResearchPlan(BaseModel):
    plan_id: str = Field(default_factory=lambda: f"plan-{uuid.uuid4().hex}")
    research_question: str
    stages: List[str] = Field(default_factory=list)
    approved_sources: List[str] = Field(default_factory=list)
    max_sources: int = 10
    timeout_seconds: int = 60
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class ResearchReport(BaseModel):
    report_id: str = Field(default_factory=lambda: f"rep-{uuid.uuid4().hex}")
    job_id: str
    research_objective: str
    executive_summary: str
    findings: List[ResearchFinding] = Field(default_factory=list)
    source_references: List[EvidenceRecord] = Field(default_factory=list)
    conflicting_evidence: List[ContradictionRecord] = Field(default_factory=list)
    confidence_and_limitations: str
    recommended_followups: List[str] = Field(default_factory=list)
    review_status: HumanReviewStatus = HumanReviewStatus.PENDING_REVIEW
    review_version: int = Field(default=0, ge=0)
    review_notes: Optional[str] = None
    reviewer_id: Optional[str] = None
    reviewed_at: Optional[str] = None
    report_hash: str = ""
    is_synthetic: bool = True
    watermark: str = "[OFFLINE BOUNDED RESEARCH - SYNTHETIC / LOCAL SOURCES ONLY]"
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class AuditEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"audit-{uuid.uuid4().hex}")
    job_id: Optional[str] = None
    actor: str = "orchestrator"
    action: str
    details: Dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class ResearchJob(BaseModel):
    job_id: str = Field(default_factory=lambda: f"job-{uuid.uuid4().hex}")
    research_question: str
    status: JobStatus = JobStatus.QUEUED
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    expires_at: Optional[str] = None
    retry_count: int = 0
    max_retries: int = 2
    error_message: Optional[str] = None
    plan: Optional[ResearchPlan] = None
    report: Optional[ResearchReport] = None
    cancel_requested: bool = False
    audit_events: List[AuditEvent] = Field(default_factory=list)
