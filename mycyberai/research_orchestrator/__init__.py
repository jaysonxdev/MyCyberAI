"""MyCyberAI Autonomous Cybersecurity Research & Reporting Subsystem.

Phase 12: Bounded, offline-first research orchestration using approved local
evidence sources and synthetic fixtures. Zero live browsing, zero external
network activity, zero autonomous host execution.
"""

from .models import (
    SourceType, EvidenceConfidence, HumanReviewStatus, JobStatus,
    EvidenceRecord, ResearchFinding, ContradictionRecord, ResearchPlan,
    ResearchReport, AuditEvent, ResearchJob
)
from .provenance import (
    hash_content, sanitize_untrusted_text, verify_evidence_integrity,
    validate_report_citations, compute_report_hash
)
from .sources import (
    get_all_approved_sources, get_source_by_id, search_sources
)
from .agents import (
    ResearchPlannerAgent, EvidenceExtractorAgent, ContradictionDetectorAgent,
    TechnicalAnalystAgent, ReportDrafterAgent, IndependentValidatorAgent
)
from .queue import ResearchJobQueue
from .orchestrator import ResearchOrchestrator
from .routes import router as research_router
from .adapter import (
    attach_research_to_app, attach_research_to_academy,
    attach_research_to_investigation, attach_research_to_supervised,
    attach_research_to_android
)

__version__ = "1.0.0"

__all__ = [
    "SourceType", "EvidenceConfidence", "HumanReviewStatus", "JobStatus",
    "EvidenceRecord", "ResearchFinding", "ContradictionRecord", "ResearchPlan",
    "ResearchReport", "AuditEvent", "ResearchJob",
    "hash_content", "sanitize_untrusted_text", "verify_evidence_integrity",
    "validate_report_citations", "compute_report_hash",
    "get_all_approved_sources", "get_source_by_id", "search_sources",
    "ResearchPlannerAgent", "EvidenceExtractorAgent", "ContradictionDetectorAgent",
    "TechnicalAnalystAgent", "ReportDrafterAgent", "IndependentValidatorAgent",
    "ResearchJobQueue", "ResearchOrchestrator",
    "research_router", "attach_research_to_app",
    "attach_research_to_academy", "attach_research_to_investigation",
    "attach_research_to_supervised", "attach_research_to_android"
]
