"""MyCyberAI Release Engineering & Final Audit Framework.

Phase 15: Prepares release-readiness verification, deterministic multi-suite test
orchestration, automated security audit analysis, fail-closed release manifests,
offline recovery & rollback procedures, and reproducible final review checklists.
"""

from .models import (
    ReleaseState, SeverityLevel, AuditFindingStatus,
    SecurityAuditFinding, TestRunResult, PhaseIntegrationRecord,
    RollbackRecord, ChecklistItem, ReleaseManifest
)
from .orchestrator import TestOrchestrator
from .audit import SecurityAuditor
from .rollback import RollbackManager
from .checklist import FINAL_AUDIT_CHECKLIST, FinalAuditChecklistManager
from .manifest import KNOWN_PHASE_COMMITS, ReleaseManifestBuilder
from .routes import router as release_router
from .adapter import (
    attach_release_engineering_to_app, attach_release_to_academy,
    attach_release_to_investigation, attach_release_to_supervised,
    attach_release_to_android, attach_release_to_research,
    attach_release_to_training, attach_release_to_mobile
)

__version__ = "1.0.0"

__all__ = [
    "ReleaseState", "SeverityLevel", "AuditFindingStatus",
    "SecurityAuditFinding", "TestRunResult", "PhaseIntegrationRecord",
    "RollbackRecord", "ChecklistItem", "ReleaseManifest",
    "TestOrchestrator", "SecurityAuditor", "RollbackManager",
    "FINAL_AUDIT_CHECKLIST", "FinalAuditChecklistManager",
    "KNOWN_PHASE_COMMITS", "ReleaseManifestBuilder",
    "release_router",
    "attach_release_engineering_to_app", "attach_release_to_academy",
    "attach_release_to_investigation", "attach_release_to_supervised",
    "attach_release_to_android", "attach_release_to_research",
    "attach_release_to_training", "attach_release_to_mobile"
]
