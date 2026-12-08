"""Tools Hub & 32 GitHub Repository Integration Subsystem.

Provides comprehensive cataloging, 14-point pedagogical profiles,
simulation demonstrations, and Kali disk storage preparation.
"""
from .models import (
    EpistemicStatus,
    InstallationStatus,
    ToolSource,
    RepositoryManifestRecord,
    DownloadManifest,
    KaliStoragePlanRecord,
    ToolDetail,
    DemonstrationRequest,
    DemonstrationResult,
    ToolsHubAuditRecord,
)
from .manifest import MANIFEST_DATA, build_download_manifest, validate_manifest
from .storage_plan import get_storage_plan_record, generate_setup_script
from .demonstration import DemonstrationEngine
from .service import ToolsHubService
from .adapter import (
    attach_tools_hub_to_app,
    attach_tools_hub_to_academy,
    attach_tools_hub_to_labs,
    attach_tools_hub_to_research,
)
from .routes import router as tools_hub_router

__all__ = [
    "EpistemicStatus",
    "InstallationStatus",
    "ToolSource",
    "RepositoryManifestRecord",
    "DownloadManifest",
    "KaliStoragePlanRecord",
    "ToolDetail",
    "DemonstrationRequest",
    "DemonstrationResult",
    "ToolsHubAuditRecord",
    "MANIFEST_DATA",
    "build_download_manifest",
    "validate_manifest",
    "get_storage_plan_record",
    "generate_setup_script",
    "DemonstrationEngine",
    "ToolsHubService",
    "attach_tools_hub_to_app",
    "attach_tools_hub_to_academy",
    "attach_tools_hub_to_labs",
    "attach_tools_hub_to_research",
    "tools_hub_router",
]
