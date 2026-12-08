"""Data models and schemas for MyCyberAI Cybersecurity Tools Hub.

Provides models for repository metadata, download manifests, Kali storage plans,
simulation demonstrations, and audit logs.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional, Literal
from pydantic import BaseModel, Field, ConfigDict


class EpistemicStatus(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    OBSERVED = "OBSERVED"
    TEACHING_TEXT_ONLY = "TEACHING_TEXT_ONLY"
    SIMULATED_EXAMPLE = "SIMULATED_EXAMPLE"
    EXPERIMENTALLY_VERIFIED = "EXPERIMENTALLY_VERIFIED"


class InstallationStatus(str, Enum):
    UNKNOWN = "UNKNOWN_NOT_MEASURED"
    INSTALLED_APT = "INSTALLED_APT"
    CUSTOM_READY = "CUSTOM_READY"
    NOT_INSTALLED = "NOT_INSTALLED"
    NOT_ELIGIBLE = "NOT_ELIGIBLE"


class ToolSource(str, Enum):
    GITHUB_REPO = "GITHUB_REPO"
    KALI_NATIVE = "KALI_NATIVE"


class RepositoryManifestRecord(BaseModel):
    """Manifest record for an individual GitHub cybersecurity tool repository."""
    repo_id: str
    name: str
    category: str
    official_repo_url: str
    pinned_revision: str  # tag or commit SHA
    license: str
    dependencies: str
    estimated_clone_mb: float
    estimated_build_mb: float
    estimated_total_mb: float
    kali_compatibility: str
    installation_method: str
    risk_classification: str
    suitability: str
    integration_priority: str
    available_teaching_docs: List[str] = Field(default_factory=list)
    rollback_instructions: str
    target_disk_path: str


class DownloadManifest(BaseModel):
    """Comprehensive verified download manifest for all 32 external repositories."""
    verification_state: str = "UNVERIFIED_CATALOG_DECLARATIONS"
    verification_reason: str = "No repository retrieved, checksum checked, installation observed or free space measured."
    manifest_version: str = "1.0.0"
    created_at: str
    target_mount_point: str = "/opt/mycyberai-tools"
    target_uuid: str = "8cdcb2b8-5395-451f-aded-b384454b6484"
    target_label: str = "MYCYBERAI_TOOLS"
    target_filesystem: str = "ext4"
    available_space_gb: float = 65.0
    total_estimated_storage_gb: float
    repository_count: int
    repositories: List[RepositoryManifestRecord] = Field(default_factory=list)


class KaliStoragePlanRecord(BaseModel):
    """Storage layout and UUID-based mounting plan for /opt/mycyberai-tools."""
    verification_state: str = "UNVERIFIED_DECLARATIVE_PLAN"
    capacity_is_estimated: bool = True
    mount_point: str = "/opt/mycyberai-tools"
    disk_uuid: str = "8cdcb2b8-5395-451f-aded-b384454b6484"
    filesystem: str = "ext4"
    label: str = "MYCYBERAI_TOOLS"
    allocated_disk_gb: float = 70.0
    free_space_gb: float = 65.0
    proposed_directories: List[str] = Field(default_factory=lambda: [
        "/opt/mycyberai-tools/repositories",
        "/opt/mycyberai-tools/environments",
        "/opt/mycyberai-tools/documentation",
        "/opt/mycyberai-tools/lab-fixtures",
        "/opt/mycyberai-tools/manifests",
        "/opt/mycyberai-tools/logs",
    ])
    fstab_mount_entry: str = "UUID=8cdcb2b8-5395-451f-aded-b384454b6484  /opt/mycyberai-tools  ext4  defaults,noatime,nodev  0  2"
    non_destructive_guarantees: List[str] = Field(default_factory=lambda: [
        "Do not run fdisk, gdisk, parted, or mkfs on /dev/sda or /dev/sdb",
        "Do not resize or reformat existing partitions",
        "Do not edit /etc/fstab automatically; present instructions for human operator review",
        "Keep existing Kali system disk (80.1 GiB) and restricted SSH accounts unchanged",
    ])


class ToolOption(BaseModel):
    flag: str
    description: str
    usage: str
    safety_notes: str


class OutputLineExplanation(BaseModel):
    line_number: int
    output_text: str
    explanation: str
    observation_type: str  # e.g., 'direct_observation', 'clue', 'caution'


class ToolDetail(BaseModel):
    """Complete tool profile for Tools Hub detailed view and learning tabs."""
    tool_id: str
    name: str
    source: ToolSource
    category: str
    category_display: str
    purpose: str
    official_repo_url: Optional[str] = None
    documentation_urls: List[str] = Field(default_factory=list)
    license: str
    dependencies: str
    installation_status: InstallationStatus
    installation_guide: str
    risk_classification: str
    suitability: str
    integration_priority: str
    estimated_storage_mb: float

    # Learn Tab
    prerequisites: List[str] = Field(default_factory=list)
    beginner_explanation: str
    intermediate_explanation: str
    advanced_explanation: str
    internal_mechanics: str
    defensive_applications: List[str] = Field(default_factory=list)
    legal_ethical_boundaries: str

    # Simplification Ladder
    xx_simplification: str  # Topic-root reset with everyday analogy
    xxx_eli5: str          # Extreme Explain Like I'm 5 metaphor

    # Demonstrate Tab
    safe_command_syntax: str
    options: List[ToolOption] = Field(default_factory=list)
    simulated_output: str
    output_lines: List[OutputLineExplanation] = Field(default_factory=list)
    troubleshooting: List[Dict[str, str]] = Field(default_factory=list)
    epistemic_status: EpistemicStatus = EpistemicStatus.SIMULATED_EXAMPLE

    # Live verification status
    is_live_verified: bool = False
    verification_notes: str = "Live Kali tool execution is not enabled. All demonstrations are safe simulations."


class DemonstrationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tool_id: str = Field(min_length=1,max_length=128,pattern=r'^[A-Za-z0-9_-]+$')
    level: Literal['standard','xx_simpler','xxx_eli5'] = 'standard'
    command_override: Optional[str] = Field(default=None,max_length=1024)


class DemonstrationResult(BaseModel):
    tool_id: str
    tool_name: str
    timestamp: str
    epistemic_status: EpistemicStatus
    level: str
    command: str
    simulated_output: str
    explanation: str
    line_by_line: List[OutputLineExplanation] = Field(default_factory=list)
    audit_id: str
    verification_state: str = "UNVERIFIED"
    verification_reason: str = "Generated simulation only; no actual experiment or authenticated review."


class ToolsHubAuditRecord(BaseModel):
    audit_id: str
    timestamp: str
    tool_id: str
    action: str
    epistemic_status: EpistemicStatus
    command: str
    operator: str = "local_learner"
    notes: str
    claimed_epistemic_status: str = ""
    verification_state: str = "UNVERIFIED"
    verification_reason: str = "Local audit text is not attributable execution evidence."
    reviewer_authenticated: bool = False
    provenance: str = "UNTRUSTED_LOCAL_AUDIT_FILE"
    source_line: Optional[int] = None
    source_sha256: str = ""
