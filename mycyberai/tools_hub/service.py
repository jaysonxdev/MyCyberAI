"""Tools Hub Aggregator and Service Layer.

Unifies GitHub 32-project catalog and Kali native tool catalog into comprehensive
profiles with multi-level explanations, simplification ladders, and simulated demonstrations.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Any
from mycyberai.github_catalog import (
    CATALOG as GITHUB_CATALOG,
    KaliAvailability,
    ToolCategory,
)
from mycyberai.catalog import TOOLS as KALI_CORE_TOOLS
from mycyberai.tool_explorer import TOOL_PROFILES as KALI_PROFILES
from .models import (
    DemonstrationRequest,
    DemonstrationResult,
    DownloadManifest,
    EpistemicStatus,
    InstallationStatus,
    KaliStoragePlanRecord,
    OutputLineExplanation,
    ToolDetail,
    ToolOption,
    ToolSource,
    ToolsHubAuditRecord,
)
from .manifest import MANIFEST_DATA, build_download_manifest
from .storage_plan import get_storage_plan_record
from .demonstration import DemonstrationEngine


CATEGORY_DISPLAY_NAMES: Dict[str, str] = {
    "reverse_engineering_and_binary_exploitation": "Reverse Engineering & Binary Exploitation",
    "malware_analysis_and_detection_engineering": "Malware Analysis & Detection Engineering",
    "network_security_and_packet_forensics": "Network Security & Packet Forensics",
    "web_app_and_api_security": "Web App & API Security",
    "android_and_mobile_security": "Android & Mobile Security",
    "active_directory_security": "Active Directory Security",
    "firmware_and_embedded_security": "Firmware & Embedded Security",
    "cloud_and_container_security": "Cloud & Container Security",
    "digital_forensics_and_incident_response": "Digital Forensics & Incident Response",
    "threat_intelligence_and_osint": "Threat Intelligence & OSINT",
    "ai_assisted_cybersecurity_research": "AI-Assisted Cybersecurity Research",
    "Networking": "Networking & Protocols",
    "Reverse engineering": "Reverse Engineering",
    "Firmware": "Firmware & Embedded",
    "Forensics": "Digital Forensics",
    "Malware analysis": "Malware Analysis",
    "Static analysis": "Static Analysis",
}


class ToolsHubService:
    """Core service for discovering, inspecting, demonstrating, and managing security tools."""

    def __init__(self, demo_engine: Optional[DemonstrationEngine] = None):
        self.demo_engine = demo_engine or DemonstrationEngine()

    def list_all_tools(
        self,
        query: Optional[str] = None,
        category: Optional[str] = None,
        source: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return a filtered summary list of all available tools across GitHub and Kali catalogs."""
        results: List[Dict[str, Any]] = []

        # 1. Ingest GitHub 32 Repositories
        for tid, entry in GITHUB_CATALOG.items():
            manifest_info = MANIFEST_DATA.get(tid, {})
            inst_status = InstallationStatus.UNKNOWN.value

            rec = {
                "id": tid,
                "name": entry.name,
                "source": ToolSource.GITHUB_REPO.value,
                "category": entry.category.value,
                "category_display": CATEGORY_DISPLAY_NAMES.get(entry.category.value, entry.category.value),
                "purpose": entry.purpose,
                "official_repo_url": entry.official_repo_url,
                "license": entry.license,
                "dependencies": entry.dependencies,
                "installation_status": inst_status,
                "risk_classification": entry.risk_classification.value,
                "suitability": entry.suitability.value,
                "integration_priority": entry.integration_priority.value,
                "estimated_storage_mb": manifest_info.get("estimated_total_mb", 250.0),
                "is_live_verified": False,
            }
            results.append(rec)

        # 2. Ingest Kali Native Tools from Core Catalog
        for core in KALI_CORE_TOOLS:
            cid = core["id"]
            # Avoid duplicate if already covered under GitHub catalog with richer metadata
            if cid in GITHUB_CATALOG:
                continue

            rec = {
                "id": cid,
                "name": core["name"],
                "source": ToolSource.KALI_NATIVE.value,
                "category": core["category"],
                "category_display": CATEGORY_DISPLAY_NAMES.get(core["category"], core["category"]),
                "purpose": core["description"],
                "official_repo_url": core.get("docs"),
                "license": "Open Source / Kali Standard",
                "dependencies": "Standard Kali Linux distribution package",
                "installation_status": InstallationStatus.UNKNOWN.value,
                "risk_classification": "SAFE_STATIC_READONLY",
                "suitability": "OFFLINE_ANALYSIS",
                "integration_priority": "P1",
                "estimated_storage_mb": 50.0,
                "is_live_verified": False,
            }
            results.append(rec)

        # 3. Apply Filtering
        filtered = []
        q = (query or "").strip().lower()
        cat = (category or "").strip().lower()
        src = (source or "").strip().upper()
        stat = (status or "").strip().upper()

        for t in results:
            if src and t["source"] != src:
                continue
            if stat and t["installation_status"] != stat:
                continue
            if cat and cat != "all":
                t_cat = t["category"].lower()
                if cat != t_cat:
                    continue
            if q:
                searchable = f"{t['id']} {t['name']} {t['purpose']} {t['category']} {t['dependencies']}".lower()
                if q not in searchable:
                    continue
            filtered.append(t)

        return filtered

    def get_tool_detail(self, tool_id: str) -> Optional[ToolDetail]:
        """Build deep 14-point profile for a specific tool."""
        # Check GitHub catalog first
        if tool_id in GITHUB_CATALOG:
            entry = GITHUB_CATALOG[tool_id]
            meta = MANIFEST_DATA.get(tool_id, {})
            profile = KALI_PROFILES.get(tool_id)

            inst_status = InstallationStatus.UNKNOWN

            # Generate pedagogical explanations & simplification ladder
            beginner = (
                f"{entry.name} is a cybersecurity tool used in {CATEGORY_DISPLAY_NAMES.get(entry.category.value, entry.category.value)}. "
                f"Its main purpose is: {entry.purpose}"
            )
            intermediate = (
                f"When conducting security analysis with {entry.name}, practitioners use it to inspect, triage, "
                f"or evaluate target artifacts without triggering unwanted side-effects. It relies on {entry.dependencies}."
            )
            advanced = (
                f"Architecturally, {entry.name} operates under the {entry.risk_classification.value} classification. "
                f"Integration priority is {entry.integration_priority.value} with suitability designated as {entry.suitability.value}."
            )
            mechanics = (
                f"Internal operations rely on {entry.dependencies}. For static analysis, the tool parses file headers, "
                f"symbol tables, or pattern databases offline. Memory and execution boundaries are strictly enforced."
            )

            xx_simp = (
                f"💡 **Simplified Concept (x.x):** Think of {entry.name} as a specialized magnifying glass or diagnostic scanner. "
                f"Instead of taking an engine apart while it is running, it lets you inspect the blueprints safely on a desk."
            )
            xxx_eli5 = (
                f"🧸 **Explain Like I'm 5 (x.x.x):** {entry.name} is like a secret-agent toy scanner that tells you what "
                f"is inside a closed mystery box without opening it up!"
            )

            options = []
            sim_output = f"[SIMULATED OUTPUT - not executed]\n# Safe offline demonstration profile for {entry.name}\n$ {tool_id} --version\n{entry.name} offline education build"
            out_lines = [
                OutputLineExplanation(
                    line_number=1,
                    output_text=f"{entry.name} offline education build",
                    explanation=f"Confirms offline pedagogical mock for {entry.name}.",
                    observation_type="direct_observation"
                )
            ]
            troubleshooting = [
                {
                    "error": "Command not found or package missing",
                    "cause": "The repository is registered in the catalog but has not been downloaded to /opt/mycyberai-tools.",
                    "solution": f"Review the installation manifest instructions: {meta.get('installation_method', 'manual')}",
                }
            ]

            # Enrich from existing Kali profile if present
            if profile:
                beginner = f"{profile.name}: {profile.purpose}"
                safe_cmd = profile.safe_command_syntax
                sim_output = profile.simulated_output
                options = [
                    ToolOption(
                        flag=o.flag,
                        description=o.description,
                        usage=o.usage,
                        safety_notes=o.safety_notes
                    )
                    for o in profile.options
                ]
                troubleshooting = profile.troubleshooting
            else:
                safe_cmd = f"{tool_id} --help"

            return ToolDetail(
                tool_id=tool_id,
                name=entry.name,
                source=ToolSource.GITHUB_REPO,
                category=entry.category.value,
                category_display=CATEGORY_DISPLAY_NAMES.get(entry.category.value, entry.category.value),
                purpose=entry.purpose,
                official_repo_url=entry.official_repo_url,
                documentation_urls=meta.get("available_teaching_docs", [entry.official_repo_url]),
                license=entry.license,
                dependencies=entry.dependencies,
                installation_status=inst_status,
                installation_guide=meta.get("installation_method", "manual"),
                risk_classification=entry.risk_classification.value,
                suitability=entry.suitability.value,
                integration_priority=entry.integration_priority.value,
                estimated_storage_mb=meta.get("estimated_total_mb", 250.0),
                prerequisites=["Access to authorized lab environment", f"Runtime dependencies: {entry.dependencies}"],
                beginner_explanation=beginner,
                intermediate_explanation=intermediate,
                advanced_explanation=advanced,
                internal_mechanics=mechanics,
                defensive_applications=[f"Defensive triage and inspection: {entry.purpose}"],
                legal_ethical_boundaries="Authorized laboratory and educational inspection only. Never target unapproved external networks.",
                xx_simplification=xx_simp,
                xxx_eli5=xxx_eli5,
                safe_command_syntax=safe_cmd,
                options=options,
                simulated_output=sim_output,
                output_lines=out_lines,
                troubleshooting=troubleshooting,
                epistemic_status=EpistemicStatus.SIMULATED_EXAMPLE,
                is_live_verified=False,
                verification_notes="Live execution disabled. Offline demonstration simulated.",
            )

        # Check Kali native profiles
        if tool_id in KALI_PROFILES:
            kp = KALI_PROFILES[tool_id]
            core = next((c for c in KALI_CORE_TOOLS if c["id"] == tool_id), {})

            return ToolDetail(
                tool_id=tool_id,
                name=kp.name,
                source=ToolSource.KALI_NATIVE,
                category=kp.category,
                category_display=CATEGORY_DISPLAY_NAMES.get(kp.category, kp.category),
                purpose=kp.purpose,
                official_repo_url=core.get("docs"),
                documentation_urls=kp.documentation_references,
                license="GPL-3.0 / Open Source",
                dependencies="Kali Linux distribution standard binary",
                installation_status=InstallationStatus.UNKNOWN,
                installation_guide=f"sudo apt update && sudo apt install -y {tool_id}",
                risk_classification="SAFE_STATIC_READONLY",
                suitability="OFFLINE_ANALYSIS",
                integration_priority="P1",
                estimated_storage_mb=50.0,
                prerequisites=kp.prerequisites,
                beginner_explanation=f"{kp.name}: {kp.purpose}",
                intermediate_explanation=f"Used in defensive workflows for {kp.category}. Command syntax: {kp.safe_command_syntax}",
                advanced_explanation="Operates via system calls or offline artifact parsing.",
                internal_mechanics="Parses binary headers, network packets, or memory artifacts deterministically.",
                defensive_applications=kp.defensive_applications,
                legal_ethical_boundaries="Authorized lab exercises only. Never probe unauthorized networks or unowned files.",
                xx_simplification=f"💡 **Simplified Concept (x.x):** {kp.name} reads clues from files or packets safely without running unknown code.",
                xxx_eli5=f"🧸 **Explain Like I'm 5 (x.x.x):** {kp.name} is a friendly detective helper that checks clues for you!",
                safe_command_syntax=kp.safe_command_syntax,
                options=[
                    ToolOption(
                        flag=o.flag,
                        description=o.description,
                        usage=o.usage,
                        safety_notes=o.safety_notes
                    )
                    for o in kp.options
                ],
                simulated_output=kp.simulated_output,
                output_lines=[
                    OutputLineExplanation(
                        line_number=1,
                        output_text="Simulated tool output",
                        explanation="Synthetic demonstration output line.",
                        observation_type="direct_observation"
                    )
                ],
                troubleshooting=kp.troubleshooting,
                epistemic_status=EpistemicStatus.SIMULATED_EXAMPLE,
                is_live_verified=False,
                verification_notes="Live execution disabled. Offline demonstration simulated.",
            )

        return None

    def execute_demonstration(self, req: DemonstrationRequest) -> DemonstrationResult:
        """Run simulated demonstration and record audit event."""
        detail = self.get_tool_detail(req.tool_id)
        name = detail.name if detail else req.tool_id
        return self.demo_engine.execute_demonstration(
            tool_id=req.tool_id,
            tool_name=name,
            level=req.level,
            command_override=req.command_override,
        )

    def get_storage_plan(self) -> KaliStoragePlanRecord:
        """Retrieve Kali tools storage plan."""
        return get_storage_plan_record()

    def get_download_manifest(self) -> DownloadManifest:
        """Retrieve the declared download plan for all 32 tools."""
        return build_download_manifest()

    def get_audit_history(self, tool_id: Optional[str] = None, limit: int = 50) -> List[ToolsHubAuditRecord]:
        """Retrieve audit log history."""
        return self.demo_engine.list_audit_history(tool_id=tool_id, limit=limit)
