"""Educational & Subsystem Integration Adapter for Research Orchestrator.

Provides standalone mounting utilities and bridges to Phase 8 (Kali Academy),
Phase 9 (Investigation Lab), Phase 10 (Supervised Lab), and Phase 11 (Android Academy)
without modifying protected integration files.
"""

from typing import Dict, Any, List
from fastapi import FastAPI
from .routes import router as research_router
from .sources import get_all_approved_sources


def attach_research_to_app(app: FastAPI, db_path: str = None) -> None:
    """Mount the Research Orchestrator routes onto the FastAPI application."""
    from .queue import ResearchJobQueue
    from .orchestrator import ResearchOrchestrator
    if getattr(app.state, "research_orchestrator_mounted", False):
        return
    queue = ResearchJobQueue(db_path) if db_path else ResearchJobQueue()
    app.state.research_orchestrator = ResearchOrchestrator(queue)
    app.include_router(research_router)
    app.state.research_orchestrator_mounted = True


def attach_research_to_academy() -> Dict[str, Any]:
    """Provide research findings as empirical case study material for Phase 8 Kali Learning Academy."""
    sources = get_all_approved_sources()
    return {
        "academy_module": "Cybersecurity Research & Threat Intelligence Case Studies",
        "description": "Evidence-backed research briefings on critical CVEs, exploit mechanics, and mitigations.",
        "case_studies_available": len(sources),
        "topics": [s.title for s in sources],
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_research_to_investigation() -> Dict[str, Any]:
    """Supply threat intelligence and advisory evidence context for Phase 9 Investigation Lab."""
    return {
        "investigation_subsystem": "Offline Vulnerability & Threat Intelligence Feeds",
        "supported_evidence_types": [
            "Official NVD Advisory Records",
            "CISA Known Exploited Vulnerabilities Catalog",
            "Vendor Security Response Bulletins",
            "Synthetic Incident Fixtures"
        ],
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_research_to_supervised() -> Dict[str, Any]:
    """Provide approved vulnerability background for Phase 10 Supervised Lab exercises."""
    return {
        "lab_subsystem": "Research-Guided Supervised Exercise Context",
        "safety_mode": "STRICT_OFFLINE_PROVENANCE",
        "autonomous_execution_permitted": False,
        "human_approval_required": True,
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_research_to_android() -> Dict[str, Any]:
    """Supply Android vulnerability research and MASVS threat intelligence for Phase 11 Android Academy."""
    return {
        "android_academy_bridge": "Mobile Vulnerability & Reverse Engineering Research",
        "supported_domains": [
            "Android Sandboxing & Kernel Zero-Days (Operation Triangulation)",
            "WebP Media Library Heap Overflows (CVE-2023-4863)",
            "Insecure Component IPC Boundaries",
            "Static Asset Credential Leakage"
        ],
        "bridge_status": "ACTIVE_STANDALONE"
    }
