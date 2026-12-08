"""Subsystem Mounting and Inter-Module Adapters for Tools Hub.

Enables safe, non-breaking integration into FastAPI application and provides bridges
to Kali Academy, Supervised Lab, Investigation Lab, and Research Orchestrator.
"""
from typing import Dict, Any
from fastapi import FastAPI
from .routes import router as tools_hub_router


def attach_tools_hub_to_app(app: FastAPI, *, audit_file=None) -> None:
    """Mount the Tools Hub API router onto the FastAPI application."""
    if getattr(app.state,'tools_hub_attached',False):return
    from .service import ToolsHubService
    from .demonstration import DemonstrationEngine
    app.state.tools_hub_service=ToolsHubService(DemonstrationEngine(audit_file)) if audit_file else ToolsHubService()
    app.include_router(tools_hub_router)
    app.state.tools_hub_attached=True


def attach_tools_hub_to_academy() -> Dict[str, Any]:
    """Bridge Tools Hub catalog and demonstration fixtures to Kali Learning Academy."""
    return {
        "subsystem": "Tools Hub & Repository Catalog",
        "integrated_repositories": 32,
        "bridge_status": "ACTIVE_STANDALONE",
        "pedagogical_standard": "14-point tool mastery framework",
    }


def attach_tools_hub_to_labs() -> Dict[str, Any]:
    """Supply offline simulation demonstration templates to Supervised Lab."""
    return {
        "subsystem": "Tools Hub Simulation Engine",
        "epistemic_mode": "SIMULATION_FIRST",
        "live_execution": False,
        "bridge_status": "ACTIVE_STANDALONE",
    }


def attach_tools_hub_to_research() -> Dict[str, Any]:
    """Supply repository metadata and official documentation references to Research Orchestrator."""
    return {
        "subsystem": "Tools Hub Knowledge Repository",
        "catalog_source": "mycyberai/github_catalog.py",
        "bridge_status": "ACTIVE_STANDALONE",
    }
