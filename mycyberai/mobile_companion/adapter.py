"""Educational & Subsystem Integration Adapter for Mobile Companion.

Provides standalone mounting utilities and bridges to Phase 8 (Kali Academy),
Phase 9 (Investigation Lab), Phase 10 (Supervised Lab), Phase 11 (Android Academy),
Phase 12 (Research Center), and Phase 13 (Model Training & Evaluation)
without modifying protected integration files.
"""

from typing import Dict, Any, List
from fastapi import FastAPI
from contextlib import asynccontextmanager
from .routes import router as mobile_router


def attach_mobile_companion_to_app(app: FastAPI, *, db_path=None) -> None:
    """Mount the Mobile Companion REST routes onto the FastAPI application."""
    if getattr(app.state, "mobile_attached", False):
        return
    from .storage import MobileStorageManager
    app.state.mobile_storage = MobileStorageManager(db_path=db_path) if db_path is not None else None
    from .sync import DesktopSyncManager
    app.state.mobile_sync = DesktopSyncManager()
    previous_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def mobile_lifespan(app):
        try:
            async with previous_lifespan(app) as state:
                yield state
        finally:
            if app.state.mobile_storage is not None:
                app.state.mobile_storage.close()
            app.state.mobile_sync.disconnect_and_purge()

    app.router.lifespan_context = mobile_lifespan
    app.state.mobile_attached = True
    app.include_router(mobile_router)


def attach_mobile_to_academy() -> Dict[str, Any]:
    """Supply mobile micro-learning lessons for Phase 8 Kali Learning Academy."""
    return {
        "academy_bridge": "Mobile Kali Academy Micro-Lessons",
        "supported_tracks": ["kali"],
        "simplification_tiers": ["standard", "xx", "xxx"],
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_mobile_to_investigation() -> Dict[str, Any]:
    """Supply mobile forensic triage simulations for Phase 9 Investigation Lab."""
    return {
        "investigation_bridge": "Mobile Incident Investigation Simulations",
        "scenario_type": "AUTHENTICATION_LOG_ANALYSIS",
        "simulation_mode": "STRICT_OFFLINE_VERIFICATION",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_mobile_to_supervised() -> Dict[str, Any]:
    """Supply mobile command rehearsal for Phase 10 Supervised Lab."""
    return {
        "supervised_lab_bridge": "Mobile Operator Authorization Rehearsal",
        "safety_mode": "FAIL_CLOSED_GATEWAY_REHEARSAL",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_mobile_to_android() -> Dict[str, Any]:
    """Supply mobile reverse engineering curriculum for Phase 11 Android Academy."""
    return {
        "android_academy_bridge": "Mobile Android Security & Manifest Analysis",
        "focus": "AXML Manifest Component Triage & Insecure Storage",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_mobile_to_research() -> Dict[str, Any]:
    """Supply mobile research findings reading interface for Phase 12 Research."""
    return {
        "research_orchestrator_bridge": "Mobile Research Briefings & Fact Checks",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_mobile_to_training() -> Dict[str, Any]:
    """Supply mobile evaluation benchmark feedback for Phase 13 Model Training."""
    return {
        "training_eval_bridge": "Mobile Model Pedagogical Feedback & Simplification Ladder",
        "bridge_status": "ACTIVE_STANDALONE"
    }
