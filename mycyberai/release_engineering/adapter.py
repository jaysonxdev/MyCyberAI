"""Educational & Subsystem Integration Adapter for Release Engineering.

Provides standalone mounting utilities and bridges to Phase 8 (Kali Academy),
Phase 9 (Investigation Lab), Phase 10 (Supervised Lab), Phase 11 (Android Academy),
Phase 12 (Research Center), Phase 13 (Model Training), and Phase 14 (Mobile Companion)
without modifying protected integration files.
"""

from typing import Dict, Any, List
from fastapi import FastAPI
from .routes import router as release_router


def attach_release_engineering_to_app(app: FastAPI) -> None:
    """Mount the Release Engineering REST routes onto the FastAPI application."""
    if getattr(app.state, 'release_engineering_attached', False):
        return
    app.include_router(release_router)
    app.state.release_engineering_attached = True


def attach_release_to_academy() -> Dict[str, Any]:
    """Verify release readiness for Phase 8 Kali Learning Academy."""
    return {
        "academy_release_status": "PENDING_EVIDENCE",
        "phase_id": 8,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_release_to_investigation() -> Dict[str, Any]:
    """Verify release readiness for Phase 9 Investigation Lab."""
    return {
        "investigation_release_status": "PENDING_EVIDENCE",
        "phase_id": 9,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_release_to_supervised() -> Dict[str, Any]:
    """Verify release readiness for Phase 10 Supervised Lab."""
    return {
        "supervised_lab_release_status": "PENDING_EVIDENCE",
        "phase_id": 10,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_release_to_android() -> Dict[str, Any]:
    """Verify release readiness for Phase 11 Android Academy."""
    return {
        "android_academy_release_status": "PENDING_EVIDENCE",
        "phase_id": 11,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_release_to_research() -> Dict[str, Any]:
    """Verify release readiness for Phase 12 Research Center."""
    return {
        "research_orchestrator_release_status": "PENDING_EVIDENCE",
        "phase_id": 12,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_release_to_training() -> Dict[str, Any]:
    """Verify release readiness for Phase 13 Model Training & Evaluation."""
    return {
        "training_eval_release_status": "PENDING_EVIDENCE",
        "phase_id": 13,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_release_to_mobile() -> Dict[str, Any]:
    """Verify release readiness for Phase 14 Mobile Companion."""
    return {
        "mobile_companion_release_status": "PENDING_EVIDENCE",
        "phase_id": 14,
        "test_evidence": "No current validation receipt; not verified.",
        "bridge_status": "ACTIVE_STANDALONE"
    }
