"""Educational Integration Adapter for Android Security Academy.

Provides standalone mounting utilities and bridges to Phase 8 (Kali Academy),
Phase 9 (Investigation Lab), and Phase 10 (Supervised Lab) without modifying
protected integration files.
"""

from typing import Dict, Any, List
from fastapi import FastAPI
from .routes import router as android_router
from .curriculum import get_all_lessons
from .labs import get_all_labs


def attach_android_to_app(app: FastAPI, db_path: str = None) -> None:
    """Mount the Android Security Academy routes onto the FastAPI application."""
    from .progress import ProgressStore
    from .adaptive import AndroidAdaptiveTutor
    if getattr(app.state, "android_mounted", False):
        return
    app.state.android_progress = ProgressStore(db_path) if db_path else ProgressStore()
    app.state.android_tutor = AndroidAdaptiveTutor(app.state.android_progress)
    app.include_router(android_router)
    app.state.android_mounted = True


def attach_android_to_academy() -> Dict[str, Any]:
    """Provide Android Security curriculum catalog for Phase 8 Kali Learning Academy bridge."""
    lessons = get_all_lessons()
    return {
        "academy_module": "Android Security & Reverse Engineering",
        "description": "Offline-first mobile security engineering, static analysis, and reverse engineering.",
        "lesson_count": len(lessons),
        "topics": [l.title for l in lessons],
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_android_to_investigation() -> Dict[str, Any]:
    """Provide mobile forensic investigation scenarios for Phase 9 Investigation Lab bridge."""
    return {
        "investigation_subsystem": "Android Forensic & APK Artifact Analysis",
        "supported_artifacts": [
            "AndroidManifest.xml",
            "classes.dex",
            "META-INF signature certificates",
            "shared_prefs XML files",
            "SQLite database schemas"
        ],
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_android_to_supervised() -> Dict[str, Any]:
    """Provide simulation targets and safety boundaries for Phase 10 Supervised Lab bridge."""
    labs = get_all_labs()
    return {
        "lab_subsystem": "Android Simulated Environment",
        "safety_mode": "STRICT_OFFLINE_SIMULATION",
        "active_simulations": [lab.title for lab in labs],
        "host_execution_permitted": False,
        "adb_live_execution_permitted": False,
        "bridge_status": "ACTIVE_STANDALONE"
    }
