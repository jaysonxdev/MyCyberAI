"""FastAPI REST Endpoints for Mobile Companion Subsystem.

Exposes endpoints for curriculum retrieval, offline simulations,
profile progress management, backup/export, and future desktop synchronization.
"""

from fastapi import APIRouter, HTTPException, Query, Body, Request
import sqlite3
from typing import Dict, List, Optional, Any, Literal
from pydantic import BaseModel, Field

from .models import (
    MobileLesson, SimulatedExercise, UserProfile, LessonProgress,
    SimplificationTier, SyncState, SyncPacket
)
from .curriculum import MobileCurriculumRepository
from .simulation import MobileSimulationRunner
from .storage import MobileStorageManager
from .sync import DesktopSyncManager

router = APIRouter(prefix="/api/mobile", tags=["mobile_companion"])

curriculum_repo = MobileCurriculumRepository()
simulation_runner = MobileSimulationRunner()
storage_manager = MobileStorageManager()
sync_manager = DesktopSyncManager()


def profile_storage(request: Request):
    # Bare-router tests retain their explicit in-memory reference fixture.
    manager = getattr(request.app.state, "mobile_storage", storage_manager)
    if manager is None:
        raise HTTPException(status_code=503, detail="Durable mobile storage is not configured")
    try:
        manager.profile
    except (ValueError, RuntimeError, sqlite3.DatabaseError):
        raise HTTPException(status_code=503, detail="Mobile progress is unreadable; existing storage was retained")
    return manager


class UpdateProgressRequest(BaseModel):
    lesson_id: str
    status: Literal["in_progress", "completed"]
    quiz_score_percent: Optional[int] = Field(default=None, ge=0, le=100, strict=True)


class ToggleBookmarkRequest(BaseModel):
    lesson_id: str


class StepDecisionRequest(BaseModel):
    step_index: int
    selected_option_index: int


class PairingRequestPayload(BaseModel):
    mobile_device_id: str
    desktop_device_id: str
    verification_code: str
    shared_secret_token: str


class SyncToggleRequest(BaseModel):
    enabled: bool


class ImportBundleRequest(BaseModel):
    bundle_json: str


# ----------------------------------------------------
# CURRICULUM ENDPOINTS
# ----------------------------------------------------

@router.get("/curriculum/lessons")
def list_lessons(track_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve bundled lessons, optionally filtered by track (kali or android)."""
    if track_id:
        lessons = curriculum_repo.get_lessons_by_track(track_id)
    else:
        lessons = curriculum_repo.list_all_lessons()
    return [l.model_dump() for l in lessons]


@router.get("/curriculum/lessons/{lesson_id}")
def get_lesson(lesson_id: str) -> Dict[str, Any]:
    """Retrieve a single lesson by ID."""
    lesson = curriculum_repo.get_lesson_by_id(lesson_id)
    if not lesson:
        raise HTTPException(status_code=404, detail=f"Lesson '{lesson_id}' not found.")
    return lesson.model_dump()


# ----------------------------------------------------
# SIMULATED EXERCISE ENDPOINTS
# ----------------------------------------------------

@router.get("/simulations")
def list_simulations() -> List[Dict[str, Any]]:
    """Retrieve all offline simulated exercises."""
    exercises = simulation_runner.list_all_exercises()
    return [ex.model_dump() for ex in exercises]


@router.get("/simulations/{exercise_id}")
def get_simulation(exercise_id: str) -> Dict[str, Any]:
    """Retrieve a simulated exercise by ID."""
    ex = simulation_runner.get_exercise_by_id(exercise_id)
    if not ex:
        raise HTTPException(status_code=404, detail=f"Exercise '{exercise_id}' not found.")
    return ex.model_dump()


@router.post("/simulations/{exercise_id}/step")
def evaluate_step(exercise_id: str, req: StepDecisionRequest) -> Dict[str, Any]:
    """Evaluate decision for an exercise step."""
    result = simulation_runner.evaluate_step_decision(exercise_id, req.step_index, req.selected_option_index)
    if not result.get("valid"):
        raise HTTPException(status_code=400, detail=result.get("error", "Invalid decision request"))
    return result


# ----------------------------------------------------
# LOCAL PROFILE & STORAGE ENDPOINTS
# ----------------------------------------------------

@router.get("/profile")
def get_profile(request: Request) -> Dict[str, Any]:
    """Retrieve current local user profile."""
    return profile_storage(request).profile.model_dump()


@router.post("/profile/progress")
def update_progress(req: UpdateProgressRequest, request: Request) -> Dict[str, Any]:
    """Record lesson progress or quiz score."""
    return profile_storage(request).update_progress(req.lesson_id, req.status, req.quiz_score_percent).model_dump()


@router.post("/profile/bookmark")
def toggle_bookmark(req: ToggleBookmarkRequest, request: Request) -> Dict[str, Any]:
    """Toggle bookmark for a lesson."""
    is_bookmarked = profile_storage(request).toggle_bookmark(req.lesson_id)
    return {"lesson_id": req.lesson_id, "is_bookmarked": is_bookmarked}


@router.post("/profile/export")
def export_profile(request: Request) -> Dict[str, Any]:
    """Export profile bundle with SHA-256 integrity checksum."""
    bundle_str = profile_storage(request).export_profile_bundle()
    return {"bundle": bundle_str}


@router.post("/profile/import")
def import_profile(req: ImportBundleRequest, request: Request) -> Dict[str, Any]:
    """Import profile bundle with cryptographic integrity verification."""
    success = profile_storage(request).import_profile_bundle(req.bundle_json)
    if not success:
        raise HTTPException(status_code=400, detail="Invalid or tampered profile bundle.")
    return {"status": "imported", "profile": profile_storage(request).profile.model_dump()}


# ----------------------------------------------------
# SYNCHRONIZATION ENDPOINTS
# ----------------------------------------------------

@router.get("/sync/status")
def get_sync_status(request: Request) -> Dict[str, Any]:
    """Retrieve sync state and pairing status."""
    return {
        "sync_enabled": getattr(request.app.state, "mobile_sync", sync_manager).sync_enabled,
        "state": getattr(request.app.state, "mobile_sync", sync_manager).state.value,
        "is_paired": getattr(request.app.state, "mobile_sync", sync_manager).active_pairing is not None,
        "pending_queue_size": len(getattr(request.app.state, "mobile_sync", sync_manager).pending_offline_queue),
        "audit_logs": getattr(request.app.state, "mobile_sync", sync_manager).audit_log[-5:]
    }


@router.post("/sync/toggle")
def toggle_sync(req: SyncToggleRequest, request: Request) -> Dict[str, Any]:
    """Enable or disable desktop synchronization."""
    getattr(request.app.state, "mobile_sync", sync_manager).sync_enabled = req.enabled
    if not req.enabled:
        getattr(request.app.state, "mobile_sync", sync_manager).disconnect_and_purge()
    return {"sync_enabled": getattr(request.app.state, "mobile_sync", sync_manager).sync_enabled, "state": getattr(request.app.state, "mobile_sync", sync_manager).state.value}


@router.post("/sync/pair")
def pair_device(req: PairingRequestPayload, request: Request) -> Dict[str, Any]:
    """Complete explicit device pairing."""
    if not getattr(request.app.state, "mobile_sync", sync_manager).sync_enabled:
        raise HTTPException(status_code=403, detail="Synchronization disabled by policy.")

    success = getattr(request.app.state, "mobile_sync", sync_manager).complete_pairing(
        mobile_device_id=req.mobile_device_id,
        desktop_device_id=req.desktop_device_id,
        verification_code=req.verification_code,
        shared_secret_token=req.shared_secret_token
    )
    if not success:
        raise HTTPException(status_code=400, detail="Pairing failed: invalid code or weak secret.")
    return {"status": "paired", "desktop_device_id": req.desktop_device_id}


@router.post("/sync/disconnect")
def disconnect_sync(request: Request) -> Dict[str, Any]:
    """User-controlled disconnect and credential purge."""
    getattr(request.app.state, "mobile_sync", sync_manager).disconnect_and_purge()
    return {"status": "disconnected"}
