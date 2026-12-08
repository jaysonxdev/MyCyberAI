"""FastAPI REST routes for the Kali Learning Academy (Phase 8).

Exposes clean endpoints under /api/academy for curriculum navigation, adaptive tutoring,
simulated lab evaluations, and progress metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .service import AcademyService
from .adaptive import QuizSubmission, QuizGradingResult
from .labs import LabSubmission, LabEvaluationResult


class AcademyChatRequest(BaseModel):
    session_id: str = Field(default="default", max_length=128)
    lesson_id: Optional[str] = Field(default=None, max_length=128)
    message: str = Field(min_length=1, max_length=2000)


def create_academy_router(service: AcademyService) -> APIRouter:
    """Create and configure the FastAPI router for Academy."""
    router = APIRouter(prefix="/api/academy", tags=["Kali Learning Academy"])

    def current(request: Request):
        return getattr(request.app.state, 'academy', service)

    @router.get("/paths")
    async def get_paths(request: Request):
        """List all learning paths with progress metrics."""
        return {"paths": current(request).list_paths()}

    @router.get("/paths/{path_id}")
    async def get_path_detail(request: Request, path_id: str):
        """Retrieve full details of a specific learning path."""
        p = current(request).get_path(path_id)
        if not p:
            raise HTTPException(404, f"Learning path '{path_id}' not found")
        return p

    @router.get("/lessons/{lesson_id}")
    async def get_lesson_detail(
        request: Request,
        lesson_id: str,
        difficulty: str = Query("beginner", pattern="^(beginner|intermediate|advanced)$"),
    ):
        """Retrieve full details of a lesson tailored to requested difficulty."""
        l = current(request).get_lesson(lesson_id, difficulty=difficulty)
        if not l:
            raise HTTPException(404, f"Lesson '{lesson_id}' not found")
        return l

    @router.post("/chat")
    async def academy_chat(request: Request, req: AcademyChatRequest):
        """Process an adaptive teaching turn within Academy context."""
        return current(request).process_tutor_turn(
            session_id=req.session_id,
            lesson_id=req.lesson_id,
            message=req.message,
        )

    @router.post("/quiz/submit", response_model=QuizGradingResult)
    async def submit_quiz(
        request: Request,
        submission: QuizSubmission,
        session_id: str = Query("default", max_length=128),
    ):
        """Submit a quiz for evidence-based grading and progress recording."""
        return current(request).grade_quiz(session_id=session_id, submission=submission)

    @router.get("/labs")
    async def list_labs(request: Request):
        """List all available simulated practice lab fixtures."""
        return {"labs": current(request).list_labs()}

    @router.get("/labs/{fixture_id}")
    async def get_lab_detail(request: Request, fixture_id: str):
        """Retrieve specific simulated lab fixture details."""
        lab = current(request).get_lab(fixture_id)
        if not lab:
            raise HTTPException(404, f"Lab fixture '{fixture_id}' not found")
        return lab.model_dump()

    @router.post("/labs/submit", response_model=LabEvaluationResult)
    async def submit_lab(
        request: Request,
        submission: LabSubmission,
        session_id: str = Query("default", max_length=128),
    ):
        """Evaluate submitted findings for a simulated practice lab."""
        return current(request).evaluate_lab(session_id=session_id, submission=submission)

    @router.get("/progress")
    async def get_progress(request: Request):
        """Retrieve overall progress summary, competencies, and recommended lessons."""
        summary = current(request).get_progress()
        return summary.model_dump()

    return router
