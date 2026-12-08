"""FastAPI route definitions for the Cybersecurity Investigation Lab.

Prefix: /api/investigation
All operations are offline-first, inert, and thread-safe.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Request
from pydantic import BaseModel, Field

from .engine import InvestigationEngine
from .models import InvestigationFinding


class StartSessionRequest(BaseModel):
    scenario_id: str
    session_id: Optional[str] = None


class InspectArtifactRequest(BaseModel):
    artifact_id: str
    notes: Optional[str] = ""


class ChatTurnRequest(BaseModel):
    message: str


class GenerateReportRequest(BaseModel):
    investigator_notes: Optional[str] = None


def create_investigation_router(engine: InvestigationEngine) -> APIRouter:
    """Create FastAPI APIRouter bound to the InvestigationEngine instance."""
    router = APIRouter(prefix="/api/investigation", tags=["Cybersecurity Investigation Lab"])

    def current(request: Request):
        return getattr(request.app.state, 'investigation', engine)

    @router.get("/scenarios")
    def list_scenarios(request: Request):
        return {"scenarios": current(request).list_scenarios()}

    @router.get("/scenarios/{scenario_id}")
    def get_scenario(request: Request, scenario_id: str):
        detail = current(request).get_scenario_detail(scenario_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Scenario not found")
        return detail.model_dump()

    @router.post("/session/start")
    def start_session(request: Request, req: StartSessionRequest):
        try:
            state = current(request).start_session(req.scenario_id, req.session_id)
            return {"status": "ok", "session": state.model_dump()}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.get("/session/{session_id}")
    def get_session(request: Request, session_id: str):
        state = current(request).get_session_state(session_id)
        if not state:
            raise HTTPException(status_code=404, detail="Session not found")
        return {"session": state.model_dump()}

    @router.post("/session/{session_id}/inspect")
    def inspect_artifact(request: Request, session_id: str, req: InspectArtifactRequest):
        try:
            res = current(request).inspect_artifact(session_id, req.artifact_id, req.notes or "")
            return res
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/finding")
    def submit_finding(request: Request, session_id: str, finding: InvestigationFinding):
        try:
            res = current(request).submit_step_finding(session_id, finding)
            return res
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/pause")
    def pause_session(request: Request, session_id: str):
        try:
            return current(request).pause_session(session_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/resume")
    def resume_session(request: Request, session_id: str):
        try:
            return current(request).resume_session(session_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/restart")
    def restart_session(request: Request, session_id: str):
        try:
            state = current(request).restart_session(session_id)
            return {"status": "restarted", "session": state.model_dump()}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/chat")
    def adaptive_chat(request: Request, session_id: str, req: ChatTurnRequest):
        try:
            return current(request).handle_adaptive_chat(session_id, req.message)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/report")
    def generate_report(request: Request, session_id: str, req: GenerateReportRequest):
        try:
            report = current(request).generate_report(session_id, req.investigator_notes)
            state = current(request).get_session_state(session_id)
            # Legacy status describes this operation, not investigation completion.
            return {"status": "completed", "operation": "generate_report",
                    "investigation_complete": state.status == "completed",
                    "report_status": "complete" if state.status == "completed" else "draft",
                    "session_status": state.status, "report": report.model_dump()}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    return router
