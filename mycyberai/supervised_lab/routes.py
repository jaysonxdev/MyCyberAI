"""FastAPI route definitions for the Supervised Cybersecurity Lab (Phase 10).

Prefix: /api/supervised
Fail-closed, simulation-only, audit-journaled practical lab API.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Request
from pydantic import BaseModel, Field

from .models import (
    RiskClassification,
    AuditVerificationResult,
)
from .exercises import get_all_exercises, get_exercise
from .session import (
    LabSessionManager,
    SessionExpiredError,
    SessionTerminatedError,
    ActionLimitExceededError,
)
from .approval import (
    ScopeViolationError,
    ApprovalExpiredError,
    ApprovalRevokedError,
    ApprovalReplayError,
    ApprovalMismatchError,
)
from .adaptive import SupervisedLabTutor


class CreateSessionRequest(BaseModel):
    exercise_id: str
    user_id: Optional[str] = "analyst-1"
    duration_minutes: Optional[int] = 60


class ProposeActionRequest(BaseModel):
    action_type: str
    title: str
    command_preview: str
    target: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    risk_level: Optional[RiskClassification] = RiskClassification.LOW
    ttl_minutes: Optional[int] = 10


class DecideProposalRequest(BaseModel):
    proposal_id: str
    approved: bool
    user_id: Optional[str] = "analyst-1"
    reason: Optional[str] = None


class RevokeApprovalRequest(BaseModel):
    proposal_id: str
    user_id: Optional[str] = "analyst-1"
    reason: Optional[str] = "Revoked by user"


class ExecuteSimulationRequest(BaseModel):
    proposal_id: str
    approval_token: str


class ChatTurnRequest(BaseModel):
    message: str


def create_supervised_router(manager: LabSessionManager) -> APIRouter:
    """Create FastAPI APIRouter bound to the LabSessionManager instance."""
    router = APIRouter(prefix="/api/supervised", tags=["Supervised Cybersecurity Lab"])

    def current(request: Request):
        return getattr(request.app.state, 'supervised', manager)

    @router.get("/exercises")
    def list_exercises(request: Request):
        exercises = get_all_exercises()
        return {
            "exercises": [
                {
                    "exercise_id": e.exercise_id,
                    "title": e.title,
                    "category": e.category,
                    "description": e.description,
                    "difficulty": e.difficulty,
                    "allowed_action_types": e.allowed_action_types,
                    "scope": e.scope.model_dump(),
                    "total_predefined_actions": len(e.predefined_actions),
                }
                for e in exercises
            ]
        }

    @router.get("/exercises/{exercise_id}")
    def get_exercise_detail(request: Request, exercise_id: str):
        ex = get_exercise(exercise_id)
        if not ex:
            raise HTTPException(status_code=404, detail="Exercise not found")
        return ex.model_dump()

    @router.post("/session/create")
    def create_session(request: Request, req: CreateSessionRequest):
        try:
            session = current(request).create_session(
                exercise_id=req.exercise_id,
                user_id=req.user_id or "analyst-1",
                duration_minutes=req.duration_minutes or 60,
            )
            return {"status": "ok", "session": session.model_dump()}
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.get("/session/{session_id}")
    def get_session(request: Request, session_id: str):
        session = current(request).get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")

        active_prop = None
        if session.active_proposal_id:
            active_prop = current(request).store.get_proposal(session.active_proposal_id)

        simulations = current(request).store.get_session_simulations(session_id)

        return {
            "session": session.model_dump(),
            "active_proposal": active_prop.model_dump() if active_prop else None,
            "simulation_count": len(simulations),
            "simulations": [s.model_dump() for s in simulations],
        }

    @router.post("/session/{session_id}/pause")
    def pause_session(request: Request, session_id: str):
        try:
            session = current(request).pause_session(session_id)
            return {"status": "paused", "session": session.model_dump()}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/resume")
    def resume_session(request: Request, session_id: str):
        try:
            session = current(request).resume_session(session_id)
            return {"status": "active", "session": session.model_dump()}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/cancel")
    def cancel_session(request: Request, session_id: str):
        try:
            session = current(request).cancel_session(session_id)
            return {"status": "cancelled", "session": session.model_dump()}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/terminate")
    def terminate_session(request: Request, session_id: str):
        try:
            session = current(request).terminate_session(session_id)
            return {"status": "terminated", "session": session.model_dump()}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/propose")
    def propose_action(request: Request, session_id: str, req: ProposeActionRequest):
        try:
            prop = current(request).propose_action(
                session_id=session_id,
                action_type=req.action_type,
                title=req.title,
                command_preview=req.command_preview,
                target=req.target,
                parameters=req.parameters,
                risk_level=req.risk_level or RiskClassification.LOW,
                ttl_minutes=req.ttl_minutes or 10,
            )
            return {"status": "proposed", "proposal": prop.model_dump()}
        except ScopeViolationError as e:
            raise HTTPException(status_code=403, detail=f"Scope violation: {str(e)}")
        except (SessionExpiredError, SessionTerminatedError, ActionLimitExceededError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/approve")
    def decide_proposal(request: Request, session_id: str, req: DecideProposalRequest):
        try:
            prop = current(request).decide_proposal(
                session_id=session_id,
                proposal_id=req.proposal_id,
                deciding_user_id=req.user_id or "analyst-1",
                approved=req.approved,
                reason=req.reason,
            )
            return {"status": "decided", "proposal": prop.model_dump()}
        except (ApprovalExpiredError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/revoke")
    def revoke_approval(request: Request, session_id: str, req: RevokeApprovalRequest):
        try:
            prop = current(request).revoke_proposal(
                session_id=session_id,
                proposal_id=req.proposal_id,
                revoking_user_id=req.user_id or "analyst-1",
                reason=req.reason or "Revoked by user",
            )
            return {"status": "revoked", "proposal": prop.model_dump()}
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/session/{session_id}/execute")
    def execute_simulation(request: Request, session_id: str, req: ExecuteSimulationRequest):
        try:
            res = current(request).execute_simulation(
                session_id=session_id,
                proposal_id=req.proposal_id,
                approval_token=req.approval_token,
            )
            return {"status": "executed", "result": res.model_dump()}
        except (ApprovalExpiredError, ApprovalRevokedError, ApprovalReplayError, ApprovalMismatchError) as e:
            raise HTTPException(status_code=403, detail=f"Authorization rejected: {str(e)}")
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.get("/session/{session_id}/audit")
    def get_session_audit(request: Request, session_id: str):
        records = current(request).audit.get_session_records(session_id)
        return {
            "session_id": session_id,
            "total_records": len(records),
            "records": [r.model_dump() for r in records],
        }

    @router.get("/audit/verify")
    def verify_audit_chain(request: Request):
        result = current(request).audit.verify_integrity()
        return result.model_dump()

    @router.post("/session/{session_id}/chat")
    def adaptive_chat(request: Request, session_id: str, req: ChatTurnRequest):
        session = current(request).get_session(session_id)
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")

        ex = get_exercise(session.exercise_id)
        active_prop = None
        if session.active_proposal_id:
            active_prop = current(request).store.get_proposal(session.active_proposal_id)

        tutor = SupervisedLabTutor(ex)
        turn_result = tutor.handle_chat_turn(session, active_prop, req.message)
        return turn_result

    return router
