"""FastAPI REST Router for MyCyberAI Unified Three-Agent Architecture.

Exposes endpoints for Mode Switching, Job Queue Management, Resource Inspection,
Tamper-Evident Audit Verification, and Emergency Kill Switch.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from .models import (
    AgentMode,
    AssessmentScope,
    JobRecord,
    JobStatus,
    ResourceBudget,
)
from .controller import UnifiedAgentController
from .assistant import HackingAssistantEngine
from .pentester import PenetrationTestingAgentEngine
from .researcher import AutonomousResearchAgentEngine

API_ACTIONS = {
    'get_overview': 'status.read', 'switch_mode': 'mode.select',
    'list_jobs': 'job.read', 'submit_job': 'job.create', 'get_job': 'job.read',
    'start_job': 'job.start', 'pause_job': 'job.pause', 'resume_job': 'job.resume',
    'cancel_job': 'job.cancel', 'trigger_kill_switch': 'emergency_stop.engage',
    'reset_kill_switch': 'emergency_stop.release', 'verify_audit_chain': 'audit.read',
    'query_assistant': 'assistant.query', 'get_latest_report': 'report.read',
    'get_latest_report_alias': 'report.read', 'start_assessment': 'assessment.start',
    'start_research': 'research.start',
}

async def require_api_authorization(request: Request):
    # No HTTP identity provider is configured. Headers, body labels and scopes are not proof.
    action = API_ACTIONS.get(getattr(request.scope.get('route'), 'name', ''), 'unknown')
    if action in {'emergency_stop.engage', 'status.read'}:
        from .local_stop import require_local_engagement
        try:
            require_local_engagement(request)
        except HTTPException:
            if _controller is not None:
                try:_controller.require_authorization(action)
                except PermissionError:pass
            raise
        return
    try:
        ctrl = _controller
        if ctrl is None:
            raise PermissionError('No initialized authorization authority')
        if action == 'emergency_stop.release':
            ctrl.reset_kill_switch()
        else:
            ctrl.require_authorization(action)
    except Exception:
        import logging
        logging.getLogger('mycyberai.unified_agents').warning('Remote agent API request rejected: %s', action)
    raise HTTPException(status_code=403, detail='Agent API disabled: no verified action authority is configured. Client identity or role claims cannot authorize this operation.')

router = APIRouter(prefix="/api/agents", tags=["Unified Agents"],
                   dependencies=[Depends(require_api_authorization)])
_controller: Optional[UnifiedAgentController] = None
_assistant: Optional[HackingAssistantEngine] = None
_pentester: Optional[PenetrationTestingAgentEngine] = None
_researcher: Optional[AutonomousResearchAgentEngine] = None


def get_controller() -> UnifiedAgentController:
    global _controller
    if _controller is None:
        _controller = UnifiedAgentController()
    return _controller


def get_assistant() -> HackingAssistantEngine:
    global _assistant
    if _assistant is None:
        _assistant = HackingAssistantEngine()
    return _assistant


def get_pentester() -> PenetrationTestingAgentEngine:
    global _pentester
    if _pentester is None:
        _pentester = PenetrationTestingAgentEngine()
    return _pentester


def get_researcher() -> AutonomousResearchAgentEngine:
    global _researcher
    if _researcher is None:
        _researcher = AutonomousResearchAgentEngine()
    return _researcher


class ModeSwitchRequest(BaseModel):
    mode: AgentMode
    operator: str = "web_studio"


class JobSubmitRequest(BaseModel):
    agent_mode: AgentMode
    title: str
    objective: str
    scope: Optional[AssessmentScope] = None
    operator: str = "web_studio"


class KillSwitchRequest(BaseModel):
    reason: str
    operator: str = "web_studio"


class AssistantQueryRequest(BaseModel):
    prompt: str
    level: str = "beginner"
    history: List[str] = []


@router.get("/overview")
async def get_overview() -> Dict[str, Any]:
    """Minimal direct-loopback stop visibility; no authority, jobs or release details."""
    ctrl = _controller  # A status read must never initialize an authority store.
    available = False
    engaged = True
    if ctrl is not None:
        try:
            safety = ctrl._safety()
            available = safety[2] >= 0
            engaged = not available or ctrl._emergency_kill_engaged
        except Exception:
            pass  # Unknown state is fail-closed, never NORMAL.
    return {
        "visibility": "LOCAL_STOP_STATUS",
        "state_available": available,
        "kill_switch_active": engaged,
        "emergency_kill_engaged": engaged,
        "privileged_controls_available": False,
        "stop_release_available": False,
        "status": ("STOP_ENGAGED" if engaged else "STOP_NOT_ENGAGED") if available else "UNAVAILABLE_FAIL_CLOSED",
    }


@router.post("/mode")
async def switch_mode(req: ModeSwitchRequest) -> Dict[str, Any]:
    """Switch active agent mode with fail-closed permission recalculation."""
    ctrl = get_controller()
    try:
        return ctrl.switch_mode(req.mode, operator=req.operator)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.get("/jobs")
async def list_jobs(
    status: Optional[JobStatus] = None,
    mode: Optional[AgentMode] = None,
) -> List[JobRecord]:
    """List persistent jobs with optional filtering."""
    ctrl = get_controller()
    return ctrl.list_jobs(status=status, mode=mode)


@router.post("/jobs")
async def submit_job(req: JobSubmitRequest) -> JobRecord:
    """Submit a new job to the persistent queue."""
    ctrl = get_controller()
    try:
        return ctrl.submit_job(
            agent_mode=req.agent_mode,
            title=req.title,
            objective=req.objective,
            scope=req.scope,
            operator=req.operator,
        )
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.get("/jobs/{job_id}")
async def get_job(job_id: str) -> JobRecord:
    """Retrieve full details of a specific job."""
    ctrl = get_controller()
    job = ctrl.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found.")
    return job


@router.post('/jobs/{job_id}/start')
async def start_job(job_id: str):
    get_controller().require_authorization('job.start')
    raise HTTPException(status_code=403,detail='No trusted scoped worker authority is configured.')


@router.post("/jobs/{job_id}/pause")
async def pause_job(job_id: str) -> Dict[str, Any]:
    """Pause an active or queued job."""
    ctrl = get_controller()
    success = ctrl.pause_job(job_id)
    if not success:
        raise HTTPException(status_code=400, detail="Job cannot be paused.")
    return {"status": "PAUSED", "job_id": job_id}


@router.post("/jobs/{job_id}/resume")
async def resume_job(job_id: str) -> Dict[str, Any]:
    """Resume an eligible paused job."""
    ctrl = get_controller()
    success = ctrl.resume_job(job_id)
    if not success:
        raise HTTPException(status_code=400, detail="Job cannot be resumed.")
    return {"status": "RESUMED", "job_id": job_id}


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str) -> Dict[str, Any]:
    """Cancel a job."""
    ctrl = get_controller()
    success = ctrl.cancel_job(job_id)
    if not success:
        raise HTTPException(status_code=400, detail="Job cannot be cancelled.")
    return {"status": "CANCELLED", "job_id": job_id}


@router.post("/kill-switch")
async def trigger_kill_switch(req: KillSwitchRequest) -> Dict[str, Any]:
    """Trigger emergency stop across all jobs and freeze controller."""
    ctrl = get_controller()
    return ctrl.trigger_emergency_kill_switch(reason=req.reason, operator=req.operator)


@router.post("/kill-switch/reset")
async def reset_kill_switch(request: Request) -> Dict[str, Any]:
    """No remote principal/authority is configured; never trust request credentials."""
    ctrl = get_controller()
    ctrl.reset_kill_switch()
    raise HTTPException(status_code=403, detail='Remote emergency-stop release is disabled. Separately authenticated local administrative recovery is required; no recovery authority is configured.')


@router.get("/audit/verify")
async def verify_audit_chain() -> Dict[str, Any]:
    """Verify cryptographic hash integrity of the audit receipt ledger."""
    ctrl = get_controller()
    valid, count, err = ctrl.verify_audit_chain()
    return {
        "chain_valid": valid,
        "audit_integrity": ctrl.audit_integrity_status(),
        "total_receipts_verified": count if valid else 0,
        "total_local_records": count,
        "error": err,
    }


@router.post("/assistant/query")
async def query_assistant(req: AssistantQueryRequest) -> Dict[str, Any]:
    """Query Mode A AI Hacking Assistant for educational guidance, code review, or simplification."""
    ctrl = get_controller()
    if ctrl._emergency_kill_engaged:
        raise HTTPException(status_code=403, detail="Emergency Kill Switch is active.")

    assistant = get_assistant()
    return assistant.process_query(prompt=req.prompt, level=req.level, history=req.history)


@router.get("/reports/latest")
async def get_latest_report() -> Dict[str, Any]:
    """Retrieve the most recently generated assessment or research report."""
    ctrl = get_controller()
    jobs = ctrl.list_jobs(status=JobStatus.COMPLETED)
    for j in jobs:
        if j.final_report:
            return {
                "job_id": j.job_id,
                "agent_mode": j.agent_mode.value,
                "title": j.title,
                "completed_at": j.completed_at,
                "report_markdown": j.final_report,
            }
    return {
        "job_id": None,
        "report_markdown": "# No Completed Reports Available\nRun a Mode B or Mode C job to generate a report.",
    }


class StartAssessmentRequest(BaseModel):
    target: Optional[str] = None
    scope_id: Optional[str] = None
    objective: str = ''

class StartResearchRequest(BaseModel):
    title: str = ''
    objective: str = ''
    scope_id: Optional[str] = None

@router.post('/jobs/start-assessment')
async def start_assessment(req: StartAssessmentRequest):
    get_controller().require_authorization('assessment.start')

@router.post('/jobs/start-research')
async def start_research(req: StartResearchRequest):
    get_controller().require_authorization('research.start')

@router.get("/report/latest")
async def get_latest_report_alias() -> Dict[str, Any]:
    """Alias for /reports/latest matching frontend expectations."""
    ctrl = get_controller()
    rep = ctrl.get_latest_report()
    if rep:
        return rep
    return {
        "job_id": None,
        "title": "No Reports Available",
        "report": "# No Completed Reports Available\nRun a Mode B or Mode C job to generate a report.",
    }

