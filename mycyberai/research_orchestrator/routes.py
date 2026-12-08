"""FastAPI Routes for Autonomous Cybersecurity Research & Reporting.

Exposes REST endpoints for job management, report review, evidence catalog,
and immutable audit history.
"""

from fastapi import APIRouter, HTTPException, Query, Request, Response, Depends
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field

from .models import (
    ResearchJob, JobStatus, HumanReviewStatus, EvidenceRecord, AuditEvent
)
from .orchestrator import ResearchOrchestrator
from .sources import get_all_approved_sources, search_sources


def prevent_cached_reviews(response: Response):
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(prefix="/api/research", tags=["research_orchestrator"], dependencies=[Depends(prevent_cached_reviews)])



class SubmitJobRequest(BaseModel):
    research_question: str = Field(min_length=3,max_length=2000)
    max_sources: int = Field(default=5,ge=1,le=10)
    run_immediately: bool = True


class ReviewReportRequest(BaseModel):
    reviewer_id: str = Field(min_length=1,max_length=128)
    notes: Optional[str] = Field(default=None,max_length=2000)
    expected_report_hash: Optional[str] = Field(default=None, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    expected_review_version: Optional[int] = Field(default=None, ge=0)


@router.post("/jobs")
def submit_research_job(request: Request, req: SubmitJobRequest) -> Dict[str, Any]:
    """Submit a cybersecurity research question to the request.app.state.research_orchestrator."""
    if not req.research_question or len(req.research_question.strip()) < 3:
        raise HTTPException(status_code=400, detail="Research question must be at least 3 characters.")

    try:
        if req.run_immediately:
            job = request.app.state.research_orchestrator.submit_and_execute(req.research_question, max_sources=req.max_sources)
        else:
            job, _ = request.app.state.research_orchestrator.queue.submit_job(req.research_question)

        return job.model_dump()
    except ValueError as error:
        raise HTTPException(status_code=429 if "quota" in str(error).lower() else 409, detail=str(error)) from error


@router.get("/jobs")
def list_research_jobs(request: Request, status: Optional[JobStatus] = None, limit: int = Query(default=50,ge=1,le=100)) -> List[Dict[str, Any]]:
    """List recent research jobs."""
    jobs = request.app.state.research_orchestrator.queue.list_jobs(status=status, limit=limit)
    return [j.model_dump() for j in jobs]


@router.get("/jobs/{job_id}")
def get_research_job(request: Request, job_id: str) -> Dict[str, Any]:
    """Retrieve full details of a specific research job including plan, report, and audit logs."""
    job = request.app.state.research_orchestrator.queue.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Research job '{job_id}' not found.")
    return job.model_dump()


@router.post("/jobs/{job_id}/cancel")
def cancel_research_job(request: Request, job_id: str) -> Dict[str, Any]:
    """Cancel an active or queued research job."""
    if request.app.state.research_orchestrator.queue.get_job(job_id) is None:
        raise HTTPException(status_code=404, detail="Unknown research job")
    try:
        job = request.app.state.research_orchestrator.cancel_job(job_id)
        return job.model_dump()
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.post("/jobs/{job_id}/pause")
def pause_research_job(request: Request, job_id: str) -> Dict[str, Any]:
    """Pause an active research job."""
    if request.app.state.research_orchestrator.queue.get_job(job_id) is None:
        raise HTTPException(status_code=404, detail="Unknown research job")
    try:
        job = request.app.state.research_orchestrator.pause_job(job_id)
        return job.model_dump()
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.post("/jobs/{job_id}/resume")
def resume_research_job(request: Request, job_id: str) -> Dict[str, Any]:
    """Resume execution of a paused research job."""
    if request.app.state.research_orchestrator.queue.get_job(job_id) is None:
        raise HTTPException(status_code=404, detail="Unknown research job")
    try:
        job = request.app.state.research_orchestrator.resume_job(job_id)
        return job.model_dump()
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.post("/jobs/{job_id}/approve")
def approve_research_report(request: Request, job_id: str, req: ReviewReportRequest) -> Dict[str, Any]:
    """Human review gate: approve a generated draft research report."""
    if request.app.state.research_orchestrator.queue.get_job(job_id) is None:
        raise HTTPException(status_code=404, detail="Unknown research job")
    if not req.expected_report_hash or req.expected_review_version is None:
        raise HTTPException(status_code=409, detail="Exact displayed report digest and review version required for HTTP approval")
    try:
        job = request.app.state.research_orchestrator.approve_report(job_id, reviewer_id=req.reviewer_id, notes=req.notes, expected_hash=req.expected_report_hash, expected_review_version=req.expected_review_version)
        return job.model_dump()
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.post("/jobs/{job_id}/reject")
def reject_research_report(request: Request, job_id: str, req: ReviewReportRequest) -> Dict[str, Any]:
    """Human review gate: reject a generated draft research report."""
    if not req.notes:
        raise HTTPException(status_code=400, detail="Rejection notes are required explaining why the report was rejected.")
    if request.app.state.research_orchestrator.queue.get_job(job_id) is None:
        raise HTTPException(status_code=404, detail="Unknown research job")
    try:
        job = request.app.state.research_orchestrator.reject_report(job_id, reviewer_id=req.reviewer_id, notes=req.notes)
        return job.model_dump()
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.get("/evidence")
def list_evidence(query: Optional[str] = None) -> List[Dict[str, Any]]:
    """Browse or search the approved offline evidence catalog."""
    if query:
        records = search_sources(query, max_results=15)
    else:
        records = get_all_approved_sources()
    return [r.model_dump() for r in records]


@router.get("/audit")
def list_audit_trail(request: Request, limit: int = Query(default=100,ge=1,le=100)) -> List[Dict[str, Any]]:
    """Retrieve immutable audit events across all research activities."""
    events = request.app.state.research_orchestrator.queue.get_audit_trail(limit=limit)
    return [e.model_dump() for e in events]
