"""Read-only observations and unverified self-reports. HTTP never executes rollback/tests."""
from threading import Lock
from types import SimpleNamespace
from typing import Literal
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from .manifest import ReleaseManifestBuilder
from .audit import SecurityAuditor
from .orchestrator import TestOrchestrator
from .rollback import RollbackManager
from .checklist import FinalAuditChecklistManager

router=APIRouter(prefix='/api/release',tags=['release_engineering'])
_initialization=Lock()
def context(request):
    with _initialization:
        if not hasattr(request.app.state,'release_engineering'):
            builder=ReleaseManifestBuilder()
            request.app.state.release_engineering=SimpleNamespace(builder=builder,auditor=builder.auditor,
                orchestrator=builder.orchestrator,rollback=builder.rollback_mgr,checklist=FinalAuditChecklistManager(),lock=Lock())
        return request.app.state.release_engineering

class DryRunRollbackRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    subsystem:Literal['config','db_schema','model_registry','learning_progress','research_jobs','mobile_profile']
    target_version:str=Field(min_length=1,max_length=128,pattern=r'^[A-Za-z0-9][A-Za-z0-9_.:-]*$')

class ReportedRun(BaseModel):
    model_config=ConfigDict(extra='forbid',allow_inf_nan=False)
    suite_name:str=Field(min_length=1,max_length=256)
    runner_type:Literal['python','dart','js','qa','security']
    command:str=Field(min_length=1,max_length=2048)
    duration:float=Field(ge=0)
    exit_code:StrictInt=Field(ge=0,le=255)
    total:StrictInt=Field(ge=0,le=10000000)
    passed:StrictInt=Field(ge=0,le=10000000)
    failed:StrictInt=Field(ge=0,le=10000000)
    skipped:StrictInt=Field(ge=0,le=10000000)

@router.get('/manifest')
def get_release_manifest(request:Request):
    ctx=context(request)
    with ctx.lock:return ctx.builder.build_manifest().model_dump()

@router.get('/phases')
def list_phase_statuses(request:Request):
    return {k:v.model_dump() for k,v in context(request).builder.build_phase_records().items()}

@router.get('/security-audit')
def run_security_audit(request:Request):
    ctx=context(request)
    with ctx.lock:return [f.model_dump() for f in ctx.auditor.run_full_security_audit()]

@router.get('/checklist')
def get_final_audit_checklist(request:Request):
    manager=context(request).checklist
    return dict(summary=manager.get_summary(),items=[i.model_dump() for i in manager.get_all_items()])

@router.post('/test-run/record')
def record_test_run(request:Request,body:ReportedRun):
    ctx=context(request)
    with ctx.lock:
        if len(ctx.orchestrator.run_history)>=1000:raise HTTPException(429,'Self-report collection budget exceeded')
        try:result=ctx.orchestrator.record_run(**body.model_dump())
        except ValueError as error:raise HTTPException(422,str(error)) from error
        return result.model_dump()

@router.post('/rollback-dryrun')
def dryrun_rollback(request:Request,req:DryRunRollbackRequest):
    ctx=context(request)
    with ctx.lock:
        if len(ctx.rollback.rollback_history)>=1000:raise HTTPException(429,'Plan collection budget exceeded')
        return ctx.rollback.record_rollback(req.subsystem,req.target_version,'NO_SNAPSHOT_LOADED',[
            'PLAN ONLY: identify an authorized manifest and preserved before-image',
            'PLAN ONLY: require a separately authorized disposable fixture',
            'NOT EXECUTED: no restoration, integrity validation or approval occurred'],
            dict(subsystem=req.subsystem,target_version=req.target_version)).model_dump()
