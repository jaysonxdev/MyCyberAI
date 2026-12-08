import base64
from fastapi import APIRouter,HTTPException,Query
from pydantic import Field
from .models import Strict,TargetCreate,TargetApproval,Proposal,Approval,CaptureRequest
from .packets import capture_plan,summarize_pcap
class CaptureUpload(Strict):
    data_base64:str=Field(max_length=2796204)
    authorization:str=Field(min_length=20,max_length=500)
def router(lab,intelligence):
    api=APIRouter(prefix='/api/lab',tags=['laboratory'])
    @api.get('/dashboard')
    async def dashboard():
        return {'execution_configured':lab.settings.lab_enabled,'runner_mode':lab.backend.evidence_kind,
                'kill_switch':lab.policy.intelligence.killed(),'targets':lab.repo.targets(),'runs':lab.repo.runs(),
                'audit_integrity':lab.repo.integrity(),'experiments':['host_discovery','tcp_ports'],
                'capture_enabled':False,'mitm_enabled':False,'warning':'Proposals and approvals do not prove execution. A separate manually provisioned runner and root-owned target policy are required.'}
    @api.post('/targets',status_code=201)
    async def target(req:TargetCreate):return lab.register(req.model_dump())
    @api.post('/targets/{ident}/authorize')
    async def authorize(ident:str,req:TargetApproval):return lab.authorize_target(ident)
    @api.post('/targets/{ident}/revoke')
    async def revoke(ident:str):return await lab.revoke(ident)
    @api.post('/proposals',status_code=201)
    async def propose(req:Proposal):return lab.propose(req)
    @api.post('/runs/{ident}/approve')
    async def approve(ident:str,req:Approval):return lab.approve(ident,req.plan_hash)
    @api.post('/runs/{ident}/execute',status_code=202)
    async def execute(ident:str):return await lab.execute(ident)
    @api.post('/runs/{ident}/cancel')
    async def cancel(ident:str):return await lab.cancel(ident)
    @api.get('/runs/{ident}')
    async def run(ident:str):return lab.repo.run(ident)
    @api.get('/runs/{ident}/events')
    async def events(ident:str,after:int=Query(0,ge=0)):
        lab.repo.run(ident);return lab.repo.events(ident,after)
    @api.get('/runs/{ident}/teaching')
    async def teaching(ident:str):return lab.teaching_context(ident)
    @api.post('/emergency-stop')
    async def stop():
        intelligence.engine.kill(True) # Unified callback also closes RO session and cancels research.
        return {'kill_switch':True,'message':'Stop requested. Check each run remote_stop field; an unconfirmed remote stop is never reported as successful.'}
    @api.post('/capture/plan')
    async def capture(req:CaptureRequest):
        lab.require('propose','operator');target=lab.repo.target(req.target_id)
        return capture_plan(req,target)
    @api.post('/capture/analyze')
    async def analyze(req:CaptureUpload):
        lab.require('propose','operator')
        try:summary=summarize_pcap(base64.b64decode(req.data_base64,validate=True))
        except (ValueError,TypeError):raise HTTPException(422,'Invalid or oversized supported PCAP') from None
        lab.repo.audit('offline_capture_summary',{'sha256':summary['sha256'],'packets':summary['packets'],'authorization':req.authorization})
        return summary
    return api
