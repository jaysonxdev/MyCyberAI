"""One engine boundary; no configured privileged scope issuer or execution authority."""
from .controller import UnifiedAgentController
from .models import JobRecord

def denied(controller,mode,action,authorization=None,scope=None,target=None):
    if type(controller) is not UnifiedAgentController:
        return {'status':'DENIED','reason':'SERVER_VERIFIED_AUTHORITY_UNAVAILABLE','execution_authorized':False,'simulation_executed':False}
    return controller.authorize_engine_call(mode,action,scope=scope,target=target,authorization=authorization)

def job_scope(job):
    return job.scope if type(job) is JobRecord else None
