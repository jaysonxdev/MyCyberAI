"""Opt-in simulation routes: no issuer, shell, native enable or stop-reset endpoint."""
from fastapi import APIRouter,HTTPException,Query
from fastapi.responses import FileResponse
from pydantic import BaseModel,ConfigDict,Field
from pathlib import Path

class Proposal(BaseModel):
    model_config=ConfigDict(extra='forbid')
    profile_id:str=Field(min_length=1,max_length=100)
    scope:dict

class Submission(BaseModel):
    model_config=ConfigDict(extra='forbid')
    ticket:dict


def router(service,engage_application_stop):
    routes=APIRouter()
    def invoke(call):
        try:return call()
        except KeyError:raise HTTPException(404,'Unknown tool or demonstration') from None
        except PermissionError:raise HTTPException(403,'Authorization refused or emergency stop engaged') from None
        except (ValueError,TypeError):raise HTTPException(422,'Invalid demonstration request') from None
        except Exception:raise HTTPException(503,'Local state unavailable; inspect preserved evidence') from None
    @routes.get('/kali-learning')
    def page():return FileResponse(Path(__file__).resolve().parents[2]/'static'/'kali_learning.html')
    @routes.get('/api/kali-learning/tools')
    def tools(q:str=Query('',max_length=120)):
        return invoke(lambda:service.knowledge.search(q))
    @routes.get('/api/kali-learning/tools/{package}')
    def tool(package:str,level:str='beginner',confusion:int=Query(0,ge=0,le=3)):
        return invoke(lambda:{'lesson':service.teach(package,level,confusion),'profiles':service.registry.list(package),'metadata':service.knowledge.entry(package)})
    @routes.post('/api/kali-learning/proposals')
    def propose(body:Proposal):return invoke(lambda:service.propose(body.profile_id,body.scope))
    @routes.post('/api/kali-learning/tasks/{ident}/start')
    def start(ident:str,body:Submission):return invoke(lambda:service.submit(ident,body.ticket))
    @routes.get('/api/kali-learning/tasks/{ident}')
    def task(ident:str):return invoke(lambda:service.result(ident))
    @routes.post('/api/kali-learning/tasks/{ident}/cancel')
    def cancel(ident:str):
        return invoke(lambda:(service.tasks.cancel(ident),service.result(ident))[1])
    @routes.post('/api/kali-learning/emergency-stop')
    async def stop():
        try:
            engage_application_stop(True)
            return {'stopped':True,'reset_available':False}
        except Exception:raise HTTPException(503,'Stop persistence failed; inspect preserved state') from None
    return routes
