from fastapi import APIRouter,HTTPException,Request,Response
from pydantic import BaseModel,ConfigDict,Field,StrictBool
from typing import Literal
import secrets
import re
from .service import owner_hash

class Strict(BaseModel):model_config=ConfigDict(extra='forbid')
class Goal(Strict):
    goal:str=Field(min_length=1,max_length=2000)
    required_capabilities:list[Literal['http_request','socket_observation','packet_capture']]=Field(default_factory=list,max_length=3)
class Control(Strict):
    action:Literal['plan','approve','run','cancel']
    digest:str=Field(default='',max_length=64)
    consent:StrictBool=False
class Question(Strict):question:str=Field(min_length=1,max_length=2000)

def router(service):
    r=APIRouter(prefix='/api/tutor',tags=['bounded tutor'])
    def owner(request):
        cookie=request.cookies.get('mycyberai_tutor')
        if not cookie or not re.fullmatch('[0-9a-f]{64}',cookie):raise HTTPException(403,'Tutor browser session required')
        return owner_hash(cookie)
    def write_guard(request):
        origin=request.headers.get('origin')
        expected=f'{request.url.scheme}://{request.url.netloc}'
        if origin!=expected:raise HTTPException(403,'Same-origin tutor request required')
    def denied(error):return HTTPException(403 if isinstance(error,PermissionError) else 409,str(error))
    @r.get('/status')
    def status():return {'version':1,'execution_available':False,'label':'EXECUTION UNAVAILABLE','reason':'No accepted real executor; Windows deployment remains paused'}
    @r.post('/sessions',status_code=201)
    def create(body:Goal,request:Request,response:Response):
        write_guard(request)
        cookie=request.cookies.get('mycyberai_tutor')
        if not cookie or not re.fullmatch('[0-9a-f]{64}',cookie):cookie=secrets.token_hex(32)
        try:result=service.create(body.goal,owner_hash(cookie),body.required_capabilities)
        except (ValueError,PermissionError) as e:raise denied(e)
        response.set_cookie('mycyberai_tutor',cookie,httponly=True,samesite='strict',secure=request.url.scheme=='https')
        return result
    @r.get('/sessions')
    def sessions(request:Request):return service.sessions(owner(request))
    @r.get('/sessions/{ident}')
    def get(ident:str,request:Request):
        try:return service.view(ident,owner(request))
        except PermissionError as e:raise denied(e)
    @r.post('/sessions/{ident}/control')
    async def control(ident:str,body:Control,request:Request):
        write_guard(request)
        try:return await service.control(ident,owner(request),body.action,body.digest,body.consent)
        except (ValueError,PermissionError,TimeoutError) as e:raise denied(e)
    @r.post('/sessions/{ident}/follow-up')
    async def follow(ident:str,body:Question,request:Request):
        write_guard(request)
        try:return await service.follow_up(ident,owner(request),body.question)
        except (ValueError,PermissionError,TimeoutError) as e:raise denied(e)
    return r
