from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from typing import Literal
from .digest import Digest
from .engine import ResearchEngine
from .feeds import Feeds
from .kali import MockKaliAdapter
from .network import OfficialHTTP
from .policy import Policy
from .repository import IntelligenceStore
from .updates import UpdateChecker

class StrictRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
class JobRequest(StrictRequest):
    kind: Literal['review','feed_sync','update_check']='review'
    topic: str=Field(default='',max_length=200)
    max_seconds: int=Field(default=7200,ge=1,le=7200)
    max_experiments: int=Field(default=10,ge=1,le=10)
class KillRequest(StrictRequest):
    enabled: bool
class PauseRequest(StrictRequest):
    paused: StrictBool
    consent: StrictBool=False

class Intelligence:
    def __init__(self, store, settings):
        self.repository=IntelligenceStore(store)
        self.policy=Policy(self.repository)
        self.http=OfficialHTTP(self.repository,self.policy)
        self.feeds=Feeds(self.repository,self.policy,self.http)
        self.feeds.allowed_sources=settings.research_sources
        self.updates=UpdateChecker(self.repository,self.policy,self.http,settings)
        self.digest=Digest(self.repository,settings.digest_offset_minutes)
        self.engine=ResearchEngine(self.repository,self.policy,self.feeds,self.updates,self.digest,settings)
        self.kali=MockKaliAdapter()
        self.settings=settings

    def router(self):
        router=APIRouter(prefix='/api/intelligence',tags=['intelligence'])
        @router.get('/dashboard')
        async def dashboard():
            return {'policy':self.policy.snapshot(),'online':self.settings.research_online,
                    'jobs':self.repository.jobs(),'findings':self.repository.claims(),
                    'memory':self.repository.memory(),
                    'feeds':[self.repository.feed(s) for s in ('nvd','cisa_kev','cve')],
                    'digest':self.digest.latest(),'updates':self.repository.updates(),
                    'runtime':self.engine.status(),
                    'kali':await self.kali.discover()}
        @router.get('/jobs')
        async def jobs(): return self.repository.jobs()
        @router.get('/runtime')
        async def runtime(): return self.engine.status()
        @router.post('/queue-control')
        async def pause(req: PauseRequest):
            self.policy.require('cancel' if req.paused else 'enqueue','operator')
            if not req.paused and req.consent is not True:
                raise HTTPException(409,'Explicit consent required to release pending jobs')
            self.repository.queue_paused(req.paused)
            if req.paused and self.engine.active_id:
                self.engine.cancel(self.engine.active_id)
            return self.engine.status()
        @router.post('/jobs',status_code=201)
        async def enqueue(req: JobRequest):
            self.policy.require('enqueue','operator')
            if req.kind!='review' and not self.settings.research_online:
                raise HTTPException(409,'Online metadata reads are disabled. Set MYCYBERAI_RESEARCH_ONLINE=1 before starting the server.')
            try:
                return self.repository.enqueue(req.kind,req.topic.strip(),req.max_seconds,req.max_experiments)
            except ValueError as exc:
                raise HTTPException(409,str(exc)) from exc
        @router.get('/jobs/{ident}')
        async def job(ident: str):
            result=self.repository.job(ident)
            if result is None: raise HTTPException(404,'Research job not found')
            with self.repository.store.connect() as db:
                result['results']=[dict(r) for r in db.execute('SELECT * FROM intel_experiments WHERE job_id=? ORDER BY created_at',(ident,))]
            return result
        @router.post('/jobs/{ident}/cancel')
        async def cancel(ident: str):
            if self.repository.job(ident) is None: raise HTTPException(404,'Research job not found')
            self.engine.cancel(ident)
            return self.repository.job(ident)
        @router.post('/kill-switch')
        async def kill(req: KillRequest):
            self.engine.kill(req.enabled)
            return self.policy.snapshot()
        @router.get('/memory')
        async def memory(): return self.repository.memory()
        @router.get('/digest')
        async def digest(): return self.digest.latest()
        @router.get('/kali')
        async def kali(): return await self.kali.discover()
        @router.get('/kali/{tool_id}/version')
        async def kali_version(tool_id: str, minimum: str='0.0.0'):
            try: return await self.kali.check_version(tool_id,minimum)
            except ValueError as exc: raise HTTPException(422,str(exc)) from exc
        return router
