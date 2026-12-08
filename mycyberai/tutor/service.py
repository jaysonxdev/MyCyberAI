"""Durable local UI service; default has no executor and never enrolls a lab."""
import asyncio
import hashlib
import json
from .contracts import Lab,canonical
from .controller import Tutor
from .planner import OllamaPlanner


class TutorService:
    def __init__(self,store,client,*,factory=None,allowed=lambda:True):
        self.store,self.client,self.factory=store,client,factory
        self.allowed=allowed;self.follower_task=None
        self.controllers={};self.tasks={};self.goals={};self.errors={};self.following=False

    def initialize(self):
        with self.store.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS tutor_sessions(id TEXT PRIMARY KEY,owner TEXT NOT NULL,goal TEXT NOT NULL,body TEXT NOT NULL)')
            for row in db.execute('SELECT * FROM tutor_sessions').fetchall():
                body=json.loads(row['body'])
                if body['state'] not in {'COMPLETE','FAILED','CANCELLED','CLEANUP_UNCONFIRMED','UNSUPPORTED'}:
                    body['pending']=None
                    body['state']='CLEANUP_UNCONFIRMED' if body['steps'] else 'CANCELLED'
                    body['cleanup']='UNCONFIRMED' if body['steps'] else 'NOT_LAUNCHED'
                    body.setdefault('errors',[]).append('RESTART_RECONCILIATION_REQUIRED_NO_REPLAY')
                    db.execute('UPDATE tutor_sessions SET body=? WHERE id=?',(canonical(body),row['id']))

    def save(self,body):
        text=canonical(body)
        if len(text.encode())>1048576:raise ValueError('Tutor history budget')
        with self.store.connect() as db:
            db.execute('UPDATE tutor_sessions SET body=? WHERE id=?',(text,body['id']))

    def view(self,ident,owner):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM tutor_sessions WHERE id=? AND owner=?',(ident,owner)).fetchone()
        if row is None:raise PermissionError('Tutor session unavailable to this browser')
        body=json.loads(row['body'])
        body.update(goal=row['goal'],busy=ident in self.tasks and not self.tasks[ident].done(),
                    label={'test_fixture':'TEST FIXTURE — no Kali command ran','unavailable':'EXECUTION UNAVAILABLE — planning only',
                           'real_execution':'REAL EXECUTION — accepted Linux backend'}.get(body['evidence_kind'],'UNVERIFIED'),
                    error=self.errors.get(ident),lab_enrolled=body['evidence_kind']=='real_execution')
        return body

    def create(self,goal,owner,required_capabilities=()):
        if not self.allowed():raise PermissionError('Global stop is active')
        if type(goal) is not str or not 1<=len(goal)<=2000:raise ValueError('Bounded learning goal required')
        if (not isinstance(required_capabilities,(list,tuple)) or len(required_capabilities)>3
            or any(x not in {'http_request','socket_observation','packet_capture','system_identity'} for x in required_capabilities)):
            raise ValueError('Unknown operator evidence requirement')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT count(*) FROM tutor_sessions').fetchone()[0]>=64:raise ValueError('Tutor history capacity reached')
            if self.following or any(not t.done() for t in self.tasks.values()):raise ValueError('Tutor reasoning already active')
            if any(t.state not in {'COMPLETE','FAILED','CANCELLED','CLEANUP_UNCONFIRMED','UNSUPPORTED'} for t in self.controllers.values()):
                raise ValueError('Close the current tutor session first')
            for row in db.execute('SELECT body FROM tutor_sessions').fetchall():
                old=json.loads(row['body'])
                if old['state'] not in {'COMPLETE','FAILED','CANCELLED','CLEANUP_UNCONFIRMED','UNSUPPORTED'}:
                    raise ValueError('A durable tutor session is still active')
                if old['steps'] and old['cleanup'] not in {'CONFIRMED','NOT_LAUNCHED'}:raise ValueError('Prior session cleanup must be reconciled; no new execution session')
            # Planning-only specification; explicitly NOT an enrolled live VM/target.
            tutor=(self.factory() if self.factory else Tutor(OllamaPlanner(self.client),
                   Lab('offline-contract-not-enrolled','training-http',18080,'/opt/mycyberai-training/planning')))
            tutor.checkpoint=self.save;ident=tutor.session
            tutor.required_capabilities=tuple(required_capabilities)
            db.execute('INSERT INTO tutor_sessions VALUES(?,?,?,?)',(ident,owner,goal,canonical(tutor.snapshot())))
        self.controllers[ident]=tutor;self.goals[ident]=goal
        return self.view(ident,owner)

    def sessions(self,owner):
        with self.store.connect() as db:
            rows=db.execute('SELECT id,goal,body FROM tutor_sessions WHERE owner=? ORDER BY rowid DESC LIMIT 20',(owner,)).fetchall()
        return [{'id':r['id'],'goal':r['goal'],'state':json.loads(r['body'])['state']} for r in rows]

    def spawn(self,ident,operation):
        if self.following or any(not t.done() for t in self.tasks.values()):raise ValueError('Tutor reasoning or execution already active')
        async def work():
            try:await operation()
            except asyncio.CancelledError:pass
            except Exception as error:
                self.errors[ident]=type(error).__name__+' — operation stopped; inspect state and cleanup'
                tutor=self.controllers[ident];tutor.errors.append('OPERATION_FAILED:'+type(error).__name__)
                try:tutor.save()
                except Exception:pass # cleanup already ran independently; do not fabricate durable success
        self.tasks[ident]=asyncio.create_task(work())

    async def control(self,ident,owner,action,preview_digest='',consent=False):
        self.view(ident,owner)
        if action!='cancel' and not self.allowed():raise PermissionError('Global stop is active')
        tutor=self.controllers.get(ident)
        if tutor is None:raise PermissionError('Recovered history is read-only; create a new session')
        if action=='cancel':await tutor.cancel()
        elif action=='plan':self.spawn(ident,lambda:tutor.propose(self.goals[ident]))
        elif action=='approve':
            if tutor.kind=='unavailable':raise PermissionError('No accepted executor or enrolled target; approval cannot enable execution')
            if consent is not True:raise PermissionError('Explicit per-operation approval required')
            await tutor.approve(preview_digest)
        elif action=='run':
            if tutor.kind=='unavailable':raise PermissionError('Execution unavailable; no command ran')
            token=tutor.grant[0] if tutor.grant else ''
            async def run_and_observe():
                await tutor.execute(token)
                if tutor.state=='OBSERVING':await tutor.propose(self.goals[ident])
            self.spawn(ident,run_and_observe)
        else:raise ValueError('Unknown tutor control')
        return self.view(ident,owner)

    async def follow_up(self,ident,owner,question):
        if not self.allowed():raise PermissionError('Global stop is active')
        body=self.view(ident,owner)
        tutor=self.controllers.get(ident)
        if not body['evidence']:raise ValueError('No observed tool evidence exists')
        if tutor is None:
            # History can still be queried without resurrecting approvals/execution state.
            tutor=Tutor(OllamaPlanner(self.client),Lab('offline-history','training-http',18080,'/opt/mycyberai-training/history'))
            tutor.evidence=body['evidence']
        if self.following or any(not t.done() for t in self.tasks.values()):raise ValueError('Tutor model is busy')
        self.following=True;self.follower_task=asyncio.current_task()
        try:return await tutor.follow_up(question)
        finally:self.following=False;self.follower_task=None

    async def close(self):
        if self.follower_task and self.follower_task is not asyncio.current_task():self.follower_task.cancel()
        for tutor in self.controllers.values():
            if tutor.state not in {'COMPLETE','CANCELLED','FAILED','CLEANUP_UNCONFIRMED','UNSUPPORTED'}:await tutor.cancel()
        await asyncio.gather(*self.tasks.values(),return_exceptions=True)


def owner_hash(cookie):return hashlib.sha256(cookie.encode()).hexdigest()
