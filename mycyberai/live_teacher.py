"""Protected whoami orchestration. Default registration is disabled, no credentials.

Local consent is not a protected signature. A separately provisioned authority
must mint and verify a single-use ticket; guest admission verifies it again.
"""
import asyncio
import copy
import json
import math
import re
import time
from uuid import uuid4
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from .live_teacher_protocol import canonical, plan_hash, VMX, PROTOCOL, ARGV, Target

BASE_BLOCKERS = ['Gate A/SSH BLOCKED; Gates B/C UNAUTHORIZED',
                 'Clone SSH endpoint, pinned host key, guest identity and boot identity not accepted',
                 'Protected signer/consent broker and independent audit delivery not deployed',
                 'Protected guest admission/helper and Linux containment not accepted']


def whoami_requested(text):
    return bool(re.search(r'\bwhoami\b', text, re.I))


class DisabledProtectedTransport:
    enabled=False
    evidence_kind='UNAVAILABLE'
    async def execute(self, plan, ticket): raise PermissionError('Protected live transport disabled')
    async def cancel(self, plan, ticket): return False


class LiveCreate(BaseModel):
    model_config=ConfigDict(extra='forbid')
    template_id: str=Field(default='whoami',pattern=r'^whoami$')
class LiveControl(BaseModel):
    model_config=ConfigDict(extra='forbid')
    action: str=Field(pattern=r'^(approve|run|cancel)$')
    digest: str=Field(default='',max_length=64)
    consent: StrictBool=False


class LiveTeacher:
    def __init__(self,store,policy,*,enabled=False,target=None,transport=None,authority=None,readiness=None,audit=None,clock=time.time):
        self.store,self.policy,self.clock=store,policy,clock
        self.enabled,self.target=enabled,target
        self.transport=transport or DisabledProtectedTransport()
        self.authority,self.readiness,self.audit=authority,readiness,audit
        self.tasks={};self.tickets={}
        self.audit_lock=asyncio.Lock();self.audit_fault=False

    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS live_teacher(
                id TEXT PRIMARY KEY,conversation TEXT NOT NULL,message INTEGER,
                plan TEXT NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL,
                expires REAL,consumed INTEGER NOT NULL DEFAULT 0,result TEXT,error TEXT,
                cleanup TEXT NOT NULL DEFAULT 'NOT_NEEDED',last_clock REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS live_teacher_events(seq INTEGER PRIMARY KEY,
                session TEXT NOT NULL,at REAL NOT NULL,event TEXT NOT NULL);''')
            # Never replay approval/launch after a restart. Uncertain launches
            # block every subsequent run until independent reconciliation.
            db.execute("UPDATE live_teacher SET state='FAILED',cleanup='UNCONFIRMED',error='RESTART_RECONCILIATION_REQUIRED' WHERE state='RUNNING'")
            db.execute("UPDATE live_teacher SET state='CANCELLED',error='RESTART_REAPPROVAL_REQUIRED' WHERE state='APPROVED'")

    def blockers(self,session=None):
        reasons=[]
        with self.store.connect() as db:
            if db.execute("SELECT 1 FROM live_teacher WHERE error='GUEST_IDENTITY_MISMATCH' LIMIT 1").fetchone():
                reasons.append('Guest execution identity mismatch requires independent reconciliation')
            if db.execute("SELECT 1 FROM live_teacher WHERE cleanup='UNCONFIRMED' AND (? IS NULL OR id!=?) LIMIT 1",(session,session)).fetchone():
                reasons.append('Prior live execution/remote cleanup remains unconfirmed')
        if not self.enabled:reasons.append('Live Teacher activation disabled')
        try:
            if self.target is None:raise ValueError('Approved clone SSH/guest identity missing')
            self.target.validate()
        except (ValueError,TypeError,AttributeError) as exc:reasons.append('Approved target identity invalid: '+str(exc))
        if self.transport.enabled is not True:reasons.append('Protected transport disabled')
        if self.authority is None:reasons.append('Protected signing authority missing')
        if self.audit is None:reasons.append('Independent audit receiver missing')
        if self.audit_fault:reasons.append('Independent audit failure requires reconciliation')
        if self.readiness is None:reasons.extend(BASE_BLOCKERS)
        else:
            try:
                # This provider belongs to the independently protected control
                # plane, never a request body or model-controlled boolean.
                if self.readiness(self.target) is not True:reasons.append('Current gates/containment/identity not accepted')
            except Exception:reasons.append('Readiness attestation unavailable')
        try:self.policy.require('enqueue','operator')
        except PermissionError:reasons.append('Global kill switch active')
        return list(dict.fromkeys(reasons))

    def event(self,db,ident,event):
        if db.execute('SELECT count(*) FROM live_teacher_events').fetchone()[0]>=4096:raise ValueError('Local record capacity reached')
        db.execute('INSERT INTO live_teacher_events(session,at,event) VALUES (?,?,?)',(ident,self.clock(),event))

    async def receipt(self,event,body):
        if self.audit is None or self.audit_fault or self.audit_lock.locked():raise PermissionError('Independent audit unavailable/busy')
        async with self.audit_lock:
            try:
                if await asyncio.wait_for(asyncio.to_thread(self.audit,event,copy.deepcopy(body)),1) is not True:
                    raise PermissionError('Independent durable audit receipt missing')
            except BaseException:
                # Bounded admission despite a late callback. No further exporter
                # submissions; production needs a separately killable exporter.
                self.audit_fault=True
                raise

    def create(self,conversation,message=None):
        ident=str(uuid4());now=self.clock()
        if not math.isfinite(now):raise ValueError('Clock unavailable')
        target=self.target.__dict__ if self.target else {'vmx':VMX,'guest_identity':'UNVERIFIED','ssh_endpoint':'UNCONFIGURED'}
        plan={'version':1,'protocol':PROTOCOL,'session':ident,'conversation':conversation,
              'template':'whoami','target':copy.deepcopy(target),'argv':ARGV[:],
              'timeout_seconds':5,'output_limit_bytes':1024,'max_runs':1,
              'reads':'Username associated with the effective user ID','changes':'No intended persistent changes',
              'operation':'LIVE_EXECUTION','expires_at':now+60}
        reasons=self.blockers();state='BLOCKED' if reasons else 'AWAITING_APPROVAL'
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM conversations WHERE id=?',(conversation,)).fetchone():raise ValueError('Conversation not found')
            if message is not None and not db.execute("SELECT 1 FROM messages WHERE id=? AND conversation_id=? AND role='user'",(message,conversation)).fetchone():raise ValueError('Request ownership mismatch')
            if db.execute('SELECT count(*) FROM live_teacher').fetchone()[0]>=256:raise ValueError('Live lesson capacity reached')
            self.event(db,ident,'PLAN_'+state)
            db.execute('INSERT INTO live_teacher(id,conversation,message,plan,digest,state,last_clock) VALUES (?,?,?,?,?,?,?)',
                       (ident,conversation,message,canonical(plan),plan_hash(plan),state,now))
        return self.get(conversation,ident)

    def get(self,conversation,ident):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM live_teacher WHERE id=? AND conversation=? AND EXISTS(SELECT 1 FROM conversations WHERE id=?)',(ident,conversation,conversation)).fetchone()
            if row is None:raise ValueError('Live lesson not found')
            result=dict(row);result['events']=[dict(r) for r in db.execute('SELECT at,event FROM live_teacher_events WHERE session=? ORDER BY seq',(ident,))]
        result['plan']=json.loads(result['plan']);result['result']=json.loads(result['result']) if result['result'] else None
        reasons=self.blockers(ident)
        if result['state']=='BLOCKED' and not reasons:
            # Opening a separately approved management window can make an
            # existing preview eligible for consent; it never approves/runs it.
            try:self.verify_plan(result)
            except (ValueError,PermissionError):reasons.append('Plan must be recreated after expiry, tampering or readiness change')
            else:
                with self.store.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    changed=db.execute("UPDATE live_teacher SET state='AWAITING_APPROVAL' WHERE id=? AND state='BLOCKED'",(ident,)).rowcount
                    if changed:self.event(db,ident,'READY_FOR_SEPARATE_CONSENT')
                    result['state']=db.execute('SELECT state FROM live_teacher WHERE id=?',(ident,)).fetchone()[0]
        result.update(kind='LIVE_REQUEST',label='NO LIVE OUTPUT',blockers=reasons,execution_enabled=not bool(reasons))
        if result['result']:result['label']=result['result']['evidence_kind']
        return result

    def history(self,conversation,message):
        with self.store.connect() as db:ids=[r[0] for r in db.execute('SELECT id FROM live_teacher WHERE conversation=? AND message=?',(conversation,message))]
        return [self.get(conversation,ident) for ident in ids]

    def verify_plan(self,row):
        p=row['plan']
        if plan_hash(p)!=row['digest'] or p['argv']!=ARGV or p['template']!='whoami' or p['protocol']!=PROTOCOL:
            raise ValueError('Fixed plan integrity failure')
        if self.target is None or p['target']!=self.target.__dict__:raise ValueError('Target identity changed')
        now=self.clock()
        if not math.isfinite(now) or not row['last_clock']<=now<p['expires_at']:raise ValueError('Approval clock/expiry failure')
        if self.blockers(row['id']):raise PermissionError('; '.join(self.blockers(row['id'])))
        return p

    async def control(self,conversation,ident,req):
        row=self.get(conversation,ident)
        if req.action=='cancel':return await self.cancel(conversation,ident)
        plan=self.verify_plan(row)
        if req.digest!=row['digest']:raise ValueError('Exact live plan digest required')
        if req.action=='approve':
            if req.consent is not True or row['state']!='AWAITING_APPROVAL':raise ValueError('Explicit live consent required')
            # Broker authenticates independent operator consent; never substitute
            # a simulation token, local API actor label or HMAC runner secret.
            from .live_teacher_authority import ApprovalPending
            try:ticket=await asyncio.wait_for(self.authority.approve(copy.deepcopy(plan)),3)
            except ApprovalPending as pending:
                with self.store.connect() as db:
                    self.event(db,ident,'PROTECTED_CONSENT_PENDING:'+pending.proposal)
                return self.get(conversation,ident)
            if self.authority.verify(copy.deepcopy(ticket),copy.deepcopy(plan)) is not True:raise PermissionError('Protected approval authentication failed')
            await self.receipt('LIVE_APPROVAL',{'session':ident,'digest':row['digest']})
            self.verify_plan(self.get(conversation,ident))
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                current=db.execute('SELECT state FROM live_teacher WHERE id=?',(ident,)).fetchone()[0]
                if current!='AWAITING_APPROVAL':raise ValueError('Approval cancelled or changed')
                self.event(db,ident,'LIVE_APPROVED')
                db.execute("UPDATE live_teacher SET state='APPROVED',expires=?,last_clock=? WHERE id=?",(plan['expires_at'],self.clock(),ident))
            self.tickets[ident]=copy.deepcopy(ticket)
            return self.get(conversation,ident)
        if row['state']!='APPROVED' or row['consumed'] or ident not in self.tickets:raise ValueError('Live approval missing/consumed')
        await self.receipt('LIVE_REQUEST',{'session':ident,'digest':row['digest']})
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current=dict(db.execute('SELECT * FROM live_teacher WHERE id=?',(ident,)).fetchone())
            if current['state']!='APPROVED' or current['consumed'] or ident not in self.tickets:raise ValueError('Live approval missing/consumed')
            if db.execute("SELECT 1 FROM live_teacher WHERE state='RUNNING' OR cleanup='UNCONFIRMED' LIMIT 1").fetchone():raise ValueError('Prior execution/cleanup unresolved')
            self.verify_plan(row)
            if self.authority.verify(copy.deepcopy(self.tickets[ident]),copy.deepcopy(plan)) is not True:raise PermissionError('Protected approval authentication failed')
            self.event(db,ident,'LIVE_CONSUMED')
            db.execute("UPDATE live_teacher SET state='RUNNING',consumed=1,cleanup='UNCONFIRMED',last_clock=? WHERE id=?",(self.clock(),ident))
        # No await between consuming approval and registering a cancellable task.
        task=asyncio.create_task(self._run(conversation,ident,plan,copy.deepcopy(self.tickets[ident])))
        self.tasks[ident]=task
        return self.get(conversation,ident)

    async def _run(self,conversation,ident,plan,ticket):
        try:
            row=self.get(conversation,ident)
            if row['state']!='RUNNING':return
            self.verify_plan(row)  # Final pre-transport gate/identity check.
            if self.authority.verify(copy.deepcopy(ticket),copy.deepcopy(plan)) is not True:raise PermissionError('Protected approval authentication failed')
            async with asyncio.timeout(18):result=await self.transport.execute(copy.deepcopy(plan),ticket)
            row=self.get(conversation,ident)
            if row['state']!='RUNNING':return
            self.verify_plan(row)
            result=copy.deepcopy(result)
            fields={'session','plan_digest','target','argv','started_at','ended_at','stdout','stderr','exit_code','evidence_kind','termination_confirmed','receipt'}
            if (type(result) is not dict or set(result)!=fields or result['session']!=ident or result['plan_digest']!=plan_hash(plan)
                    or result['target']!=plan['target'] or result['argv']!=ARGV or result['evidence_kind']!=self.transport.evidence_kind
                    or result['evidence_kind'] not in {'OBSERVED LIVE','TEST_FIXTURE'} or result['termination_confirmed'] is not True
                    or type(result['exit_code']) is not int or not 0<=result['exit_code']<=255
                    or any(type(result[k]) is not str for k in ('stdout','stderr'))
                    or sum(len(result[k].encode()) for k in ('stdout','stderr'))>1024
                    or any(type(result[k]) not in (int,float) or not math.isfinite(result[k]) for k in ('started_at','ended_at'))
                    or not row['last_clock']<=result['started_at']<=result['ended_at']<=self.clock()
                    or result['ended_at']-result['started_at']>5):raise ValueError('Authenticated result schema/binding/bounds rejected')
            # Authority authenticates the remote result, not just JSON booleans.
            if self.authority.verify_result(copy.deepcopy(result),copy.deepcopy(plan)) is not True:raise PermissionError('Result authentication failed')
            await self.receipt('LIVE_RESULT',result)
            self.verify_plan(self.get(conversation,ident))
            state='SUCCEEDED' if result['exit_code']==0 else 'FAILED'
            username=result['stdout'].strip()
            valid=bool(re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}\$?\n?',result['stdout']))
            identity_mismatch=result['exit_code']==0 and valid and username!=plan['target']['user']
            if result['exit_code']==0 and (not valid or identity_mismatch):state='FAILED'
            prefix='TEST FIXTURE, not a Kali observation. ' if result['evidence_kind']=='TEST_FIXTURE' else ''
            explanation=(f'whoami reports the username associated with the effective user ID. The returned username is {username}.'
                         if state=='SUCCEEDED' else 'whoami did not return a successful, valid expected username. Inspect the exact stdout, stderr and exit status; no username is inferred.')
            result['explanation']=prefix+explanation
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT state FROM live_teacher WHERE id=?',(ident,)).fetchone()[0]!='RUNNING':return
                self.event(db,ident,'RESULT_'+state)
                db.execute("UPDATE live_teacher SET state=?,result=?,error=?,cleanup='CONFIRMED' WHERE id=?",(state,canonical(result),'GUEST_IDENTITY_MISMATCH' if identity_mismatch else None,ident))
        except asyncio.CancelledError:
            await self._uncertain(conversation,ident,plan,ticket,'CANCELLED','CANCEL_REQUESTED')
        except Exception as exc:
            await self._uncertain(conversation,ident,plan,ticket,'TIMED_OUT' if isinstance(exc,TimeoutError) else 'FAILED',type(exc).__name__)
        finally:
            self.tasks.pop(ident,None);self.tickets.pop(ident,None)

    async def _uncertain(self,conversation,ident,plan,ticket,state,code):
        confirmed=False
        try:
            receipt=await asyncio.wait_for(self.transport.cancel(copy.deepcopy(plan),ticket),3)
            confirmed=self.authority is not None and self.authority.verify_cancel(copy.deepcopy(receipt),copy.deepcopy(plan)) is True
            if confirmed:await self.receipt('LIVE_TERMINATION',{'session':ident,'digest':plan_hash(plan)})
        except BaseException:confirmed=False
        with self.store.connect() as db:
            db.execute('UPDATE live_teacher SET state=?,error=?,cleanup=? WHERE id=?',(state,code,'CONFIRMED' if confirmed else 'UNCONFIRMED',ident))

    async def cancel(self,conversation,ident):
        row=self.get(conversation,ident)
        if row['state'] in {'SUCCEEDED','FAILED','TIMED_OUT','CANCELLED'} and row['cleanup']!='UNCONFIRMED':return row
        with self.store.connect() as db:
            db.execute("UPDATE live_teacher SET state='CANCELLED',error='CANCEL_REQUESTED' WHERE id=?",(ident,))
        try:
            with self.store.connect() as db:self.event(db,ident,'LIVE_CANCEL_REQUESTED')
        except Exception:pass  # Never roll back denial because a local record failed.
        if row['state'] in {'AWAITING_APPROVAL','APPROVED','RUNNING'}:
            try:
                if await asyncio.wait_for(self.authority.revoke(copy.deepcopy(row['plan']),self.tickets.get(ident)),3) is not True:raise PermissionError('Revocation unconfirmed')
            except Exception:
                with self.store.connect() as db:db.execute("UPDATE live_teacher SET cleanup='UNCONFIRMED',error='REVOCATION_UNCONFIRMED' WHERE id=?",(ident,))
        task=self.tasks.get(ident)
        if task:
            task.cancel();await asyncio.gather(task,return_exceptions=True)
            # A task cancelled before its first instruction never launched.
            if ident in self.tasks:
                self.tasks.pop(ident,None);await self._uncertain(conversation,ident,row['plan'],self.tickets.pop(ident,None),'CANCELLED','CANCEL_BEFORE_TASK_START')
        elif row['state']=='APPROVED':
            await self._uncertain(conversation,ident,row['plan'],self.tickets.pop(ident,None),'CANCELLED','CANCEL_BEFORE_LAUNCH')
        elif row['cleanup']=='UNCONFIRMED':
            await self._uncertain(conversation,ident,row['plan'],self.tickets.get(ident),'CANCELLED','TERMINATION_RECONCILIATION')
        return self.get(conversation,ident)

    async def stop(self):
        with self.store.connect() as db:rows=db.execute("SELECT id,conversation FROM live_teacher WHERE state IN ('AWAITING_APPROVAL','APPROVED','RUNNING')").fetchall()
        for row in rows:await self.cancel(row['conversation'],row['id'])

    async def stop_conversation(self,conversation):
        with self.store.connect() as db:ids=[r[0] for r in db.execute("SELECT id FROM live_teacher WHERE conversation=? AND state IN ('AWAITING_APPROVAL','APPROVED','RUNNING')",(conversation,))]
        for ident in ids:await self.cancel(conversation,ident)
        with self.store.connect() as db:
            return not bool(db.execute("SELECT 1 FROM live_teacher WHERE conversation=? AND (state='RUNNING' OR cleanup='UNCONFIRMED') LIMIT 1",(conversation,)).fetchone())

    def router(self):
        router=APIRouter(prefix='/api/conversations/{conversation}/live-teacher',tags=['protected-live-teacher'])
        @router.get('/status')
        def status(conversation:str):
            with self.store.connect() as db:
                if not db.execute('SELECT 1 FROM conversations WHERE id=?',(conversation,)).fetchone():raise HTTPException(404,'Conversation not found')
            reasons=self.blockers()
            return {'implemented':True,'enabled':self.enabled,'configured':self.target is not None and self.authority is not None,
                    'transport':type(self.transport).__name__,'execution_ready':not bool(reasons),'blockers':reasons,
                    'live_verification':'PER_RUN_EVIDENCE_ONLY','note':'Readiness is not evidence of an executed command; inspect authenticated per-run results'}
        @router.post('/plans')
        def create(conversation:str,req:LiveCreate):
            try:return self.create(conversation)
            except ValueError as exc:raise HTTPException(409,str(exc)) from exc
        @router.get('/{ident}')
        def get(conversation:str,ident:str):
            try:return self.get(conversation,ident)
            except ValueError as exc:raise HTTPException(404,str(exc)) from exc
        @router.post('/{ident}/control')
        async def control(conversation:str,ident:str,req:LiveControl):
            try:return await self.control(conversation,ident,req)
            except (ValueError,PermissionError,TimeoutError) as exc:raise HTTPException(409,str(exc)) from exc
        return router
