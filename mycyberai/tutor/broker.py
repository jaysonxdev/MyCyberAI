"""Disabled tutor guest broker; separate authority, durable admission and cleanup."""
import asyncio
import base64
import copy
import hashlib
import json
import sqlite3
import time
import secrets
from contextlib import closing
from .contracts import canonical,digest,validate_event,validate_artifact
from .protocol import LIMITS,exact,validate_task,safe_preview,identity
from .protocol_authority import verify_window,verify_approval

class BrokerJournal:
    def __init__(self,path,*,state_guard=None,test_mode=False):
        if not test_mode and (state_guard is None or state_guard(path) is not True):raise PermissionError('Protected broker state unavailable')
        self.path=path;self.test_mode=test_mode
        with self.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,digest TEXT,task TEXT,window_id TEXT UNIQUE,state TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,session TEXT,approval TEXT UNIQUE,digest TEXT,ordinal INTEGER,state TEXT,UNIQUE(session,ordinal))')
            db.execute('CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,event TEXT,body TEXT,previous TEXT,hash TEXT)')
            self._verify_audit(db)
            sessions=db.execute("UPDATE sessions SET state='UNCONFIRMED' WHERE state='ACTIVE'").rowcount
            operations=db.execute("UPDATE operations SET state='UNCONFIRMED' WHERE state='RUNNING'").rowcount
            if sessions or operations:self._audit(db,'RESTART_QUARANTINE',{'sessions':sessions,'operations':operations})
    def db(self):
        class DB:
            def __enter__(inner):
                inner.db=sqlite3.connect(self.path,timeout=.1);inner.db.row_factory=sqlite3.Row
                inner.db.execute('PRAGMA synchronous=FULL');inner.db.execute('BEGIN IMMEDIATE');return inner.db
            def __exit__(inner,kind,value,tb):
                try:inner.db.rollback() if kind else inner.db.commit()
                finally:inner.db.close()
        return DB()
    def _verify_audit(self,db):
        previous='0'*64
        for n,r in enumerate(db.execute('SELECT * FROM audit ORDER BY seq'),1):
            if n>2048 or len(r['body'].encode())>32768:raise PermissionError('Broker audit capacity')
            body=json.loads(r['body'])
            expected=digest({'seq':n,'event':r['event'],'body':body,'previous':previous})
            if r['seq']!=n or r['previous']!=previous or r['hash']!=expected:raise PermissionError('Broker audit integrity')
            previous=expected
        return previous
    def _audit(self,db,event,body):
        previous=self._verify_audit(db);n=db.execute('SELECT count(*) FROM audit').fetchone()[0]+1
        text=canonical(body)
        if n>2048 or len(text.encode())>32768:raise PermissionError('Broker audit capacity')
        h=digest({'seq':n,'event':event,'body':body,'previous':previous})
        db.execute('INSERT INTO audit VALUES(?,?,?,?,?)',(n,event,text,previous,h))
    def open(self,task,window,mode):
        with self.db() as db:
            old=db.execute('SELECT * FROM sessions WHERE id=?',(task['session_id'],)).fetchone()
            if mode=='reconcile':
                if old is None or old['digest']!=task['task_digest']:raise PermissionError('Unknown reconciliation scope')
                return
            if old is not None:raise PermissionError('Session replay/restart cannot execute')
            if db.execute("SELECT 1 FROM sessions WHERE state!='CLEANED'").fetchone():raise PermissionError('Prior session unresolved')
            if db.execute('SELECT count(*) FROM sessions').fetchone()[0]>=64:raise PermissionError('Broker history capacity')
            db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(task['session_id'],task['task_digest'],canonical(task),window['id'],'ACTIVE'))
            self._audit(db,'SESSION_ADMITTED',{'task':task,'window':window})
    def next_ordinal(self,session):
        with self.db() as db:return db.execute('SELECT count(*) FROM operations WHERE session=?',(session,)).fetchone()[0]+1
    def admit(self,session,preview,approval,approval_ticket=None):
        with self.db() as db:
            row=db.execute('SELECT state FROM sessions WHERE id=?',(session,)).fetchone()
            if row is None or row['state']!='ACTIVE':raise PermissionError('Session not executable')
            n=db.execute('SELECT count(*) FROM operations WHERE session=?',(session,)).fetchone()[0]+1
            if n>6 or preview['operation_ordinal']!=n:raise PermissionError('Operation count/order')
            if db.execute("SELECT 1 FROM operations WHERE session=? AND state='RUNNING'",(session,)).fetchone():raise PermissionError('One operation at a time')
            try:db.execute('INSERT INTO operations VALUES(?,?,?,?,?,?)',(preview['request_id'],session,approval['id'],preview['digest'],n,'RUNNING'))
            except sqlite3.IntegrityError as error:raise PermissionError('Operation/approval replay') from error
            self._audit(db,'OPERATION_ADMITTED',{'preview':preview,'approval':approval,'approval_ticket':approval_ticket})
    def complete(self,operation,receipt):
        with self.db() as db:
            if db.execute("UPDATE operations SET state='COMPLETED' WHERE id=? AND state='RUNNING'",(operation,)).rowcount!=1:raise PermissionError('Completion without running admission')
            self._audit(db,'OPERATION_COMPLETED',receipt)
    def cleanup(self,session,confirmed):
        with self.db() as db:
            db.execute('UPDATE sessions SET state=? WHERE id=?',('CLEANED' if confirmed else 'UNCONFIRMED',session))
            db.execute("UPDATE operations SET state=? WHERE session=? AND state='RUNNING'",('INTERRUPTED_STOP_CONFIRMED' if confirmed else 'UNCONFIRMED',session))
            self._audit(db,'SESSION_CLEANUP',{'session_id':session,'confirmed':confirmed})
        return confirmed
    def status(self,session):
        with self.db() as db:
            s=db.execute('SELECT state,digest FROM sessions WHERE id=?',(session,)).fetchone()
            ops=[dict(r) for r in db.execute('SELECT id,digest,ordinal,state FROM operations WHERE session=? ORDER BY ordinal',(session,))]
        return {'state':s['state'] if s else 'UNKNOWN','task_digest':s['digest'] if s else None,'operations':ops}

class TutorBroker:
    def __init__(self,backend,lab,executor_identity,journal,verify_authority,*,enabled=False,allow_test_executor=False,clock=time.time,monotonic=time.monotonic):
        self.backend,self.lab,self.executor_identity=backend,lab.validate(),copy.deepcopy(identity(executor_identity))
        self.journal,self.verify_authority=journal,verify_authority;self.enabled=enabled;self.allow_test_executor=allow_test_executor;self.clock=clock
        self.operation=None;self.task=None;self.window=None;self.mode=None;self.cleanup_lock=asyncio.Lock();self.last_cleanup=None;self.artifact_ids=set();self.artifact_bytes=0
        self.monotonic=monotonic;self.monotonic_deadline=None;self.window_deadline=None
    def ready(self):
        if not self.enabled:raise PermissionError('Tutor broker disabled')
        if self.backend.evidence_kind=='test_fixture':
            if not self.allow_test_executor or not self.journal.test_mode:raise PermissionError('Fake broker opt-in required')
        else:
            # The Linux tutor executor is not part of this public source release.
            raise PermissionError('Accepted Linux backend required')  # Linux backend not shipped publicly: fail closed
            self.backend.ready();p=self.backend.policy
            actual={'lab_identity':self.backend.lab.identity,'guest_boot_id':p['boot_id'],'uid':p['uid'],'gid':p['gid'],
                    'runtime_manifest_digest':digest(p['files']),'namespace_digest':digest(p['namespaces'])}
            if actual!=self.executor_identity:raise PermissionError('Native executor readback differs')
    def valid(self):
        if self.clock()>=min(self.task['deadline'],self.window['expires_at']) or self.monotonic()>=self.monotonic_deadline:raise PermissionError('Tutor session expired')
    async def cleanup(self):
        async with self.cleanup_lock:
            if self.last_cleanup is not None and self.last_cleanup['confirmed']:return copy.deepcopy(self.last_cleanup)
            settled=True
            if self.operation and self.operation is not asyncio.current_task() and not self.operation.done():
                self.operation.cancel()
                try:
                    _,pending=await asyncio.wait({self.operation},timeout=1)
                    settled=not pending
                except BaseException:settled=False
            try:confirmed=await asyncio.wait_for(self.backend.cleanup(self.task['session_id']),4) is True
            except BaseException:confirmed=False
            confirmed=confirmed and settled
            if confirmed and hasattr(self.backend,'dispose'):
                try:self.backend.dispose()
                except Exception:confirmed=False
            try:confirmed=self.journal.cleanup(self.task['session_id'],confirmed) is True
            except Exception:confirmed=False
            self.last_cleanup={'session_id':self.task['session_id'],'task_digest':self.task['task_digest'],
                               'executor_identity':self.executor_identity,'confirmed':confirmed,
                               'proof_kind':self.backend.evidence_kind,'evidence':'EXECUTOR_RECONCILED' if confirmed else 'UNCONFIRMED'}
            return copy.deepcopy(self.last_cleanup)
    async def _execute(self,channel,preview,approval):
        ident=preview['request_id'];events=[];total=0;terminal=False
        try:
            seconds=min(10,self.task['deadline']-self.clock(),approval['expires_at']-self.clock(),self.monotonic_deadline-self.monotonic())
            backend_preview=self.backend.resolve_preview(preview['request']);backend_preview.pop('digest')
            backend_preview.update(session_id=self.task['session_id'],request_id=ident);backend_preview['digest']=digest(backend_preview)
            async with asyncio.timeout(seconds):
                await channel.send('admitted',{'operation_id':ident,'preview_digest':preview['digest']})
                async for event in self.backend.execute(self.task['session_id'],ident,copy.deepcopy(backend_preview)):
                    self.valid();validate_event(event,ident,len(events),self.backend.evidence_kind)
                    if terminal or (not events and event['type']!='started') or (events and event['type']=='started'):raise ValueError('Event ordering')
                    if event['type']=='started':
                        if event['data']['preview_digest']!=backend_preview['digest']:raise PermissionError('Backend preview mismatch')
                        event=copy.deepcopy(event);event['data']['preview_digest']=preview['digest']
                    if events and event['at']<events[-1]['at']:raise ValueError('Event clock reversed')
                    total+=len(canonical(event).encode())
                    if total>65536:raise ValueError('Result bound')
                    if event['type']=='artifact':
                        a=validate_artifact(event['data']);raw=self.backend.read_artifact_bytes(a['id'])
                        if (a['id'] in self.artifact_ids or len(self.artifact_ids)>=16 or len(raw)!=a['bytes']
                            or hashlib.sha256(raw).hexdigest()!=a['sha256'] or self.artifact_bytes+len(raw)>1048576):raise ValueError('Artifact integrity/budget')
                        for offset in range(0,len(raw),3072):
                            await channel.send('artifact_chunk',{'operation_id':ident,'artifact_id':a['id'],'offset':offset,'data_base64':base64.b64encode(raw[offset:offset+3072]).decode()})
                        await channel.send('artifact_end',{'operation_id':ident,**a})
                        self.artifact_ids.add(a['id']);self.artifact_bytes+=len(raw)
                    events.append(event);terminal=event['type'] in {'exited','completed'}
                    await channel.send('event',event)
                if not terminal:raise ValueError('Interrupted backend completion')
                receipt={'operation_id':ident,'preview_digest':preview['digest'],
                                    'event_count':len(events),'event_digest':digest(events),'executor_identity':self.executor_identity,
                                    'proof_kind':self.backend.evidence_kind,'status':'COMPLETED'}
                self.journal.complete(ident,receipt)
                await channel.send('operation_result',receipt)
        except asyncio.CancelledError:
            try:await channel.send('error',{'operation_id':ident,'reason':'OPERATION_INTERRUPTED_OR_REJECTED'})
            except BaseException:pass
        except BaseException:
            try:await channel.send('error',{'operation_id':ident,'reason':'OPERATION_INTERRUPTED_OR_REJECTED'})
            except BaseException:pass
            # EOF wakes serve's independent cleanup path; do not recursively
            # acquire cleanup_lock from the operation being cancelled.
            await channel.close()

    async def serve(self,channel):
        heartbeat=None
        try:
            if not self.enabled:raise PermissionError('Tutor broker disabled')
            _,body=await channel.receive({'open'},opening=True);exact(body,{'task','window','mode'})
            self.mode=body['mode']
            if self.mode not in {'execute','reconcile'}:raise PermissionError('Opening mode')
            self.task=validate_task(body['task'],self.lab,self.executor_identity,self.clock(),reconcile=self.mode=='reconcile')
            if channel.binding['session_id']!=self.task['session_id'] or channel.binding['task_digest']!=self.task['task_digest']:raise PermissionError('Opening task binding')
            self.window=verify_window(body['window'],self.verify_authority,self.task,self.clock(),self.mode)
            self.monotonic_deadline=self.monotonic()+min(120,max(0,self.task['deadline']-self.clock()))
            self.window_deadline=self.monotonic()+min(125,self.window['expires_at']-self.clock())
            if self.mode=='execute':self.ready()
            from .journal_service import ProtectedJournalClient
            if type(self.journal) is ProtectedJournalClient:self.journal.bind_window(body['window'])
            self.journal.open(self.task,self.window,self.mode)
            channel.binding['guest_nonce']=secrets.token_hex(32)
            await channel.send('hello',{'executor_identity':self.executor_identity,'proof_kind':self.backend.evidence_kind})
            _,ready=await channel.receive({'ready'});exact(ready,set())
            async def beat():
                while True:
                    if self.clock()>=self.window['expires_at'] or self.monotonic()>=self.window_deadline:
                        if self.mode=='execute':await channel.send('cleanup_result',await self.cleanup())
                        await channel.close();return
                    if self.mode=='execute' and (self.clock()>=self.task['deadline'] or self.monotonic()>=self.monotonic_deadline):
                        await channel.send('cleanup_result',await self.cleanup());await channel.close();return
                    await channel.send('heartbeat',{})
                    deadline=min(self.window_deadline,self.monotonic_deadline) if self.mode=='execute' else self.window_deadline
                    await asyncio.sleep(min(1,max(.001,deadline-self.monotonic())))
            heartbeat=asyncio.create_task(beat())
            while True:
                kind,b=await channel.receive({'heartbeat','propose_operation','cancel','cleanup','reconcile','close'})
                expired=self.clock()>=self.window['expires_at'] or self.monotonic()>=self.window_deadline
                # Expiry revokes execution, never the ability to stop owned work.
                # This is authenticated old-session cleanup, not a renewed grant.
                if kind in {'cancel','cleanup'} and self.mode=='execute':
                    exact(b,{'session_id','task_digest','reason'})
                    if b['session_id']!=self.task['session_id'] or b['task_digest']!=self.task['task_digest'] or b['reason'] not in {'STOP','COMPLETE','FAILURE'}:raise PermissionError('Cleanup binding')
                    await channel.send('cleanup_result',await self.cleanup())
                    if expired:break
                    continue
                if expired:raise PermissionError('Window expired')
                if kind=='heartbeat':exact(b,set());continue
                if kind=='close':exact(b,set());break
                if kind=='reconcile':
                    exact(b,{'session_id','task_digest'})
                    if b!={'session_id':self.task['session_id'],'task_digest':self.task['task_digest']}:raise PermissionError('Reconciliation binding')
                    s=self.journal.status(self.task['session_id'])
                    await channel.send('reconcile_result',{'session_id':self.task['session_id'],'task_digest':self.task['task_digest'],
                                       'executor_identity':self.executor_identity,'proof_kind':self.backend.evidence_kind,**s});continue
                if self.mode!='execute':raise PermissionError('Recovered connection is read-only')
                self.valid();self.ready()
                exact(b,{'version','session_id','operation_id','request','resolved_preview','preview_digest','task_digest','approval'})
                p=b['resolved_preview']
                if (type(b['version']) is not int or b['version']!=1 or b['session_id']!=self.task['session_id'] or b['task_digest']!=self.task['task_digest']
                    or b['operation_id']!=p['request_id'] or b['request']!=p['request'] or b['preview_digest']!=p['digest']):raise PermissionError('Operation envelope binding')
                safe_preview(p,self.task,self.window['id'],self.backend.resolve_preview,self.journal.next_ordinal(self.task['session_id']))
                approval=verify_approval(b['approval'],self.verify_authority,self.task,self.window,p,self.clock())
                if self.operation and not self.operation.done():raise PermissionError('Concurrent operation rejected')
                self.journal.admit(self.task['session_id'],p,approval,approval_ticket=b['approval'])
                self.operation=asyncio.create_task(self._execute(channel,p,approval))
        except BaseException:
            if self.task and self.mode=='execute':
                try:await channel.send('cleanup_result',await self.cleanup())
                except BaseException:pass
        finally:
            if heartbeat:heartbeat.cancel();await asyncio.gather(heartbeat,return_exceptions=True)
            if self.task and self.mode=='execute':await self.cleanup()
            await channel.close()
