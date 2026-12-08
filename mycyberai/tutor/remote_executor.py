"""Disabled host adapter for the separate tutor protocol. Never starts SSH/services."""
import asyncio
import base64
import copy
import hashlib
import secrets
import time
from .contracts import resolve,digest,canonical,validate_event,validate_artifact
from .protocol import LIMITS,exact,identity,validate_task,bound_preview,safe_preview,uuid
from .protocol_authority import verify_window,verify_approval

class RemoteTutorExecutor:
    def __init__(self,channel,authority,lab,executor_identity,*,enabled=False,allow_test_transport=False,native_guard=None,resolver=None,clock=time.time,monotonic=time.monotonic):
        self.channel,self.authority,self.lab=channel,authority,lab.validate()
        self.executor_identity=copy.deepcopy(identity(executor_identity));self.enabled=enabled;self.allow_test_transport=allow_test_transport
        self.native_guard,self.resolver,self.clock=native_guard,resolver,clock
        self.evidence_kind=channel.wire.evidence_kind;self.task=None;self.window=None;self.mode=None
        self.requests=set();self.approvals={};self.artifacts={};self.artifact_metadata={};self.partial={};self.artifact_bytes=0
        self.active=None;self.abandoned=set();self.controls=asyncio.Queue(8);self.reader=None;self.heartbeat=None
        self.connected=False;self.closing=False;self.last_cleanup=None;self.errors=[]
        self.receipts={};self.cleanup_envelope=None;self.reconcile_envelope=None
        self.monotonic=monotonic;self.monotonic_deadline=None
    def ready(self):
        if not self.enabled:raise PermissionError('Separate tutor executor disabled')
        if self.evidence_kind=='test_fixture':
            if not self.allow_test_transport:raise PermissionError('Fake transport opt-in required')
        elif self.evidence_kind=='real_execution':
            if self.native_guard is None or self.resolver is None or getattr(self.channel.wire,'carrier_cleanup',None) is None or self.native_guard() is not True:
                raise PermissionError('Native tutor WFP/service-token/runtime admission unavailable')
        else:raise PermissionError('Executor provenance unavailable')
        return True
    def local_preview(self,request):
        return self.resolver(request) if self.resolver else resolve(request,self.lab,self.artifact_metadata)
    async def connect(self,task,window,*,mode='execute'):
        self.ready()
        if self.connected or self.task is not None:raise PermissionError('No automatic connection/session replay')
        validate_task(task,self.lab,self.executor_identity,self.clock(),reconcile=mode=='reconcile')
        w=verify_window(window,self.authority.verify,task,self.clock(),mode)
        self.task,self.window,self.mode=copy.deepcopy(task),copy.deepcopy(window),mode
        self.monotonic_deadline=self.monotonic()+min(120,max(0,task['deadline']-self.clock()))
        self.channel.binding={'session_id':task['session_id'],'task_digest':task['task_digest'],'host_nonce':secrets.token_hex(32)}
        try:
            await self.channel.send('open',{'task':task,'window':window,'mode':mode})
            _,hello=await self.channel.receive({'hello'},hello=True);exact(hello,{'executor_identity','proof_kind'})
            if hello['executor_identity']!=self.executor_identity or hello['proof_kind']!=self.evidence_kind:raise PermissionError('Peer identity/provenance')
            await self.channel.send('ready',{});self.connected=True
            self.reader=asyncio.create_task(self._read())
            self.heartbeat=asyncio.create_task(self._beat(w['expires_at']))
        except BaseException:
            await self.channel.close();raise
    async def _beat(self,expiry):
        try:
            while self.connected:
                if self.clock()>=expiry:raise PermissionError('Tutor window expired')
                await self.channel.send('heartbeat',{});await asyncio.sleep(1)
        except BaseException:
            if self.connected:await self.channel.close()
    def _scope(self,b):
        if b['session_id']!=self.task['session_id'] or b['task_digest']!=self.task['task_digest'] or b['executor_identity']!=self.executor_identity or b['proof_kind']!=self.evidence_kind:
            raise PermissionError('Receipt scope/provenance mismatch')
    async def _read(self):
        try:
            while self.connected:
                kind,b=await self.channel.receive({'heartbeat','admitted','event','operation_result','artifact_chunk','artifact_end','cleanup_result','reconcile_result','error'})
                if kind=='heartbeat':exact(b,set());continue
                if kind=='cleanup_result':
                    exact(b,{'session_id','task_digest','executor_identity','confirmed','proof_kind','evidence'});self._scope(b)
                    if type(b['confirmed']) is not bool or b['evidence']!=('EXECUTOR_RECONCILED' if b['confirmed'] else 'UNCONFIRMED'):raise ValueError('Cleanup receipt')
                    self.last_cleanup=b;self.cleanup_envelope=copy.deepcopy(self.channel.last_verified_envelope);self.controls.put_nowait((kind,b));continue
                if kind=='reconcile_result':
                    exact(b,{'session_id','task_digest','executor_identity','proof_kind','state','operations'});self._scope(b)
                    if b['state'] not in {'CLEANED','UNCONFIRMED','ACTIVE','UNKNOWN'} or type(b['operations']) is not list or len(b['operations'])>6:raise ValueError('Reconciliation receipt')
                    from .protocol import hex_value
                    for ordinal,operation in enumerate(b['operations'],1):
                        exact(operation,{'id','digest','ordinal','state'});uuid(operation['id']);hex_value(operation['digest'])
                        if type(operation['ordinal']) is not int or operation['ordinal']!=ordinal or operation['state'] not in {'RUNNING','COMPLETED','UNCONFIRMED','INTERRUPTED_STOP_CONFIRMED'}:raise ValueError('Reconciliation operation state')
                        if b['state']=='CLEANED' and operation['state'] not in {'COMPLETED','INTERRUPTED_STOP_CONFIRMED'}:raise PermissionError('Inconsistent reconciliation')
                    self.reconcile_envelope=copy.deepcopy(self.channel.last_verified_envelope);self.controls.put_nowait((kind,b));continue
                if kind=='error':
                    exact(b,{'operation_id','reason'})
                    if b['operation_id'] not in self.requests or b['reason']!='OPERATION_INTERRUPTED_OR_REJECTED':raise ValueError('Error binding')
                    self.errors.append(b['reason'])
                    if self.active:self.active['queue'].put_nowait(RuntimeError(b['reason']))
                    continue
                op=b['request_id'] if kind=='event' else b['operation_id']
                if op in self.abandoned:continue
                if not self.active or op!=self.active['id']:raise PermissionError('Unsolicited operation response')
                if kind in {'artifact_chunk','artifact_end'}:
                    await self._artifact(kind,b);continue
                if kind=='operation_result':self.receipts[op]=copy.deepcopy(self.channel.last_verified_envelope)
                self.active['queue'].put_nowait((kind,b))
        except BaseException as error:
            self.connected=False
            if self.active:
                try:self.active['queue'].put_nowait(error)
                except asyncio.QueueFull:pass
            try:self.controls.put_nowait(error)
            except asyncio.QueueFull:pass
            await self.channel.close()
    async def _artifact(self,kind,b):
        if kind=='artifact_chunk':
            exact(b,{'operation_id','artifact_id','offset','data_base64'})
            validate_artifact({'id':b['artifact_id'],'sha256':'0'*64,'bytes':0,'media_type':'text/plain'})
            if b['artifact_id'] in self.artifacts:raise ValueError('Artifact replay')
            raw=base64.b64decode(b['data_base64'],validate=True)
            if not 0<len(raw)<=3072 or type(b['offset']) is not int:raise ValueError('Artifact chunk bound')
            buffer=self.partial.setdefault(b['artifact_id'],bytearray())
            if b['offset']!=len(buffer) or self.artifact_bytes+sum(map(len,self.partial.values()))+len(raw)>1048576 or len(self.artifacts)+len(self.partial)>16:raise ValueError('Artifact order/budget')
            buffer.extend(raw)
        else:
            exact(b,{'operation_id','id','sha256','bytes','media_type'});a={k:v for k,v in b.items() if k!='operation_id'};validate_artifact(a)
            if a['id'] in self.artifacts or len(self.artifacts)>=16:raise ValueError('Artifact replay/budget')
            raw=bytes(self.partial.pop(a['id'],b''))
            if len(raw)!=a['bytes'] or hashlib.sha256(raw).hexdigest()!=a['sha256']:raise ValueError('Artifact integrity')
            self.artifacts[a['id']]=raw;self.artifact_metadata[a['id']]=a;self.artifact_bytes+=len(raw)
    def resolve_preview(self,request):
        self.ready()
        if not self.connected or self.closing or self.last_cleanup is not None or self.mode!='execute' or self.clock()>=self.task['deadline'] or self.monotonic()>=self.monotonic_deadline:raise PermissionError('Tutor session unavailable')
        p=copy.deepcopy(self.local_preview(request));p.pop('digest')
        p.update(protocol=self.task['protocol'],task_digest=self.task['task_digest'],window_id=self.window['body']['id'],
                 executor_identity=self.executor_identity,operation_ordinal=len(self.requests)+1,session_deadline=self.task['deadline'])
        return {**p,'digest':digest(p)}
    def authorize(self,preview):
        if self.task['session_id']!=preview['session_id']:raise PermissionError('Approval session changed')
        safe_preview(preview,self.task,self.window['body']['id'],self.local_preview,len(self.requests)+1)
        self.approvals[preview['request_id']]=self.authority.approve(self.task,self.window,preview,consent=True)
    async def execute(self,session,ident,preview):
        self.ready();uuid(ident)
        if self.mode!='execute' or self.closing or not self.connected or self.active or session!=self.task['session_id'] or ident!=preview['request_id'] or ident in self.requests:
            raise PermissionError('Session/operation replay/identity')
        safe_preview(preview,self.task,self.window['body']['id'],self.local_preview,len(self.requests)+1)
        ticket=self.approvals.pop(ident,None)
        approval=verify_approval(ticket,self.authority.verify,self.task,self.window['body'],preview,self.clock())
        self.requests.add(ident);queue=asyncio.Queue(32);self.active={'id':ident,'queue':queue};events=[];total=0;terminal=False;success=False;admitted=False
        try:
            async with asyncio.timeout(min(10,self.task['deadline']-self.clock(),approval['expires_at']-self.clock(),self.monotonic_deadline-self.monotonic())):
                await self.channel.send('propose_operation',{'version':1,'session_id':session,'operation_id':ident,'request':preview['request'],
                                        'resolved_preview':preview,'preview_digest':preview['digest'],'task_digest':self.task['task_digest'],'approval':ticket})
                while True:
                    item=await queue.get()
                    if isinstance(item,BaseException):raise item
                    kind,b=item
                    if kind=='admitted':
                        exact(b,{'operation_id','preview_digest'})
                        if admitted or b!={'operation_id':ident,'preview_digest':preview['digest']}:raise PermissionError('Admission receipt')
                        admitted=True;continue
                    if not admitted:raise ValueError('Result before admission')
                    if kind=='operation_result':
                        exact(b,{'operation_id','preview_digest','event_count','event_digest','executor_identity','proof_kind','status'})
                        if (not terminal or b['preview_digest']!=preview['digest'] or type(b['event_count']) is not int or b['event_count']!=len(events)
                            or b['event_digest']!=digest(events) or b['executor_identity']!=self.executor_identity or b['proof_kind']!=self.evidence_kind or b['status']!='COMPLETED'):raise PermissionError('Completion receipt binding')
                        success=True;break
                    validate_event(b,ident,len(events),self.evidence_kind)
                    if terminal or (not events and b['type']!='started') or (events and b['type']=='started'):raise ValueError('Event ordering')
                    if b['type']=='started' and b['data']['preview_digest']!=preview['digest']:raise PermissionError('Preview attribution')
                    if events and b['at']<events[-1]['at']:raise ValueError('Event time reversal')
                    if b['type']=='artifact' and self.artifact_metadata.get(b['data']['id'])!=b['data']:raise PermissionError('Unverified artifact metadata')
                    total+=len(canonical(b).encode())
                    if total>65536:raise ValueError('Remote event bound')
                    terminal=b['type'] in {'exited','completed'};events.append(copy.deepcopy(b));yield b
        finally:
            if not success:self.abandoned.add(ident)
            self.active=None
    async def _control(self,kind,body,expected):
        await self.channel.send(kind,body)
        while True:
            item=await asyncio.wait_for(self.controls.get(),4)
            if isinstance(item,BaseException):raise item
            if item[0]==expected:return item[1]
            raise ValueError('Unexpected control receipt')
    async def cleanup(self,session):
        if self.task is None:return not self.connected
        if session!=self.task['session_id']:return False
        self.closing=True
        confirmed=False
        try:
            if self.last_cleanup is not None:confirmed=self.last_cleanup['confirmed'] is True
            elif self.connected and self.mode=='execute':
                b=await self._control('cleanup',{'session_id':session,'task_digest':self.task['task_digest'],'reason':'STOP'},'cleanup_result')
                confirmed=b['confirmed'] is True
        except BaseException:confirmed=False
        finally:closed=await self.close()
        return confirmed and closed
    async def reconcile(self):
        if not self.connected or self.mode!='reconcile':raise PermissionError('Fresh read-only reconciliation connection required')
        return await self._control('reconcile',{'session_id':self.task['session_id'],'task_digest':self.task['task_digest']},'reconcile_result')
    async def close(self):
        self.connected=False
        for task in (self.heartbeat,self.reader):
            if task and task is not asyncio.current_task():task.cancel()
        try:await asyncio.wait_for(asyncio.gather(*(t for t in (self.heartbeat,self.reader) if t and t is not asyncio.current_task()),return_exceptions=True),.5)
        except BaseException:return False
        return await self.channel.close()
