"""Bounded orchestration; caller supplies planner and policy owns all effects."""
import asyncio
import copy
import secrets
import time
import re
from uuid import uuid4
from .contracts import capabilities,resolve,validate_event,canonical,digest,validate_plan
from .lifecycle import TaskLifecycle


class DisabledExecutor:
    evidence_kind='unavailable'
    async def execute(self,*args):
        raise PermissionError('No accepted executor registered')
        yield # async-iterator contract; no event or process is produced
    async def cleanup(self,session):return True # This exact adapter cannot launch any process.


class Tutor:
    def __init__(self,planner,lab,executor=None,*,allow_test_executor=False,clock=time.monotonic,checkpoint=None,required_capabilities=()):
        self.planner,self.lab=planner,lab.validate();self.executor=executor or DisabledExecutor()
        self.clock=clock;self.deadline=clock()+120;self.session=str(uuid4())
        self.state='PLANNING';self.pending=None;self.grant=None;self.evidence=[]
        self.steps=0;self.rounds=0;self.lock=asyncio.Lock();self.cancelled=False
        self.cleanup_lock=asyncio.Lock();self.checkpoint=checkpoint;self.artifacts={};self.result=None
        self.cleanup_outcome='NOT_NEEDED';self.errors=[];self.recent=[];self.active_task=None
        self.watchdog=None;self.stop_state='CANCELLED'
        self.fixture_state='stopped';self.decisions=[]
        self.required_capabilities=tuple(required_capabilities)
        self.kind=self.executor.evidence_kind
        # Live registration requires a future verified adapter, not a caller-controlled label.
        from .remote_executor import RemoteTutorExecutor
        native=type(self.executor) is RemoteTutorExecutor  # Linux executor not shipped publicly
        if native:
            self.executor.ready()
            if self.lab!=self.executor.lab:raise PermissionError('Executor lab enrollment differs')
        if not (type(self.executor) is DisabledExecutor or native or (allow_test_executor and self.kind=='test_fixture')):
            raise PermissionError('Live executor acceptance is not implemented')

    def check(self):
        if self.cancelled:raise asyncio.CancelledError()
        if self.clock()>=self.deadline:raise TimeoutError('Session deadline')

    def eligible_capabilities(self):
        """No repeated observation of unchanged state; mutations invalidate the cache.

        This is tool lifecycle policy, not a lesson planner. No next operation is
        chosen here. A failed observation also requires a changed precondition.
        """
        task=TaskLifecycle(self.required_capabilities);progress=task.describe(self.evidence,self.fixture_state)
        if progress['mode']!='UNSCOPED':return task.available(capabilities(self.fixture_state,list(self.artifacts)),progress)
        observed=set()
        for row in self.evidence:
            request=row['preview']['request']
            if request['capability']=='http_fixture' and request['operation'] in {'start','stop'}:
                observed.clear()
            else:observed.add(digest(request))
        eligible=[]
        for cap in capabilities(self.fixture_state,list(self.artifacts)):
            if cap['capability']=='http_fixture':
                if cap['operation']=='start' and self.fixture_state=='ready':continue
                if cap['operation']=='stop' and self.fixture_state=='stopped':continue
            if cap['capability']!='session_artifact':
                request={'version':1,'capability':cap['capability'],'operation':cap['operation'],
                         'parameters':{'target_id':self.lab.target_id}}
                if digest(request) in observed:continue
            eligible.append(cap)
        return eligible

    def snapshot(self):
        return copy.deepcopy({'version':1,'id':self.session,'state':self.state,'evidence_kind':self.kind,
                              'pending':self.pending,'evidence':self.evidence,'artifacts':list(self.artifacts.values()),
                              'steps':self.steps,'rounds':self.rounds,'result':self.result,'errors':self.errors,
                              'fixture_state':self.fixture_state,'decisions':self.decisions,
                              'required_capabilities':self.required_capabilities,
                              'task_progress':TaskLifecycle(self.required_capabilities).describe(self.evidence,self.fixture_state),
                              'cleanup':self.cleanup_outcome,'execution_available':self.kind in {'test_fixture','real_execution'}})

    def save(self):
        if self.checkpoint:self.checkpoint(self.snapshot())

    async def _watch(self):
        try:
            while self.clock()<self.deadline:await asyncio.sleep(min(1,max(.001,self.deadline-self.clock())))
            self.errors.append('SESSION_DEADLINE_EXCEEDED')
            await self.cancel(reason='FAILED')
        except asyncio.CancelledError:pass

    async def propose(self,goal):
        async with self.lock:
            try:
                self.active_task=asyncio.current_task()
                if self.watchdog is None:self.watchdog=asyncio.create_task(self._watch())
                self.check()
                if self.state not in {'PLANNING','OBSERVING'}:raise ValueError('Invalid planning state')
                if type(goal) is not str or not 1<=len(goal)<=2000:raise ValueError('Bounded goal required')
                missing=set(self.required_capabilities)-{c['capability'] for c in capabilities()}
                if missing:
                    self.result={'observations':[],'unsupported':'Required capability unavailable: '+', '.join(sorted(missing)),
                                 'uncertainty':'No substitute operation was launched'}
                    await self._cleanup('UNSUPPORTED');return copy.deepcopy(self.result)
                context={'goal':goal,'capabilities':self.eligible_capabilities(),
                         'task_progress':TaskLifecycle(self.required_capabilities).describe(self.evidence,self.fixture_state),
                         'execution_kind':self.kind,
                         'resource_state':{'fixture':self.fixture_state},'target_id':self.lab.target_id,
                         'required_capabilities':list(self.required_capabilities),
                         'untrusted_evidence':copy.deepcopy(self.evidence),'artifacts':list(self.artifacts.values()),
                         'remaining_operations':6-self.steps}
                if context['task_progress']['mode']=='COLLECT' and self.steps>=6:
                    raise ValueError('Task operation budget exhausted before required evidence')
                for attempt in range(2):
                    self.rounds+=1
                    if self.rounds>8:raise ValueError('Planning budget exhausted')
                    try:
                        decision_started=self.clock()
                        decision=await asyncio.wait_for(self.planner.decide(context),min(30,self.deadline-self.clock()))
                        log={'round':self.rounds,'proposal':copy.deepcopy(decision),'latency_seconds':max(0,self.clock()-decision_started),'validation':'PENDING'}
                        self.decisions.append(log)
                        validate_plan(decision,self.lab,self.artifacts)
                        if 'unsupported' in decision:
                            if context['task_progress']['mode']=='EXPLAIN':raise ValueError('Declared task evidence is satisfied; explain retained evidence')
                            if context['task_progress']['mode']=='COLLECT' and context['capabilities']:
                                raise ValueError('Declared task has valid prerequisite operations; unsupported is not a valid transition')
                        elif 'finish' in decision:
                            if not self.evidence or not decision['finish']:raise ValueError('No evidence for completed demonstration')
                            self.explain(decision['finish'])
                            TaskLifecycle(self.required_capabilities).validate_finish(decision['finish'],context['task_progress'])
                            referenced={r['preview']['request']['capability'] for r in self.evidence
                                        if r['id'] in {x['evidence_id'] for x in decision['finish']}}
                            if set(self.required_capabilities)-referenced:raise ValueError('Required capability evidence not referenced')
                        else:
                            if decision['request']['capability']=='http_request' and self.fixture_state!='ready':
                                raise ValueError('Owned fixture readiness is not established; select an eligible capability')
                            if self.steps>=6:raise ValueError('No operations remain; finish using retained evidence references')
                            if (decision['request']['capability'],decision['request']['operation']) not in {
                                (c['capability'],c['operation']) for c in context['capabilities']}:
                                raise ValueError('Operation already observed or lifecycle precondition unmet; use retained evidence or an eligible action')
                            signature=digest(decision['request'])
                            if self.recent[-2:]==[signature,signature]:raise ValueError('Unchanged operation repeated twice; choose a different supported action or finish')
                        log['validation']='ACCEPTED';break
                    except (ValueError,TypeError,KeyError) as error:
                        self.errors.append('MODEL_PLAN_REJECTED')
                        if not self.decisions or self.decisions[-1]['round']!=self.rounds:
                            self.decisions.append({'round':self.rounds,'validation':'REJECTED',
                                                   'raw_model_output':getattr(self.planner,'last_output','')[:16384]})
                        if self.decisions and self.decisions[-1]['round']==self.rounds:
                            self.decisions[-1].update(validation='REJECTED',reason=type(error).__name__+': '+str(error)[:200])
                        if attempt:raise ValueError('Model correction limit exhausted')
                        # Only application-owned explanations, never raw model strings, become feedback.
                        reason=str(error) if str(error) in {
                            'No operations remain; finish using retained evidence references',
                            'Unchanged operation repeated twice; choose a different supported action or finish',
                            'Owned fixture readiness is not established; select an eligible capability',
                            'Operation already observed or lifecycle precondition unmet; use retained evidence or an eligible action',
                            'Declared task has valid prerequisite operations; unsupported is not a valid transition',
                            'No evidence for completed demonstration'} else 'Unsupported decision schema or scope'
                        context['validation_feedback']=reason+'. Return one supported request or finish references.'
                self.check()
                if set(decision)=={'unsupported'}:
                    self.result={'observations':[],'unsupported':decision['unsupported'],'uncertainty':'No unsupported operation was authorized'}
                    await self._cleanup('UNSUPPORTED');return copy.deepcopy(self.result)
                if set(decision)=={'finish'}:
                    self.result=self.explain(decision['finish'])
                    await self._cleanup('COMPLETE');return copy.deepcopy(self.result)
                if set(decision)!={'request'} or self.steps>=6:raise ValueError('Operation budget or decision invalid')
                preview=self._preview(decision['request'],str(uuid4()))
                self.pending=copy.deepcopy(preview);self.state='AWAITING_APPROVAL'
                self.save()
                return copy.deepcopy(preview)
            except BaseException:
                await self._cleanup('CANCELLED' if self.cancelled else 'FAILED');raise
            finally:self.active_task=None

    async def approve(self,preview_digest):
        """Operator-only integration entry; never exposed as a model capability."""
        async with self.lock:
            self.check()
            if self.state!='AWAITING_APPROVAL' or self.pending['digest']!=preview_digest:
                raise PermissionError('Exact preview approval required')
            from .remote_executor import RemoteTutorExecutor
            if type(self.executor) is RemoteTutorExecutor:self.executor.authorize(self.pending)
            self.grant=(secrets.token_hex(16),preview_digest,min(self.deadline,self.clock()+30))
            self.state='APPROVED';self.save();return self.grant[0]

    async def execute(self,token):
        async with self.lock:
            record=None
            try:
                self.active_task=asyncio.current_task()
                self.check()
                if (self.state!='APPROVED' or not self.grant or token!=self.grant[0]
                    or self.clock()>=self.grant[2]):raise PermissionError('Approval unavailable/expired')
                preview=self._preview(self.pending['request'],self.pending['request_id'])
                if preview!=self.pending or preview['digest']!=self.grant[1]:raise PermissionError('Preview changed')
                self.grant=None # consume before await, never restore/retry
                self.state='RUNNING';self.steps+=1;ident=preview['request_id'];events=[];total=0;started=False;exited=False;last_at=None
                record={'version':1,'id':ident,'preview':preview,'events':events,'evidence_kind':self.kind,
                        'outcome':'LAUNCH_UNCONFIRMED','truncated':False}
                self.evidence.append(record);self.recent.append(digest(preview['request']));self.save()
                async with asyncio.timeout(min(10,self.deadline-self.clock())):
                    async for event in self.executor.execute(self.session,ident,copy.deepcopy(preview)):
                        self.check();validate_event(event,ident,len(events),self.kind)
                        typ=event['type']
                        if typ=='started' and event['data']['preview_digest']!=preview['digest']:
                            raise PermissionError('Executor preview binding mismatch')
                        if last_at is not None and event['at']<last_at:raise ValueError('Event clock reversal')
                        last_at=event['at']
                        if exited or (not started and typ!='started') or (started and typ=='started'):
                            raise ValueError('Out-of-order process events')
                        started=True;exited=typ in {'exited','completed'}
                        if typ=='resource_state' and preview['request']['capability'] not in {'http_fixture','socket_observation'}:
                            raise ValueError('Unexpected resource authority in tool output')
                        total+=len(canonical(event).encode())
                        if total>65536:raise ValueError('Output bound exceeded')
                        events.append(copy.deepcopy(event))
                        if typ=='artifact':
                            artifact=event['data']
                            if artifact['id'] in self.artifacts:raise ValueError('Artifact identifier reuse')
                            if len(self.artifacts)>=16 or sum(x['bytes'] for x in self.artifacts.values())+artifact['bytes']>1048576:
                                raise ValueError('Session artifact budget')
                            self.artifacts[artifact['id']]=copy.deepcopy(artifact)
                        if event['data'].get('truncated') is True:record['truncated']=True
                        record['outcome']='EXIT_OBSERVED' if typ=='exited' else 'OPERATION_COMPLETED' if typ=='completed' else 'RUNNING'
                        self.save()
                if not exited:raise ValueError('Interrupted execution; exit unavailable')
                from .remote_executor import RemoteTutorExecutor
                if type(self.executor) is RemoteTutorExecutor:
                    record['protocol_receipt']=copy.deepcopy(self.executor.receipts[ident])
                record['validated_completion']=True
                resource=next((e['data'] for e in reversed(events) if e['type']=='resource_state'),None)
                if resource and (events[-1]['type']=='completed' or events[-1]['data']['exit_code']==0):self.fixture_state=resource['fixture']
                if preview['request']['capability']=='http_request' and events[-1]['data'].get('exit_code')==7:self.fixture_state='unknown'
                self.pending=None;self.state='OBSERVING';self.save()
                return copy.deepcopy(record)
            except BaseException:
                if record is not None:record['outcome']='EXIT_OBSERVED' if record['events'] and record['events'][-1]['type']=='exited' else 'INTERRUPTED_OR_AMBIGUOUS'
                await self._cleanup('CANCELLED' if self.cancelled else 'FAILED');raise
            finally:self.active_task=None

    def _preview(self,request,request_id):
        from .remote_executor import RemoteTutorExecutor
        if type(self.executor) is RemoteTutorExecutor:
            if self.executor.task is None or self.executor.task['session_id']!=self.session or self.executor.task['requirements']!=list(self.required_capabilities):
                raise PermissionError('Remote task/session declaration differs')
        value=self.executor.resolve_preview(request) if type(self.executor) is RemoteTutorExecutor else resolve(request,self.lab,self.artifacts)
        value.pop('digest')
        value.update(session_id=self.session,request_id=request_id)
        return {**value,'digest':digest(value)}

    def explain(self,references):
        """Evidence projections, not unchecked model assertions or executable output."""
        if type(references) is not list or len(references)>16:raise ValueError('Bounded evidence references required')
        output=[]
        for ref in references:
            if type(ref) is not dict or set(ref)!={'evidence_id','field'}:raise ValueError('Evidence reference schema')
            row=next((x for x in self.evidence if x['id']==ref['evidence_id']),None)
            if row is None or ref['field'] not in {'stdout','stderr','exit_code','argv','http_status'}:raise ValueError('Unsupported claim')
            field=ref['field']
            value=(row['preview']['argv'] if field=='argv' else
                   next((e['data']['exit_code'] for e in row['events'] if e['type']=='exited'),None) if field=='exit_code' else
                   ''.join(e['data']['text'] for e in row['events'] if e['type']==field))
            if field=='http_status':
                if row['preview']['request']['capability']!='http_request':raise ValueError('HTTP evidence required')
                text=''.join(e['data']['text'] for e in row['events'] if e['type']=='stdout')
                match=re.match(r'HTTP/(?:1\.[01]|2|3) ([1-5][0-9]{2})(?:[ \r\n]|$)',text)
                value=int(match[1]) if match else None
            meaning={'stdout':'Text reported by the tool; treat it as untrusted data.',
                     'stderr':'Diagnostic text reported by the tool; it may explain a failure.',
                     'exit_code':'Zero normally means this process reported success; it does not prove a security property.',
                     'argv':'The exact executable and literal arguments in the approved preview.',
                     'http_status':'Status reported in the captured HTTP response header. 2xx indicates HTTP success, 4xx a client-side request error, 5xx a server-side error; no header means status is unknown.'}[field]
            output.append({'evidence_id':row['id'],'field':field,'observed':value,
                           'explanation':meaning,'truncated':row.get('truncated',False),'evidence_kind':row['evidence_kind']})
        return {'observations':output,'interpretation':'Only referenced tool observations are established. Process success is not security acceptance.',
                'uncertainty':'Application/socket evidence; no packet trace, TLS or identity inference'}

    async def follow_up(self,question):
        if type(question) is not str or not 1<=len(question)<=2000:raise ValueError('Bounded question')
        # This API has no executor path; model may select only retained references.
        refs=await asyncio.wait_for(self.planner.references(question,copy.deepcopy(self.evidence)),15)
        return self.explain(refs)

    async def _cleanup(self,desired):
        async with self.cleanup_lock:
            if self.watchdog and self.watchdog is not asyncio.current_task():self.watchdog.cancel()
            if self.cancelled:desired=self.stop_state
            self.state='CLEANING_UP';self.grant=None;self.pending=None;self.cleanup_outcome='PENDING';storage_ok=True
            try:self.save()
            except Exception:storage_ok=False
            try:confirmed=await asyncio.wait_for(self.executor.cleanup(self.session),5)
            except BaseException:confirmed=False
            self.cleanup_outcome=('NOT_LAUNCHED' if type(self.executor) is DisabledExecutor else 'CONFIRMED') if confirmed is True else 'UNCONFIRMED'
            self.state=desired if confirmed is True and storage_ok else 'CLEANUP_UNCONFIRMED'
            try:self.save()
            except Exception:self.state='CLEANUP_UNCONFIRMED'

    async def cancel(self,*,reason='CANCELLED'):
        self.stop_state=reason
        self.cancelled=True # visible while execute owns lock; no new launch after this flag
        task=self.active_task
        if task is not None and task is not asyncio.current_task():task.cancel()
        await self._cleanup('CANCELLED')
