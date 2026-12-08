"""Typed, disabled consent/approval provider. No generic signing API or key loading."""
import copy
import time
from uuid import uuid4
from .protocol import APPROVAL_DOMAIN,PROTOCOL,LIMITS,exact,uuid,hex_value,number,safe_preview,validate_limits,validate_task
from .contracts import canonical,digest,Lab

def seal(body,sign):
    return {'body':copy.deepcopy(body),'signature':sign(APPROVAL_DOMAIN+canonical(body).encode()).hex()}

def verify_ticket(ticket,verify,kind,now):
    exact(ticket,{'body','signature'});body=ticket['body'];hex_value(ticket['signature'],128)
    if not verify(APPROVAL_DOMAIN+canonical(body).encode(),bytes.fromhex(ticket['signature'])):raise PermissionError('Tutor signature rejected')
    if body.get('protocol')!=PROTOCOL or body.get('kind')!=kind:raise PermissionError('Tutor signing purpose rejected')
    if number(body['issued_at'])>now or now>=number(body['expires_at']):raise PermissionError('Tutor authorization stale')
    return body

class TutorAuthority:
    def __init__(self,sign,verify,resolver,*,enabled=False,clock=time.time):
        self._sign,self.verify,self.resolver=sign,verify,resolver;self.enabled=enabled;self.clock=clock
    def _check(self):
        if not self.enabled:raise PermissionError('Tutor authority disabled')
    def consent_window(self,task,*,consent=False,mode='execute'):
        self._check()
        if consent is not True or mode not in {'execute','reconcile'}:raise PermissionError('Explicit tutor window consent required')
        now=self.clock()
        validate_task(task,Lab(**task['lab']),task['executor_identity'],now,reconcile=mode=='reconcile')
        body={'protocol':PROTOCOL,'kind':'window','id':str(uuid4()),'session_id':task['session_id'],
              'task_digest':task['task_digest'],'executor_identity':task['executor_identity'],'mode':mode,
              'issued_at':now,'expires_at':now+125,'window_seconds':125}
        return seal(body,self._sign)
    def approve(self,task,window,preview,*,consent=False):
        self._check()
        if consent is not True:raise PermissionError('Exact operation consent required')
        now=self.clock()
        validate_task(task,Lab(**task['lab']),task['executor_identity'],now)
        w=verify_window(window,self.verify,task,now,'execute')
        safe_preview(preview,task,w['id'],self.resolver,preview['operation_ordinal'])
        body={'protocol':PROTOCOL,'kind':'operation','id':str(uuid4()),'session_id':task['session_id'],
              'operation_id':preview['request_id'],'preview_digest':preview['digest'],'task_digest':task['task_digest'],
              'executor_identity':task['executor_identity'],'window_id':w['id'],'ordinal':preview['operation_ordinal'],
              'limits':dict(LIMITS),'issued_at':now,'expires_at':min(now+30,w['expires_at'],task['deadline'])}
        return seal(body,self._sign)

def verify_window(ticket,verify,task,now,mode):
    b=verify_ticket(ticket,verify,'window',now)
    exact(b,{'protocol','kind','id','session_id','task_digest','executor_identity','mode','issued_at','expires_at','window_seconds'})
    uuid(b['id'])
    if type(b['window_seconds']) is not int:raise PermissionError('Window duration type')
    if (b['session_id']!=task['session_id'] or b['task_digest']!=task['task_digest'] or b['executor_identity']!=task['executor_identity']
        or b['mode']!=mode or b['window_seconds']!=125 or b['expires_at']-b['issued_at']!=125
        or b['issued_at']<task['created_at']):raise PermissionError('Window consent scope changed')
    return b

def verify_approval(ticket,verify,task,window,preview,now):
    if (preview.get('session_id')!=task['session_id'] or preview.get('task_digest')!=task['task_digest']
        or preview.get('executor_identity')!=task['executor_identity'] or preview.get('window_id')!=window['id']
        or digest({k:v for k,v in preview.items() if k!='digest'})!=preview.get('digest')):
        raise PermissionError('Preview scope/digest changed')
    b=verify_ticket(ticket,verify,'operation',now)
    exact(b,{'protocol','kind','id','session_id','operation_id','preview_digest','task_digest','executor_identity','window_id','ordinal','limits','issued_at','expires_at'})
    uuid(b['id']);uuid(b['operation_id'])
    validate_limits(b['limits'])
    if type(b['ordinal']) is not int or not 1<=b['ordinal']<=6:raise PermissionError('Approval ordinal type')
    if (b['session_id']!=task['session_id'] or b['operation_id']!=preview['request_id'] or b['preview_digest']!=preview['digest']
        or b['task_digest']!=task['task_digest'] or b['executor_identity']!=task['executor_identity'] or b['window_id']!=window['id']
        or b['ordinal']!=preview['operation_ordinal'] or b['limits']!=LIMITS or b['expires_at']-b['issued_at']>30
        or b['expires_at']>min(window['expires_at'],task['deadline'])):raise PermissionError('Approval binding changed')
    return b
