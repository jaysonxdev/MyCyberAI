"""Disabled protected journal role and narrow client; no socket/service startup.

Native assembly must bind rpc/caller_guard to a private authenticated local role
channel whose kernel peer PID/start/boot identity excludes all tool workers.
There is no arbitrary SQL, path, key loading or signing operation here.
"""
import copy
import inspect
import time
from .contracts import canonical
from .protocol import exact,validate_task,safe_preview,hex_value,identity
from .protocol_authority import verify_window,verify_approval

class ProtectedJournalService:
    def __init__(self,journal,lab,executor_identity,verify,resolver,*,enabled=False,caller_guard=None,cleanup_guard=None,clock=time.time):
        self.journal,self.lab,self.identity,self.verify,self.resolver=journal,lab.validate(),copy.deepcopy(identity(executor_identity)),verify,resolver
        self.enabled,self.caller_guard,self.cleanup_guard,self.clock=enabled,caller_guard,cleanup_guard,clock
        self.contexts={}
    def dispatch(self,message):
        if not self.enabled or self.caller_guard is None or self.caller_guard() is not True:raise PermissionError('Protected journal peer unavailable')
        if len(canonical(message).encode())>32768:raise ValueError('Journal RPC bound')
        exact(message,{'version','kind','body'})
        if type(message['version']) is not int or message['version']!=1:raise ValueError('Journal RPC version')
        kind,b=message['kind'],message['body']
        if kind=='open':
            exact(b,{'task','window','mode'})
            if b['mode'] not in {'execute','reconcile'}:raise PermissionError('Journal opening mode')
            task=validate_task(b['task'],self.lab,self.identity,self.clock(),reconcile=b['mode']=='reconcile')
            window=verify_window(b['window'],self.verify,task,self.clock(),b['mode'])
            self.journal.open(task,window,b['mode']);self.contexts[task['session_id']]={'task':copy.deepcopy(task),'window':window,'mode':b['mode']}
            return {'opened':True}
        if type(b) is not dict or b.get('session') not in self.contexts:raise PermissionError('Journal scope unavailable')
        context=self.contexts[b['session']];task=context['task'];session=b['session']
        if kind=='status':exact(b,{'session'});return self.journal.status(session)
        if context['mode']!='execute':raise PermissionError('Read-only journal role')
        if kind=='next':exact(b,{'session'});return self.journal.next_ordinal(session)
        if kind=='admit':
            exact(b,{'session','preview','approval'})
            if self.clock()>=min(task['deadline'],context['window']['expires_at']):raise PermissionError('Journal session expired')
            safe_preview(b['preview'],task,context['window']['id'],self.resolver,self.journal.next_ordinal(session))
            approval=verify_approval(b['approval'],self.verify,task,context['window'],b['preview'],self.clock())
            self.journal.admit(session,b['preview'],approval,approval_ticket=b['approval']);return {'admitted':True}
        if kind=='complete':
            exact(b,{'session','operation','receipt'})
            own=self.journal.status(session)['operations']
            match=next((o for o in own if o['id']==b['operation']),None)
            receipt=b['receipt']
            exact(receipt,{'operation_id','preview_digest','event_count','event_digest','executor_identity','proof_kind','status'})
            hex_value(receipt['event_digest'])
            expected_kind='test_fixture' if self.journal.test_mode else 'real_execution'
            if type(receipt['event_count']) is not int or not 1<=receipt['event_count']<=1024 or receipt['status']!='COMPLETED' or receipt['proof_kind']!=expected_kind:
                raise PermissionError('Protected receipt bounds/provenance')
            if not match or receipt['operation_id']!=match['id'] or receipt['preview_digest']!=match['digest'] or receipt['executor_identity']!=self.identity:
                raise PermissionError('Protected completion scope')
            self.journal.complete(b['operation'],receipt);return {'recorded':True}
        if kind=='cleanup':
            exact(b,{'session','confirmed'})
            confirmed=b['confirmed'] is True and self.cleanup_guard is not None and self.cleanup_guard(task) is True
            self.journal.cleanup(session,confirmed)
            return {'confirmed':confirmed}
        raise PermissionError('Unsupported journal RPC')

class ProtectedJournalClient:
    """No SQL/path authority. rpc is supplied by the protected native role assembly."""
    test_mode=False
    def __init__(self,rpc,*,enabled=False,test_mode=False):self.rpc,self.enabled,self.test_mode=rpc,enabled,test_mode;self.window_ticket=None;self.session=None
    def call(self,kind,body):
        if not self.enabled:raise PermissionError('Protected journal client disabled')
        if kind!='open' and body.get('session')!=self.session:raise PermissionError('Protected journal client scope')
        response=self.rpc({'version':1,'kind':kind,'body':body})
        if inspect.isawaitable(response):
            if hasattr(response,'close'):response.close()
            raise PermissionError('Synchronous durable role acknowledgement required')
        if kind in {'open','admit','complete'}:
            field={'open':'opened','admit':'admitted','complete':'recorded'}[kind]
            exact(response,{field})
            if response[field] is not True:raise PermissionError('Protected role did not acknowledge durable action')
        elif kind=='next':
            if type(response) is not int or not 1<=response<=7:raise PermissionError('Protected role ordinal')
        elif kind=='cleanup':
            exact(response,{'confirmed'})
            if type(response['confirmed']) is not bool:raise PermissionError('Protected role cleanup acknowledgement')
        return response
    def bind_window(self,ticket):self.window_ticket=copy.deepcopy(ticket)
    def open(self,task,window,mode):
        self.call('open',{'task':task,'window':self.window_ticket,'mode':mode});self.session=task['session_id']
    def next_ordinal(self,session):return self.call('next',{'session':session})
    def admit(self,session,preview,approval,approval_ticket=None):
        self.call('admit',{'session':session,'preview':preview,'approval':approval_ticket})
    def complete(self,operation,receipt):self.call('complete',{'session':self.session,'operation':operation,'receipt':receipt})
    def cleanup(self,session,confirmed):return self.call('cleanup',{'session':session,'confirmed':confirmed})['confirmed']
    def status(self,session):return self.call('status',{'session':session})
