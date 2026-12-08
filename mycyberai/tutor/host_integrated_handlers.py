"""Typed handlers assembled only after native service/profile admission.
Task/provider objects are protected native assembly capabilities, never JSON.
"""
from .protocol import exact,uuid
from .host_roles import METHODS
import inspect

def synchronous(value):
    if inspect.isawaitable(value):
        if hasattr(value,'close'):value.close()
        raise PermissionError('Custody handlers require bounded synchronous providers')
    return value

class CustodyHandlers:
    def __init__(self,task_lookup,authority,app,transport,recovery,guard,*,enabled=False):
        self.lookup,self.authority,self.app,self.transport,self.recovery,self.guard=task_lookup,authority,app,transport,recovery,guard
        self.enabled=enabled
    def _task(self,p,fields):
        if not self.enabled or self.guard is None or self.guard() is not True:raise PermissionError('Native handler admission lost')
        exact(p,{'session_id'}|fields);uuid(p['session_id'])
        task=synchronous(self.lookup(p['session_id']))
        if task is None or task['session_id']!=p['session_id']:raise PermissionError('Unenrolled task')
        return task
    def build(self):
        if not self.enabled or self.guard is None or self.guard() is not True:raise PermissionError('Private handler assembly unavailable')
        if any(not callable(x) for x in (self.lookup,self.authority,self.app,self.transport,self.recovery)):
            raise PermissionError('Lazy protected provider factories required')
        def consent(p):
            task=self._task(p,{'consent','mode'})
            provider=synchronous(self.authority())
            return synchronous(provider.consent_window(task,consent=p['consent'],mode=p['mode']))
        def approve(p):
            task=self._task(p,{'consent','window','preview'})
            provider=synchronous(self.authority())
            return synchronous(provider.approve(task,p['window'],p['preview'],consent=p['consent']))
        handlers={'consent_window':consent,'approve_operation':approve}
        for method,provider,fields in (
            ('preview',self.app,{'proposal'}),('results',self.app,set()),('follow_up',self.app,{'question'}),
            ('request_cancel',self.app,set()),('submit_ciphertext',self.transport,{'frame'}),
            ('receive_ciphertext',self.transport,set()),('close_transport',self.transport,set()),
            ('revoke',self.recovery,set()),('reconcile',self.recovery,set())):
            def invoke(p,method=method,provider=provider,fields=fields):
                task=self._task(p,fields)
                # Provider methods retain existing approval/budget/crypto checks;
                # this role boundary never creates an executor or credentials.
                actual=synchronous(provider())
                return synchronous(getattr(actual,method)(task,**{k:p[k] for k in fields}))
            handlers[method]=invoke
        if set(handlers)!=set.union(*METHODS.values()):raise PermissionError('Incomplete typed handler set')
        return handlers
