"""Disabled native binding for a read custody pipe and owned launch registry."""
import copy
import ctypes as C
from ctypes import wintypes as W


class WindowsRolePeerBinder:
    def __init__(self,operator_sid,boot_id,launch_closure_guard,*,enabled=False):
        self.sid,self.boot,self.guard,self.enabled=operator_sid,boot_id,launch_closure_guard,enabled
    def __call__(self,endpoint,boundary):
        if not self.enabled or self.guard is None:raise PermissionError('Native custody peer binding disabled')
        from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
        from .host_pipe_identity import caller_from_pipe
        security=WindowsIntegrity();observed=[]
        def image_guard(pid,native_role):
            with security.process(pid) as handle:
                actual=security.identity(handle)
                fn=security.k.GetProcessTimes
                fn.argtypes=[W.HANDLE]+[C.POINTER(W.FILETIME)]*4;fn.restype=W.BOOL
                times=[W.FILETIME() for _ in range(4)]
                if not fn(handle,*(C.byref(t) for t in times)):raise PermissionError('Peer creation identity unavailable')
                start=(times[0].dwHighDateTime<<32)|times[0].dwLowDateTime
                matches=[]
                for role,expected in boundary.bindings.items():
                    if (actual['sid']==expected['sid'] and actual['image']==expected['image']
                        and pid==expected['pid'] and start==expected['start_identity']
                        and expected['boot_id']==self.boot
                        and actual['elevated'] is (role in {'operator','recovery'})
                        and self.guard(pid,handle,role,expected['runtime_digest']) is True):
                        matches.append((role,expected))
                if len(matches)!=1:return False
                role,expected=matches[0]
                observed.append({'role':role,'sid':actual['sid'],'image':actual['image'],
                                 'runtime_digest':expected['runtime_digest'],'pid':pid,'start_identity':start,
                                 'boot_id':self.boot,'owned_launch':True,'elevated':actual['elevated']})
                return True
        # All ordinary local clients use the explicitly enrolled operator account;
        # no RPC body supplies its SID or role. Service internals are not clients.
        caller_from_pipe(int(endpoint.handle),self.sid,image_guard)
        if len(observed)!=1:raise PermissionError('Ambiguous native custody peer')
        snapshot=copy.deepcopy(observed[0]);boundary.reader=lambda:copy.deepcopy(snapshot)
