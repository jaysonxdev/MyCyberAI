"""Observed Q1 context, native events and external job proof. Disabled by absence
of a fresh administrator-owned ARMED context. No persisted handles are restored.
"""
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path,PureWindowsPath
from .q1_native import Native,api
from .q1_io import read_public,LIVE,CHANGE,validate_manifest
from .host_custody_enrollment import CODE_ROOT,ACCOUNT_SID,OPERATOR_SID
from .protocol import uuid

def context(native):
    c=read_public(native,LIVE,32768);uuid(c['run_id'])
    if c.get('version')!=1 or c.get('purpose')!='HOST_ONLY_DISPOSABLE_Q1' or c.get('phase')!='ARMED':raise PermissionError('No active Q1 registration')
    if c['operator_sid']!=OPERATOR_SID or c['account_sid']!=ACCOUNT_SID:raise PermissionError('Q1 identity mismatch; sandbox1004 rejected')
    if c['expires_tick']-c['issued_tick']!=60000 or not c['issued_tick']<=native.tick()<c['expires_tick'] or not native.same_boot(c['boot']):raise PermissionError('Q1 registration stale/clock drift')
    m=validate_manifest(read_public(native,CHANGE))
    from .contracts import canonical
    import hashlib
    if hashlib.sha256((canonical(m)+'\n').encode()).hexdigest()!=c['manifest_sha256']:raise PermissionError('Q1 approved manifest changed')
    return c,m

def open_control_job(native,c):
    expected='Global\\MyCyberAI-Q1-Control-'+c['run_id']
    if c['control_job']!=expected:raise PermissionError('Q1 control job name mismatch')
    h=api(native.k,'OpenJobObjectW',[W.DWORD,W.BOOL,W.LPCWSTR],W.HANDLE)(4,False,expected)
    if not h:raise C.WinError(C.get_last_error())
    return h

class Event:
    def __init__(self,native,name,*,create=False,modify=False):
        self.n=native;self.handle=None
        if not name.startswith('Global\\MyCyberAI-Q1-Revoke-'):raise PermissionError('Q1 event namespace')
        uuid(name[len('Global\\MyCyberAI-Q1-Revoke-'):])
        if create:
            class SA(C.Structure):_fields_=[('size',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
            d=C.c_void_p();sddl=f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x100000;;;{ACCOUNT_SID})'
            if not api(native.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p],W.BOOL)(sddl,1,C.byref(d),None):raise C.WinError(C.get_last_error())
            try:
                sa=SA(C.sizeof(SA),d,False);C.set_last_error(0)
                self.handle=api(native.k,'CreateEventW',[C.POINTER(SA),W.BOOL,W.BOOL,W.LPCWSTR],W.HANDLE)(C.byref(sa),True,False,name)
                if not self.handle or C.get_last_error()==183:
                    if self.handle:native.close(self.handle);self.handle=None
                    raise PermissionError('Fresh Q1 revoke event required')
            finally:native.sec.free(d)
        else:self.handle=api(native.k,'OpenEventW',[W.DWORD,W.BOOL,W.LPCWSTR],W.HANDLE)(0x100002 if modify else 0x100000,False,name)
        if not self.handle:raise C.WinError(C.get_last_error())
    def revoked(self):
        result=api(self.n.k,'WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD)(self.handle,0)
        if result not in (0,258):raise PermissionError('Revocation event unknown')
        return result==0
    def set(self):
        if not api(self.n.k,'SetEvent',[W.HANDLE],W.BOOL)(self.handle):raise C.WinError(C.get_last_error())
    def close(self):
        if self.handle:
            if not self.n.close(self.handle):raise PermissionError('Revocation handle close unconfirmed')
            self.handle=None

class RemoteJobProof:
    """Workers hold NO worker-job handle. Only an exact authenticated external
    owner can attest membership; native any-job check is also mandatory.
    """
    def __init__(self,view,native,expected_job):self.view,self.n,self.expected=view,native,expected_job
    def verify_current(self,process):
        self.view.require_ready();r=self.view.last;actual=self.n.observe(process)
        if r['worker_job']!=self.expected or r['service_pid']!=actual['pid'] or r['service_start']!=actual['start_identity'] or r['job_member'] is not True:
            raise PermissionError('External exact-job proof mismatch')
        token=self.n.token(process)
        try:
            if r['authentication_id']!=self.n.authentication_id(token):raise PermissionError('External service logon proof changed')
        finally:self.n.close(token)
        return self.n.member(process,None)

class Q1ProfileView:
    def __init__(self,endpoint,native,peer,ctx,event):self.endpoint,self.n,self.peer,self.c,self.event=endpoint,native,peer,ctx,event;self.last=None
    def require_ready(self):
        from uuid import uuid4
        if self.event.revoked() or self.n.tick()>=self.c['expires_tick'] or not self.n.same_boot(self.c['boot']):raise PermissionError('Q1 admission expired/revoked')
        nonce=str(uuid4());r=self.endpoint.exchange({'version':2,'run_id':self.c['run_id'],'nonce':nonce})
        from .protocol import exact
        exact(r,{'version','run_id','nonce','boot_id','service_pid','service_start','authentication_id','worker_job','job_member','profile_ready'})
        if (type(r['version']) is not int or r['version']!=2 or r['nonce']!=nonce or r['run_id']!=self.c['run_id'] or r['boot_id']!=self.c['boot']['id']
            or r['profile_ready'] is not True or r['job_member'] is not True):raise PermissionError('Q1 readiness proof mismatch')
        if self.event.revoked() or self.n.tick()>=self.c['expires_tick']:raise PermissionError('Q1 expired during readiness')
        self.last=r;return True

class ExistingPrivileges:
    """Temporarily enable existing privileges on elevated operator1001 only.
    Never adds account rights; restores actual previous token attributes.
    """
    def __init__(self,native):self.n=native;self.token=None;self.previous=[]
    def __enter__(self):
        self.n.operator();self.token=self.n.token(self.n.sec.current(),8|32)
        class LUID(C.Structure):_fields_=[('low',W.DWORD),('high',W.LONG)]
        class PRIV(C.Structure):_fields_=[('count',W.DWORD),('luid',LUID),('attributes',W.DWORD)]
        self.PRIV=PRIV
        try:
            for name in ('SeBackupPrivilege','SeRestorePrivilege','SeIncreaseQuotaPrivilege'):
                x=PRIV();x.count=1;x.attributes=2
                if not api(self.n.a,'LookupPrivilegeValueW',[W.LPCWSTR,W.LPCWSTR,C.POINTER(LUID)],W.BOOL)(None,name,C.byref(x.luid)):raise C.WinError(C.get_last_error())
                before=PRIV();n=W.DWORD(C.sizeof(before));C.set_last_error(0)
                adjust=api(self.n.a,'AdjustTokenPrivileges',[W.HANDLE,W.BOOL,C.c_void_p,W.DWORD,C.c_void_p,C.POINTER(W.DWORD)],W.BOOL)
                if not adjust(self.token,False,C.byref(x),C.sizeof(before),C.byref(before),C.byref(n)) or C.get_last_error()!=0:raise PermissionError('Existing operator privilege unavailable: '+name)
                self.previous.append(before)
            return self
        except BaseException:self.__exit__(None,None,None);raise
    def __exit__(self,*args):
        failed=False
        for x in reversed(self.previous):
            C.set_last_error(0)
            if not api(self.n.a,'AdjustTokenPrivileges',[W.HANDLE,W.BOOL,C.c_void_p,W.DWORD,C.c_void_p,C.c_void_p],W.BOOL)(self.token,False,C.byref(x),0,None,None) or C.get_last_error()!=0:failed=True
        self.previous=[]
        if self.token:self.n.close(self.token);self.token=None
        if failed:raise PermissionError('Operator token privilege restoration unconfirmed')
