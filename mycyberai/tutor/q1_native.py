"""Lazy Windows Q1 primitives. No native calls at import, no installation API.
Every handle comes from an actual API/whitelisted inheritance, never a journal.
"""
import ctypes as C
from ctypes import wintypes as W
import os
import threading
import time
from pathlib import PureWindowsPath
from uuid import uuid5,NAMESPACE_OID
from .host_custody_enrollment import ACCOUNT_SID,OPERATOR_SID,CODE_ROOT,SERVICE

# Win32 last-error is thread-local. Windows ctypes exposes it; Linux CPython
# does not. The stand-in lets mocked shim tests observe a collision code. It
# does not open a job object, and Native() still refuses every non-Windows host.
_last_error = threading.local()

def set_last_error(value):
    setter = getattr(C, 'set_last_error', None)
    if setter is not None:
        setter(int(value))
        return
    _last_error.code = int(value)

def get_last_error():
    getter = getattr(C, 'get_last_error', None)
    if getter is not None:
        return getter()
    return getattr(_last_error, 'code', 0)

def api(dll,name,args,result):
    f=getattr(dll,name);f.argtypes=args;f.restype=result;return f

class Native:
    def __init__(self):
        if os.name!='nt':raise PermissionError('Windows Q1 unavailable')
        from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
        self.sec=WindowsIntegrity();self.k,self.a=self.sec.k,self.sec.a
        self.close=self.sec.close
    def tick(self):return int(api(self.k,'GetTickCount64',[],C.c_uint64)())
    def boot_observation(self):
        ft=W.FILETIME();api(self.k,'GetSystemTimeAsFileTime',[C.POINTER(W.FILETIME)],None)(C.byref(ft));tick=self.tick()
        anchor=((ft.dwHighDateTime<<32)|ft.dwLowDateTime)-tick*10000
        return {'anchor_filetime':anchor,'observed_tick_ms':tick,'id':str(uuid5(NAMESPACE_OID,'MyCyberAI-Q1-observed-boot-anchor|'+str(anchor)))}
    def same_boot(self,observation):
        # Derived observed anchor, not a fabricated kernel boot GUID. Clock
        # jumps/unknown observations fail closed; live PID/start pins also apply.
        actual=self.boot_observation()
        return abs(actual['anchor_filetime']-observation['anchor_filetime'])<=20_000_000 and self.tick()>=observation['observed_tick_ms']
    def operator(self):
        x=self.sec.identity()
        if x['sid']!=OPERATOR_SID or x['elevated'] is not True or x['admin_enabled'] is not True:
            raise PermissionError('Actual elevated operator1001 required; sandbox1004 rejected')
        return x
    def computer(self):
        b=C.create_unicode_buffer(256);n=W.DWORD(len(b))
        if not api(self.k,'GetComputerNameW',[W.LPWSTR,C.POINTER(W.DWORD)],W.BOOL)(b,C.byref(n)):raise C.WinError(C.get_last_error())
        return b.value
    def process(self,pid,rights=0x101000):
        h=self.sec.open_process(rights,False,pid)
        if not h:raise C.WinError(C.get_last_error())
        return h
    def observe(self,handle):
        pid=api(self.k,'GetProcessId',[W.HANDLE],W.DWORD)(handle);times=[W.FILETIME() for _ in range(4)]
        if not pid or not api(self.k,'GetProcessTimes',[W.HANDLE]+[C.POINTER(W.FILETIME)]*4,W.BOOL)(handle,*(C.byref(t) for t in times)):
            raise PermissionError('Actual process identity unavailable')
        return {**self.sec.identity(handle),'pid':int(pid),'start_identity':(times[0].dwHighDateTime<<32)|times[0].dwLowDateTime}
    def alive(self,h):return api(self.k,'WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD)(h,0)==258
    def wait(self,h,milliseconds):return api(self.k,'WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD)(h,milliseconds)==0
    def set_security(self,handle,sddl):
        descriptor=C.c_void_p();owner=C.c_void_p();dacl=C.c_void_p();present=W.BOOL();default=W.BOOL()
        convert=api(self.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p],W.BOOL)
        if not convert(sddl,1,C.byref(descriptor),None):raise C.WinError(C.get_last_error())
        try:
            if not api(self.a,'GetSecurityDescriptorOwner',[C.c_void_p,C.POINTER(C.c_void_p),C.POINTER(W.BOOL)],W.BOOL)(descriptor,C.byref(owner),C.byref(default)):raise PermissionError('Owner descriptor unavailable')
            if not api(self.a,'GetSecurityDescriptorDacl',[C.c_void_p,C.POINTER(W.BOOL),C.POINTER(C.c_void_p),C.POINTER(W.BOOL)],W.BOOL)(descriptor,C.byref(present),C.byref(dacl),C.byref(default)) or not present:raise PermissionError('Protected DACL required')
            result=api(self.a,'SetSecurityInfo',[W.HANDLE,C.c_int,W.DWORD,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p],W.DWORD)(handle,6,0x80000005,owner,None,dacl,None)
            if result:raise C.WinError(result)
        finally:self.sec.free(descriptor)
    def token(self,process,rights=8):
        h=W.HANDLE()
        if not self.sec.token(process,rights,C.byref(h)):raise C.WinError(C.get_last_error())
        return h
    def authentication_id(self,token):
        n=W.DWORD();self.sec.info(token,10,None,0,C.byref(n))
        if not 16<=n.value<=65536:raise PermissionError('Token statistics bound')
        b=C.create_string_buffer(n.value)
        if not self.sec.info(token,10,b,n,C.byref(n)):raise C.WinError(C.get_last_error())
        low=int.from_bytes(b.raw[8:12],'little');high=int.from_bytes(b.raw[12:16],'little')
        return f'{high:08x}{low:08x}'
    def member(self,process,job):
        b=W.BOOL()
        if not api(self.k,'IsProcessInJob',[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)],W.BOOL)(process,job,C.byref(b)):raise C.WinError(C.get_last_error())
        return bool(b.value)

class LiveHandles:
    """Process-local observations. No restore() or JSON handle importer."""
    def __init__(self,native):self.native=native;self.rows={}
    def enroll(self,role,handle,job,closure,*,sid,image,elevated):
        if role not in {'authority','operator','supervisor','app','transport','recovery'}:raise PermissionError('Unsupported native Q1 role')
        expected_sid=ACCOUNT_SID if role=='authority' else OPERATOR_SID
        if sid!=expected_sid or PureWindowsPath(image)!=PureWindowsPath(CODE_ROOT)/role/'python.exe' or elevated is not (role in {'operator','supervisor','recovery'}):
            raise PermissionError('Exact Q1 role identity required; sandbox1004 rejected')
        if role in self.rows or closure.sealed is None or closure.check() is not True:raise PermissionError('Unsealed/duplicate live enrollment')
        actual=self.native.observe(handle)
        if (actual['sid']!=sid or PureWindowsPath(actual['image'])!=PureWindowsPath(image)
            or actual['elevated'] is not elevated or not self.native.alive(handle) or not self.native.member(handle,job)):
            raise PermissionError('Actual live role binding rejected')
        self.rows[role]=(handle,job,closure,actual);return dict(actual)
    def verify(self,role):
        handle,job,closure,expected=self.rows[role]
        if self.native.observe(handle)!=expected or not self.native.alive(handle) or not self.native.member(handle,job) or closure.check() is not True:
            raise PermissionError('Live handle identity lost')
        return dict(expected)
    def retire_exited(self,role):
        handle,_,_,_=self.rows[role]
        if not self.native.wait(handle,0):raise PermissionError('Cannot retire a live/unknown process')
        self.rows.pop(role)

class Job:
    def __init__(self,native,name,*,kill_on_close,query_account=False):
        self.n=native;self.handle=None;self.name=name
        class SA(C.Structure):_fields_=[('size',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
        descriptor=C.c_void_p();sddl='O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)'+(f'(A;;0x4;;;{ACCOUNT_SID})' if query_account else '')
        convert=api(native.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p],W.BOOL)
        if not convert(sddl,1,C.byref(descriptor),None):raise C.WinError(C.get_last_error())
        try:
            sa=SA(C.sizeof(SA),descriptor,False);set_last_error(0)
            self.handle=api(native.k,'CreateJobObjectW',[C.POINTER(SA),W.LPCWSTR],W.HANDLE)(C.byref(sa),name)
            if not self.handle or get_last_error()==183:
                if self.handle:native.close(self.handle);self.handle=None
                raise PermissionError('Fresh owned job required')
        finally:native.sec.free(descriptor)
        try:
            class BASIC(C.Structure):_fields_=[('process_time',C.c_int64),('job_time',C.c_int64),('flags',W.DWORD),('min',C.c_size_t),('max',C.c_size_t),('active',W.DWORD),('affinity',C.c_size_t),('priority',W.DWORD),('scheduling',W.DWORD)]
            class IO(C.Structure):_fields_=[('values',C.c_uint64*6)]
            class LIMIT(C.Structure):_fields_=[('basic',BASIC),('io',IO),('process_memory',C.c_size_t),('job_memory',C.c_size_t),('peak_process',C.c_size_t),('peak_job',C.c_size_t)]
            limits=LIMIT();limits.basic.flags=8|(0x2000 if kill_on_close else 0x800);limits.basic.active=6
            if not api(native.k,'SetInformationJobObject',[W.HANDLE,C.c_int,C.c_void_p,W.DWORD],W.BOOL)(self.handle,9,C.byref(limits),C.sizeof(limits)):raise C.WinError(C.get_last_error())
        except BaseException:self.close();raise
    def assign(self,process):
        if not api(self.n.k,'AssignProcessToJobObject',[W.HANDLE,W.HANDLE],W.BOOL)(self.handle,process) and not self.n.member(process,self.handle):raise C.WinError(C.get_last_error())
        if not self.n.member(process,self.handle):raise PermissionError('Job assignment unverified')
    def terminate(self):
        if not api(self.n.k,'TerminateJobObject',[W.HANDLE,W.UINT],W.BOOL)(self.handle,1):raise C.WinError(C.get_last_error())
    def active(self):
        class ACCOUNTING(C.Structure):_fields_=[('times',C.c_int64*4),('faults',W.DWORD),('total',W.DWORD),('active',W.DWORD),('terminated',W.DWORD)]
        x=ACCOUNTING()
        if not api(self.n.k,'QueryInformationJobObject',[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.c_void_p],W.BOOL)(self.handle,1,C.byref(x),C.sizeof(x),None):raise C.WinError(C.get_last_error())
        return int(x.active)
    def close(self):
        if self.handle:
            if not self.n.close(self.handle):raise PermissionError('Job handle close unconfirmed')
            self.handle=None
