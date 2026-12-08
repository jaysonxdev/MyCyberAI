"""Disabled Windows-only profile readiness pipe. Public metadata only."""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import PureWindowsPath
from .host_custody_enrollment import ACCOUNT_SID,OPERATOR_SID,CODE_ROOT
from .windows_pipe_bytes import OwnedWindowsPipe

NAME=r'\\.\pipe\MyCyberAI-TutorProfile-Q1-v1'
SDDL=f'O:BAG:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120183;;;{ACCOUNT_SID})'

class WindowsProfilePipe:
    def __init__(self,guard,*,server=False,enabled=False):self.guard,self.server,self.enabled=guard,server,enabled
    def __call__(self):
        if not self.enabled or os.name!='nt' or self.guard is None or self.guard() is not True:raise PermissionError('Native profile pipe unavailable')
        k=C.WinDLL('kernel32',use_last_error=True);a=C.WinDLL('advapi32',use_last_error=True)
        k.CloseHandle.argtypes=[W.HANDLE];k.LocalFree.argtypes=[C.c_void_p]
        handle=None;descriptor=C.c_void_p()
        try:
            if self.server:
                class SA(C.Structure):_fields_=[('length',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
                convert=a.ConvertStringSecurityDescriptorToSecurityDescriptorW
                convert.argtypes=[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p];convert.restype=W.BOOL
                if not convert(SDDL,1,C.byref(descriptor),None):raise C.WinError(C.get_last_error())
                create=k.CreateNamedPipeW;create.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,W.DWORD,W.DWORD,W.DWORD,W.DWORD,C.POINTER(SA)];create.restype=W.HANDLE
                sa=SA(C.sizeof(SA),descriptor,False)
                handle=create(NAME,3|0x80000|0x40000000,8,1,4096,4096,1000,C.byref(sa))
            else:
                create=k.CreateFileW;create.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];create.restype=W.HANDLE
                handle=create(NAME,0x00120183,0,None,3,0x40000000|0x00110000,None)
            if handle in (None,C.c_void_p(-1).value):handle=None;raise C.WinError(C.get_last_error())
            endpoint=OwnedWindowsPipe(handle,self.guard,enabled=True);handle=None;return endpoint
        finally:
            if handle is not None:k.CloseHandle(handle)
            if descriptor:k.LocalFree(descriptor)

class WindowsProfilePeer:
    """Exact held process/start/job/closure pin, not merely an account match."""
    def __init__(self,process,job,closure,pid,start,*,supervisor=False,enabled=False):
        self.process,self.job,self.closure,self.pid,self.start=process,job,closure,pid,start
        self.supervisor,self.enabled=supervisor,enabled
    def __call__(self,endpoint,side):
        if not self.enabled or os.name!='nt' or side not in {'server','client'} or None in (self.process,self.job,self.closure):
            raise PermissionError('Held profile peer unavailable')
        if self.supervisor is not (side=='server'):raise PermissionError('Profile peer direction mismatch')
        from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
        sec=WindowsIntegrity();k=sec.k;pid=W.ULONG();inside=W.BOOL();code=W.DWORD();times=[W.FILETIME() for _ in range(4)]
        def api(name,args,ret):f=getattr(k,name);f.argtypes=args;f.restype=ret;return f
        get=api('GetNamedPipeServerProcessId' if side=='server' else 'GetNamedPipeClientProcessId',[W.HANDLE,C.POINTER(W.ULONG)],W.BOOL)
        if not get(endpoint.handle,C.byref(pid)) or pid.value!=self.pid:raise PermissionError('Wrong native profile peer PID')
        if api('GetProcessId',[W.HANDLE],W.DWORD)(self.process)!=self.pid:raise PermissionError('Held peer PID changed')
        if not api('GetExitCodeProcess',[W.HANDLE,C.POINTER(W.DWORD)],W.BOOL)(self.process,C.byref(code)) or code.value!=259:raise PermissionError('Profile peer exited')
        if not api('GetProcessTimes',[W.HANDLE]+[C.POINTER(W.FILETIME)]*4,W.BOOL)(self.process,*(C.byref(t) for t in times)):raise PermissionError('Peer start unavailable')
        if (times[0].dwHighDateTime<<32)|times[0].dwLowDateTime!=self.start:raise PermissionError('Profile peer creation changed')
        if not api('IsProcessInJob',[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)],W.BOOL)(self.process,self.job,C.byref(inside)) or not inside.value:raise PermissionError('Peer job mismatch')
        actual=sec.identity(self.process);role='supervisor' if self.supervisor else 'authority'
        if (actual['sid']!=(OPERATOR_SID if self.supervisor else ACCOUNT_SID) or actual['elevated'] is not self.supervisor
            or PureWindowsPath(actual['image'])!=PureWindowsPath(CODE_ROOT)/role/'python.exe'):
            raise PermissionError('Wrong profile peer token/image')
        if self.closure.sealed is None or self.closure.check() is not True:raise PermissionError('Unsealed profile peer closure')
        return True
