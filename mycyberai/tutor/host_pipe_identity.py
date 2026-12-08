"""Serial-only identification adapter. Fixed whoami adapter is unchanged.
Reverts to the service token BEFORE process/image/job inspection or dispatch.
"""
import ctypes as C
from ctypes import wintypes as W
import os
from .q1_native import api

def identify_then_verify(capture,revert,verify):
    try:observed=capture()
    finally:
        if not revert():
            # Continuing with an unknown effective token is unsafe. The external
            # Q1 watchdog, not this compromised thread, owns cleanup.
            os._exit(2)
    return verify(observed)

def caller_from_pipe(handle,expected_sid,trusted_image_guard):
    if os.name!='nt' or type(handle) is not int or handle<=0 or trusted_image_guard is None:
        raise PermissionError('Actual serial pipe evidence required')
    a=C.WinDLL('advapi32',use_last_error=True);k=C.WinDLL('kernel32',use_last_error=True)
    impersonate=api(a,'ImpersonateNamedPipeClient',[W.HANDLE],W.BOOL);revert=api(a,'RevertToSelf',[],W.BOOL)
    token=W.HANDLE();client=api(k,'GetNamedPipeClientProcessId',[W.HANDLE,C.POINTER(W.ULONG)],W.BOOL)
    if not impersonate(handle):raise PermissionError('Native pipe identification unavailable; no privilege fallback')
    def capture():
        try:
            if not api(a,'OpenThreadToken',[W.HANDLE,W.DWORD,W.BOOL,C.POINTER(W.HANDLE)],W.BOOL)(api(k,'GetCurrentThread',[],W.HANDLE)(),8,True,C.byref(token)):raise PermissionError('Identification token unavailable')
            info=api(a,'GetTokenInformation',[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)],W.BOOL)
            def query(kind):
                n=W.DWORD();info(token,kind,None,0,C.byref(n))
                if not 1<=n.value<=65536:raise PermissionError('Identification metadata bound')
                b=C.create_string_buffer(n.value)
                if not info(token,kind,b,n,C.byref(n)):raise PermissionError('Identification query failed')
                return b
            user=query(1);sid=C.c_void_p.from_buffer(user).value;text=C.c_void_p()
            if not api(a,'ConvertSidToStringSidW',[C.c_void_p,C.POINTER(C.c_void_p)],W.BOOL)(sid,C.byref(text)):raise PermissionError('Identification SID unavailable')
            try:actual=C.wstring_at(text)
            finally:api(k,'LocalFree',[C.c_void_p],C.c_void_p)(text)
            if actual!=expected_sid:raise PermissionError('Wrong native serial caller SID')
            elevated=bool(W.DWORD.from_buffer(query(20)).value)
            label=query(25);p=C.c_void_p.from_buffer(label).value
            count=api(a,'GetSidSubAuthorityCount',[C.c_void_p],C.POINTER(C.c_ubyte))(p)
            if not count or not 1<=count[0]<=15:raise PermissionError('Integrity label unavailable')
            integrity=api(a,'GetSidSubAuthority',[C.c_void_p,W.DWORD],C.POINTER(W.DWORD))(p,count[0]-1)[0]
            pid=W.ULONG()
            if not client(handle,C.byref(pid)):raise PermissionError('Native caller PID unavailable')
            return {'sid':actual,'pid':int(pid.value),'role':'consent' if elevated and integrity>=0x3000 else 'app'}
        finally:
            if token:api(k,'CloseHandle',[W.HANDLE],W.BOOL)(token)
    def verify(observed):
        # This runs only after successful RevertToSelf, using custody's own
        # explicitly granted query-only process/token permissions.
        pid=W.ULONG()
        if not client(handle,C.byref(pid)) or pid.value!=observed['pid']:raise PermissionError('Serial peer changed during identification')
        if trusted_image_guard(pid.value,observed['role']) is not True:raise PermissionError('Unenrolled serial peer image/job/start')
        return observed
    return identify_then_verify(capture,revert,verify)
