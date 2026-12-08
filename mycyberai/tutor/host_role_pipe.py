"""Separate disabled custody pipes. Never reuses/broadens the whoami pipe."""
import ctypes as C
from ctypes import wintypes as W
import os
import re
from .windows_pipe_bytes import OwnedWindowsPipe

NAMES={'control':r'\\.\pipe\MyCyberAI-TutorCustody-Control-v1',
       'private':r'\\.\pipe\MyCyberAI-TutorCustody-Private-v1',
       'recovery':r'\\.\pipe\MyCyberAI-TutorCustody-Recovery-v1'}
CLIENT_RIGHTS=0x00120183  # data/attributes/read-control/sync; NOT create-instance


def pipe_sddl(account_sid,operator_sid,kind):
    for sid in (account_sid,operator_sid):
        if not re.fullmatch(r'S-1-5-21-(?:[0-9]+-){3}[0-9]+',sid):raise ValueError('Observed account SID required')
    if account_sid==operator_sid or kind not in NAMES:raise ValueError('Separate custody identity required')
    base=f'O:{account_sid}D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{account_sid})'
    if kind=='control':base+=f'(A;;0x00120183;;;{operator_sid})'
    return base


class CustodyPipeFactory:
    def __init__(self,account_sid,operator_sid,service_guard,*,enabled=False):
        self.account,self.operator,self.guard,self.enabled=account_sid,operator_sid,service_guard,enabled
    def create(self,kind):
        if not self.enabled or os.name!='nt' or self.guard is None or self.guard() is not True:
            raise PermissionError('Actual protected custody service required')
        sddl=pipe_sddl(self.account,self.operator,kind)
        k=C.WinDLL('kernel32',use_last_error=True);a=C.WinDLL('advapi32',use_last_error=True)
        class Security(C.Structure):_fields_=[('length',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
        a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p]
        a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype=W.BOOL
        k.CreateNamedPipeW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,W.DWORD,W.DWORD,W.DWORD,W.DWORD,C.POINTER(Security)];k.CreateNamedPipeW.restype=W.HANDLE
        k.LocalFree.argtypes=[C.c_void_p];k.CloseHandle.argtypes=[W.HANDLE]
        descriptor=C.c_void_p();handle=None
        try:
            if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,C.byref(descriptor),None):raise C.WinError(C.get_last_error())
            security=Security(C.sizeof(Security),descriptor,False)
            handle=k.CreateNamedPipeW(NAMES[kind],3|0x80000|0x40000000,8,1,4096,4096,1000,C.byref(security))
            if handle in (None,C.c_void_p(-1).value):handle=None;raise C.WinError(C.get_last_error())
            endpoint=OwnedWindowsPipe(handle,self.guard,enabled=True);handle=None
            return endpoint
        finally:
            if handle is not None:k.CloseHandle(handle)
            if descriptor:k.LocalFree(descriptor)
