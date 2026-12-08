"""Disabled user-DPAPI purpose-bound secret envelope. No key/file creation.

Only the dedicated custody TCB may call this adapter. DPAPI is account-scoped,
not process-scoped; never expose unprotect or raw-key return through RPC.
"""
import ctypes as C
from ctypes import wintypes as W
import os
from .contracts import canonical
from .protocol import exact,hex_value

PURPOSES={'window_operation_ed25519','host_frame_ed25519','serial_aead'}
DOMAIN=b'MyCyberAI-serial-host-custody-v1\0'


class UserDPAPI:
    def __init__(self,guard,*,enabled=False):self.guard,self.enabled=guard,enabled
    def transform(self,data,entropy,*,decrypt=False):
        if not self.enabled or os.name!='nt' or self.guard is None or self.guard() is not True:
            raise PermissionError('Actual custody identity/profile/file guards required')
        if type(data) is not bytes or not 1<=len(data)<=16384 or type(entropy) is not bytes or len(entropy)>4096:
            raise ValueError('DPAPI envelope bound')
        class Blob(C.Structure):_fields_=[('size',W.DWORD),('data',C.POINTER(C.c_ubyte))]
        buffers=[(C.c_ubyte*len(raw)).from_buffer_copy(raw) for raw in (data,entropy)]
        incoming=Blob(len(data),buffers[0]);aad=Blob(len(entropy),buffers[1]);out=Blob()
        crypt=C.WinDLL('crypt32',use_last_error=True);kernel=C.WinDLL('kernel32',use_last_error=True)
        kernel.LocalFree.argtypes=[C.c_void_p];kernel.LocalFree.restype=C.c_void_p
        fn=crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
        fn.argtypes=[C.POINTER(Blob),C.c_void_p,C.POINTER(Blob),C.c_void_p,C.c_void_p,W.DWORD,C.POINTER(Blob)];fn.restype=W.BOOL
        try:
            # UI_FORBIDDEN only. Never CRYPTPROTECT_LOCAL_MACHINE.
            if not fn(C.byref(incoming),None,C.byref(aad),None,None,1,C.byref(out)):
                raise PermissionError('Custody user-DPAPI failed')
            if not 1<=out.size<=16384:raise ValueError('DPAPI output bound')
            return C.string_at(out.data,out.size)
        finally:
            if out.data:C.memset(out.data,0,out.size);kernel.LocalFree(out.data)
            for buf in buffers:C.memset(buf,0,C.sizeof(buf))


class SecretEnvelope:
    def __init__(self,account_sid,dpapi,*,enabled=False):
        self.account_sid,self.dpapi,self.enabled=account_sid,dpapi,enabled
    def _metadata(self,purpose,key_id):
        if not self.enabled or purpose not in PURPOSES:raise PermissionError('Custody purpose disabled')
        hex_value(key_id)
        return {'version':1,'account_sid':self.account_sid,'purpose':purpose,'key_id':key_id}
    def protect(self,secret,purpose,key_id):
        metadata=self._metadata(purpose,key_id)
        if type(secret) is not bytes or len(secret)!=32:raise ValueError('32-byte secret required')
        blob=self.dpapi.transform(secret,DOMAIN+canonical(metadata).encode())
        return {**metadata,'protected_hex':blob.hex()}
    def unprotect(self,envelope,purpose,key_id):
        exact(envelope,{'version','account_sid','purpose','key_id','protected_hex'})
        metadata=self._metadata(purpose,key_id)
        if any(type(envelope[k]) is not type(v) or envelope[k]!=v for k,v in metadata.items()):
            raise PermissionError('Secret envelope purpose/account/key mismatch')
        raw=envelope['protected_hex']
        if type(raw) is not str or not 2<=len(raw)<=32768:raise ValueError('Protected secret bound')
        secret=self.dpapi.transform(bytes.fromhex(raw),DOMAIN+canonical(metadata).encode(),decrypt=True)
        if len(secret)!=32:raise ValueError('Secret encoding mismatch')
        return secret  # internal custody TCB only; not an RPC method
