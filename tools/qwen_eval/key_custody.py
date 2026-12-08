"""User-scoped DPAPI at-rest protection, NOT protection from the same Windows user.
The HMAC verifier necessarily holds the unwrapped session key in its process memory.
"""
import ctypes as C
from ctypes import wintypes as W
import json
import os
import sys
from pathlib import Path
METHOD = 'WINDOWS_USER_DPAPI_V1'


def entropy(owner_sid, workspace, readiness_sha256):
    return b'MyCyberAI-C1-HMAC-v1\0' + json.dumps([owner_sid, str(Path(workspace).resolve()), readiness_sha256],
             separators=(',', ':'), ensure_ascii=True).encode()


def transform(data, context, *, decrypt=False):
    if os.name != 'nt' or not sys.stdin.isatty() or not sys.stderr.isatty() or type(data) is not bytes or not 1 <= len(data) <= 16384:
        raise PermissionError('Bounded Windows user-DPAPI key protection required')
    class Blob(C.Structure): _fields_ = [('size', W.DWORD), ('data', C.POINTER(C.c_ubyte))]
    storage = [(C.c_ubyte * len(raw)).from_buffer_copy(raw) for raw in (data, context)]
    incoming = Blob(len(data), storage[0]); aad = Blob(len(context), storage[1]); output = Blob()
    crypt = C.WinDLL('crypt32', use_last_error=True); kernel = C.WinDLL('kernel32', use_last_error=True)
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes = [C.POINTER(Blob), C.c_void_p, C.POINTER(Blob), C.c_void_p, C.c_void_p, W.DWORD, C.POINTER(Blob)]
    fn.restype = W.BOOL
    kernel.LocalFree.argtypes = [C.c_void_p]; kernel.LocalFree.restype = C.c_void_p
    try:
        # UI_FORBIDDEN and user scope only; no machine-wide protection or persistence of plaintext.
        if not fn(C.byref(incoming), None, C.byref(aad), None, None, 1, C.byref(output)):
            raise PermissionError('Windows user-DPAPI refused key access')
        if not 1 <= output.size <= 16384: raise PermissionError('Invalid protected key response')
        return C.string_at(output.data, output.size)
    finally:
        if output.data:
            C.memset(output.data, 0, output.size); kernel.LocalFree(output.data)
        for buf in storage: C.memset(buf, 0, C.sizeof(buf))


def _context(owner_sid, workspace, pin):
    from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
    if type(owner_sid) is not str or WindowsIntegrity().identity()['sid'] != owner_sid:
        raise PermissionError('Key belongs to another Windows owner')
    return entropy(owner_sid, workspace, pin)


def seal(secret, owner_sid, workspace, pin):
    if type(secret) is not bytes or len(secret) != 32: raise ValueError('32-byte session key required')
    return transform(secret, _context(owner_sid, workspace, pin))


def unseal(blob, owner_sid, workspace, pin):
    secret = transform(blob, _context(owner_sid, workspace, pin), decrypt=True)
    if len(secret) != 32: raise PermissionError('Invalid session-key encoding')
    return secret
