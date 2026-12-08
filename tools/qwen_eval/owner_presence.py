"""Explicit local Windows password reauthentication, not same-account isolation.
Native credential UI is never invoked by import or without explicit interactive opt-in.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import secrets
import sys

_UI = ContextVar('c1_owner_credential_ui', default=False)


@contextmanager
def credential_ui_requested(enabled):
    token = _UI.set(enabled is True)
    try: yield
    finally: _UI.reset(token)


def require_owner(action, workspace, readiness_sha256):
    if action not in {'create', 'issue'} or not _UI.get():
        raise PermissionError('Fresh native owner reauthentication required; flags alone grant nothing')
    if os.name != 'nt' or not sys.stdin.isatty() or not sys.stderr.isatty():
        raise PermissionError('Interactive local Windows owner session required')
    if type(readiness_sha256) is not str or len(readiness_sha256) != 64:
        raise PermissionError('Exact source scope required')
    root = Path(workspace).resolve()
    challenge = secrets.token_hex(32)
    sid, session = _native_reauthenticate(action, root, readiness_sha256, challenge)
    return {'version': 1, 'method': 'WINDOWS_LOCAL_PASSWORD_REAUTH', 'owner_sid': sid,
            'session_id': session, 'pid': os.getpid(), 'action': action, 'workspace': str(root),
            'readiness_sha256': readiness_sha256, 'challenge': challenge,
            'at': datetime.now(timezone.utc).isoformat()}


def _native_reauthenticate(action, root, pin, challenge):
    from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
    guard = WindowsIntegrity(); kernel = guard.k; advapi = guard.a
    session = W.DWORD()
    session_api = kernel.ProcessIdToSessionId
    session_api.argtypes = [W.DWORD, C.POINTER(W.DWORD)]; session_api.restype = W.BOOL
    console = kernel.WTSGetActiveConsoleSessionId; console.argtypes = []; console.restype = W.DWORD
    if not session_api(os.getpid(), C.byref(session)) or session.value == 0 or console() != session.value:
        raise PermissionError('Active local console session required; remote/service sessions refused')
    expected_sid = guard.identity()['sid']
    computer = C.create_unicode_buffer(256); computer_size = W.DWORD(len(computer))
    name_api = kernel.GetComputerNameW; name_api.argtypes = [W.LPWSTR, C.POINTER(W.DWORD)]; name_api.restype = W.BOOL
    if not name_api(computer, C.byref(computer_size)): raise PermissionError('Local computer identity unavailable')
    ui = C.WinDLL('credui', use_last_error=True)
    class Info(C.Structure):
        _fields_ = [('size', W.DWORD), ('parent', W.HWND), ('message', W.LPCWSTR),
                    ('caption', W.LPCWSTR), ('banner', W.HANDLE)]
    message = f'MyCyberAI C1 {action}\nWorkspace: {root}\nSource: {pin}\nChallenge: {challenge}\nLocal Windows account password required; no credential saving.'
    info = Info(C.sizeof(Info), None, message, 'MyCyberAI owner reauthentication', None)
    package = W.ULONG(); output = C.c_void_p(); size = W.ULONG(); save = W.BOOL(False)
    prompt = ui.CredUIPromptForWindowsCredentialsW
    prompt.argtypes = [C.POINTER(Info), W.DWORD, C.POINTER(W.ULONG), C.c_void_p, W.ULONG,
                       C.POINTER(C.c_void_p), C.POINTER(W.ULONG), C.POINTER(W.BOOL), W.DWORD]
    prompt.restype = W.DWORD
    unpack = ui.CredUnPackAuthenticationBufferW
    unpack.argtypes = [W.DWORD, C.c_void_p, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD),
                       W.LPWSTR, C.POINTER(W.DWORD), W.LPWSTR, C.POINTER(W.DWORD)]
    unpack.restype = W.BOOL
    free = C.WinDLL('ole32', use_last_error=True).CoTaskMemFree
    free.argtypes = [C.c_void_p]; free.restype = None
    buffers = []; token = W.HANDLE()
    try:
        if prompt(C.byref(info), 0, C.byref(package), None, 0, C.byref(output), C.byref(size), C.byref(save), 0) != 0:
            raise PermissionError('Owner credential confirmation cancelled or unavailable')
        if save.value or not output.value or not 1 <= size.value <= 65536:
            raise PermissionError('Unexpected credential response')
        lengths = [W.DWORD() for _ in range(3)]
        unpack(0, output, size, None, C.byref(lengths[0]), None, C.byref(lengths[1]), None, C.byref(lengths[2]))
        if not all(0 <= n.value <= 32768 for n in lengths) or lengths[0].value < 1 or lengths[2].value < 2:
            raise PermissionError('Unsupported credential encoding')
        buffers = [C.create_unicode_buffer(max(1, n.value)) for n in lengths]
        lengths = [W.DWORD(len(b)) for b in buffers]
        if not unpack(0, output, size, buffers[0], C.byref(lengths[0]), buffers[1], C.byref(lengths[1]), buffers[2], C.byref(lengths[2])):
            raise PermissionError('Credential unpacking failed')
        user, domain = buffers[0].value, buffers[1].value
        # Never perform domain/cloud authentication or accept a caller-chosen role/SID.
        if domain.casefold() not in {'.', computer.value.casefold()} or not user or any(c in user for c in '@\\/'):
            raise PermissionError('Only the current local Windows account is supported')
        logon = advapi.LogonUserW
        logon.argtypes = [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.DWORD, W.DWORD, C.POINTER(W.HANDLE)]
        logon.restype = W.BOOL
        if not logon(buffers[0], '.', buffers[2], 2, 0, C.byref(token)):
            raise PermissionError('Local Windows credential verification failed')
        count = W.DWORD(); guard.info(token, 1, None, 0, C.byref(count))
        if not 1 <= count.value <= 65536: raise PermissionError('Verified token unavailable')
        data = C.create_string_buffer(count.value)
        if not guard.info(token, 1, data, count, C.byref(count)) or guard.sid(C.c_void_p.from_buffer(data).value) != expected_sid:
            raise PermissionError('Authenticated account is not the current owner')
        return expected_sid, session.value
    finally:
        if token: guard.close(token)
        for buf in buffers: C.memset(buf, 0, C.sizeof(buf))
        if output.value:
            # Free even malformed results; bound clearing to the allocated output size reported by Windows.
            if size.value <= 65536: C.memset(output.value, 0, size.value)
            free(output)
