"""Lazy read-only host observations. No VM/service control or privilege changes."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
from pathlib import Path
import subprocess
from .serial_acceptance import VMX,IMAGE

def held_identity(handle):
    k=C.WinDLL('kernel32',use_last_error=True)
    def api(name,args,result):
        f=getattr(k,name);f.argtypes=args;f.restype=result;return f
    pid=int(api('GetProcessId',[W.HANDLE],W.DWORD)(handle))
    times=[W.FILETIME() for _ in range(4)]
    if not pid or not api('GetProcessTimes',[W.HANDLE]+[C.POINTER(W.FILETIME)]*4,W.BOOL)(handle,*(C.byref(t) for t in times)):raise C.WinError(C.get_last_error())
    image=C.create_unicode_buffer(32768);size=W.DWORD(len(image))
    if not api('QueryFullProcessImageNameW',[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)],W.BOOL)(handle,0,image,C.byref(size)):raise C.WinError(C.get_last_error())
    return {'pid':pid,'start_filetime':(times[0].dwHighDateTime<<32)|times[0].dwLowDateTime,'image':image.value,'alive':api('WaitForSingleObject',[W.HANDLE,W.DWORD],W.DWORD)(handle,0)==258}

def observe_process(handle):
    identity=held_identity(handle);pid=identity['pid']
    k=C.WinDLL('kernel32',use_last_error=True)
    # PID is native-observed integer, never caller shell text. Query only this
    # held PID, then recheck handle liveness/start identity before accepting.
    command=f"$ErrorActionPreference='Stop'; $p=Get-CimInstance Win32_Process -Filter 'ProcessId={pid}' -OperationTimeoutSec 2; if($null -eq $p){{throw 'process absent'}}; $p.CommandLine|ConvertTo-Json -Compress"
    raw=subprocess.run([r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-Command',command],capture_output=True,timeout=3,check=True)
    if len(raw.stdout)>131072 or raw.stderr:raise PermissionError('Command line query uncertain')
    text=json.loads(raw.stdout.decode('utf-8-sig'))
    if type(text) is not str or not 0<len(text)<=32768:raise PermissionError('Command line unavailable')
    shell=C.WinDLL('shell32',use_last_error=True)
    split=shell.CommandLineToArgvW;split.argtypes=[W.LPCWSTR,C.POINTER(C.c_int)];split.restype=C.POINTER(W.LPWSTR)
    count=C.c_int();argv=split(text,C.byref(count))
    if not argv:raise C.WinError(C.get_last_error())
    try:
        if not 1<=count.value<=128:raise PermissionError('Command line count')
        args=[argv[i] for i in range(count.value)]
    finally:
        free=k.LocalFree;free.argtypes=[C.c_void_p];free.restype=C.c_void_p;free(argv)
    if held_identity(handle)!=identity:raise PermissionError('VM changed during independent query')
    return {**identity,'vmx':VMX,'vmx_sha256':hashlib.sha256(Path(VMX).read_bytes()).hexdigest(),'image_sha256':hashlib.sha256(Path(IMAGE).read_bytes()).hexdigest(),'argv':args}
