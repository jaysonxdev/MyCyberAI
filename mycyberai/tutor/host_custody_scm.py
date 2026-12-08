"""Separate serial custody SCM binding (adapted from the existing dispatcher); NEVER invoked on import.
No install/register-service operation, no keys/config loading and no default entry.
Approved installer must provide protected factory and service-token guard.
"""
import ctypes as C
from ctypes import wintypes as W
import os
import threading

def make_running_host(report_status,factory):
    """SCM registration precedes final Running-PID proof; factory still gates work."""
    report_status(4)
    return factory()

class Status(C.Structure):
    _fields_=[('type',W.DWORD),('state',W.DWORD),('accepted',W.DWORD),('win32_exit',W.DWORD),('specific_exit',W.DWORD),('checkpoint',W.DWORD),('wait_hint',W.DWORD)]


def dispatch_service(factory,service_guard,*,enabled=False):
    if not enabled or os.name!='nt' or factory is None or service_guard is None or service_guard() is not True:
        raise PermissionError('Approved service entry unavailable')
    api=C.WinDLL('advapi32',use_last_error=True)
    handler_type=C.WINFUNCTYPE(W.DWORD,W.DWORD,W.DWORD,C.c_void_p,C.c_void_p)
    main_type=C.WINFUNCTYPE(None,W.DWORD,C.POINTER(W.LPWSTR))
    class Entry(C.Structure):_fields_=[('name',W.LPWSTR),('main',main_type)]
    register=api.RegisterServiceCtrlHandlerExW
    register.argtypes=[W.LPCWSTR,handler_type,C.c_void_p];register.restype=W.HANDLE
    report=api.SetServiceStatus;report.argtypes=[W.HANDLE,C.POINTER(Status)];report.restype=W.BOOL
    start=api.StartServiceCtrlDispatcherW;start.argtypes=[C.POINTER(Entry)];start.restype=W.BOOL
    stop=threading.Event();state={'handle':None}
    def status(value,error=0):
        s=Status(0x10,value,1 if value==4 else 0,error,0,1 if value in (2,3) else 0,5000 if value in (2,3) else 0)
        if not report(state['handle'],C.byref(s)):stop.set();raise PermissionError('SCM status failure')
    @handler_type
    def control(code,event,data,context):
        if code==1:
            stop.set()
            try:status(3)
            except Exception:return 1
            return 0
        return 120
    @main_type
    def main(argc,argv):
        host=None
        try:
            state['handle']=register('MyCyberAI-TutorCustody',control,None)
            if not state['handle']:return
            status(2)
            if service_guard() is not True:raise PermissionError('Service token changed')
            # Non-secret preliminary guard above; register RUNNING before the
            # factory's final SCM-PID/job/token/closure guard. Otherwise requiring
            # RUNNING inside the factory creates an impossible startup cycle.
            # SCM RUNNING is not admission: no role pipe/key exists until factory
            # final checks succeed. A factory failure reports STOPPED/error.
            host=make_running_host(status,factory)
            import asyncio
            async def run():
                try:
                    while not stop.is_set():
                        try:
                            await host.once()
                            if getattr(host,'completed',False):stop.set()
                        except TimeoutError:continue # idle/cancelled accept only; faults checked by backend.
                        except Exception:
                            stop.set();raise
                finally:
                    if hasattr(host,'shutdown'):await host.shutdown()
            asyncio.run(run());status(1)
        except BaseException:
            if state['handle']:
                try:status(1,1)
                except Exception:pass
        finally:
            if host is not None and getattr(host,'backend',None) is not None:host.backend.dispose()
    table=(Entry*2)(Entry('MyCyberAI-TutorCustody',main),Entry(None,main_type()))
    if not start(table):raise PermissionError('SCM dispatch unavailable; no console fallback')
