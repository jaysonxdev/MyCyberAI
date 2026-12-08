"""Private registry of held native launch/job/closure capabilities. No spawning.
Not exposed over RPC; never restores a PID/handle from disk or caller JSON.
"""
import ctypes as C
from ctypes import wintypes as W
import copy
import os
from .contracts import digest


class WindowsOwnedLaunches:
    def __init__(self,profile,*,enabled=False):
        self.profile=copy.deepcopy(profile);self.enabled=enabled;self.records={}
    def _read(self,handle,job,closure):
        if not self.enabled or os.name!='nt':raise PermissionError('Owned launch registry disabled')
        from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
        sec=WindowsIntegrity();actual=sec.identity(handle)
        getpid=sec.k.GetProcessId;getpid.argtypes=[W.HANDLE];getpid.restype=W.DWORD
        exitcode=sec.k.GetExitCodeProcess;exitcode.argtypes=[W.HANDLE,C.POINTER(W.DWORD)];exitcode.restype=W.BOOL
        times=sec.k.GetProcessTimes;times.argtypes=[W.HANDLE]+[C.POINTER(W.FILETIME)]*4;times.restype=W.BOOL
        member=sec.k.IsProcessInJob;member.argtypes=[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)];member.restype=W.BOOL
        code=W.DWORD();ts=[W.FILETIME() for _ in range(4)];inside=W.BOOL();pid=getpid(handle)
        if not pid or not exitcode(handle,C.byref(code)) or code.value!=259 or not times(handle,*(C.byref(t) for t in ts)):
            raise PermissionError('Owned role process exited/unreadable')
        if job is None or not member(handle,job,C.byref(inside)) or not inside.value:
            raise PermissionError('Exact owned role job lost')
        if closure is None or closure.sealed is None or closure.check() is not True:
            raise PermissionError('Role closure not sealed')
        return {'sid':actual['sid'],'image':actual['image'],'runtime_digest':digest(closure.sealed),
                'pid':int(pid),'start_identity':(ts[0].dwHighDateTime<<32)|ts[0].dwLowDateTime,
                'boot_id':self.profile['boot_id'],'elevated':actual['elevated']}
    def register(self,role,held_process_handle,held_job_handle,sealed_closure):
        if not self.enabled or role not in self.profile['roles'] or role in self.records:
            raise PermissionError('Unowned/duplicate role registration')
        actual=self._read(held_process_handle,held_job_handle,sealed_closure)
        expected=self.profile['roles'][role]
        if any(actual[k]!=expected[k] for k in ('sid','image','runtime_digest')) or actual['elevated'] is not (role in {'operator','recovery'}):
            raise PermissionError('Role native launch differs from enrollment')
        self.records[role]=(held_process_handle,held_job_handle,sealed_closure,actual)
    def snapshot(self):
        result={}
        for role,(process,job,closure,original) in self.records.items():
            actual=self._read(process,job,closure)
            if actual!=original:raise PermissionError('Owned role identity drift')
            result[role]={k:v for k,v in actual.items() if k!='elevated'}
        return result
    def guard(self,pid,handle,role,runtime_digest):
        if role not in self.records:return False
        process,job,closure,original=self.records[role]
        actual=self._read(handle,job,closure)
        return actual==original and actual['pid']==pid and actual['runtime_digest']==runtime_digest and self._read(process,job,closure)==original


class HostNativeCapabilities:
    """Native composition wiring. Private callbacks cannot originate in config."""
    def __init__(self,service_reader,launches,handler_factory,owned_cleanup,profile_lease=None):
        self.service_reader,self.launches,self.handler_factory,self.cleanup=service_reader,launches,handler_factory,owned_cleanup
        self.profile_lease=profile_lease
    def service_evidence(self):return self.service_reader()
    def profile_ready(self):
        if self.profile_lease is None:raise PermissionError('Native held profile lease not enrolled')
        return self.profile_lease.require_ready()
    def typed_handlers(self):return dict(self.handler_factory())
    def owned_launch_bindings(self):return self.launches.snapshot()
    def launch_closure_guard(self,*args):return self.launches.guard(*args)
    async def cleanup_owned(self):
        # Native cleanup must first close every owned child/registry/provider
        # handle. Never unload a profile while those handles remain uncertain.
        if await self.cleanup() is not True:return False
        if self.profile_lease is not None:self.profile_lease.close()
        return True
