"""Disabled Windows profile loader for an approved protected supervisor.

Uses an already held actual service token. Does not log on, obtain credentials,
enable privileges, install services or delete profiles. Import has no OS calls.
"""
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
import os
from pathlib import Path,PureWindowsPath
import time
from .host_custody_enrollment import ACCOUNT_SID

def validate_profile_path(path):
    p=PureWindowsPath(path)
    if (not isinstance(path,str) or not p.is_absolute() or not p.drive or len(p.drive)!=2
        or p.drive[1]!=':' or '..' in p.parts or ':' in str(p)[2:] or len(p.parts)<3):
        raise PermissionError('Reviewed local profile path required')
    return p

@dataclass(eq=False)
class _HeldProfile:
    token:object
    hive:object
    path:str

class WindowsProfileSupervisor:
    def __init__(self,held_service_token,expected_profile_path,supervisor_guard,*,held_service_process=None,held_service_job=None,enabled=False,monotonic=time.monotonic):
        validate_profile_path(expected_profile_path)
        self.token=held_service_token;self.path=str(PureWindowsPath(expected_profile_path));self.guard=supervisor_guard
        self.enabled=enabled;self.clock=monotonic;self.deadline=monotonic()+60;self.held=None;self.consumed=False
        self.process,self.job=held_service_process,held_service_job

    def _bind_service(self,security):
        from .host_custody_enrollment import CODE_ROOT,SERVICE
        if self.process is None or self.job is None:raise PermissionError('Owned service process/job required')
        identity=security.identity(self.process)
        if (identity['sid']!=ACCOUNT_SID or identity['elevated'] is not False or identity['admin_member'] is not False
            or PureWindowsPath(identity['image'])!=PureWindowsPath(CODE_ROOT)/'authority'/'python.exe'):
            raise PermissionError('Owned custody process identity mismatch')
        def api(dll,name,args,ret):
            f=getattr(dll,name);f.argtypes=args;f.restype=ret;return f
        k,a=security.k,security.a;pid=api(k,'GetProcessId',[W.HANDLE],W.DWORD)(self.process)
        code=W.DWORD();inside=W.BOOL()
        if (not pid or not api(k,'GetExitCodeProcess',[W.HANDLE,C.POINTER(W.DWORD)],W.BOOL)(self.process,C.byref(code))
            or code.value!=259 or not api(k,'IsProcessInJob',[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)],W.BOOL)(self.process,self.job,C.byref(inside))
            or not inside.value):raise PermissionError('Owned live service job lost')
        manager=api(a,'OpenSCManagerW',[W.LPCWSTR,W.LPCWSTR,W.DWORD],W.HANDLE)(None,None,1)
        close=api(a,'CloseServiceHandle',[W.HANDLE],W.BOOL);service=None
        class STATUS(C.Structure):_fields_=[(n,W.DWORD) for n in ('kind','state','accepted','win32','specific','checkpoint','hint','pid','flags')]
        try:
            if not manager:raise PermissionError('SCM query unavailable')
            service=api(a,'OpenServiceW',[W.HANDLE,W.LPCWSTR,W.DWORD],W.HANDLE)(manager,SERVICE,4)
            state=STATUS();size=W.DWORD()
            if (not service or not api(a,'QueryServiceStatusEx',[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)],W.BOOL)(service,0,C.byref(state),C.sizeof(state),C.byref(size))
                or state.kind!=0x10 or state.state!=4 or state.pid!=pid):raise PermissionError('Exact running custody SCM binding required')
        finally:
            if service:close(service)
            if manager:close(manager)
        process_token=W.HANDLE()
        if not security.token(self.process,8,C.byref(process_token)):raise PermissionError('Owned process token unavailable')
        try:
            stats=[]
            for token in (self.token,process_token):
                size=W.DWORD();security.info(token,10,None,0,C.byref(size))
                if not 16<=size.value<=65536:raise PermissionError('Token statistics bound')
                b=C.create_string_buffer(size.value)
                if not security.info(token,10,b,size,C.byref(size)):raise PermissionError('Token statistics unavailable')
                stats.append(b.raw[8:16])
            if stats[0]!=stats[1]:raise PermissionError('Profile token belongs to another logon')
        finally:security.close(process_token)

    def _admit(self,new=False):
        if (not self.enabled or os.name!='nt' or self.token is None or self.guard is None
            or self.guard() is not True or (new and self.clock()>=self.deadline)):
            raise PermissionError('Protected profile supervisor unavailable')

    def _native(self):
        from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
        security=WindowsIntegrity()
        def api(dll,name,args,ret):
            f=getattr(dll,name);f.argtypes=args;f.restype=ret;return f
        userenv=C.WinDLL('userenv',use_last_error=True)
        class INFO(C.Structure):
            _fields_=[('size',W.DWORD),('flags',W.DWORD),('username',W.LPWSTR),('profile_path',W.LPWSTR),
                      ('default_path',W.LPWSTR),('server',W.LPWSTR),('policy',W.LPWSTR),('hive',W.HANDLE)]
        load=api(userenv,'LoadUserProfileW',[W.HANDLE,C.POINTER(INFO)],W.BOOL)
        unload=api(userenv,'UnloadUserProfile',[W.HANDLE,W.HANDLE],W.BOOL)
        directory=api(userenv,'GetUserProfileDirectoryW',[W.HANDLE,W.LPWSTR,C.POINTER(W.DWORD)],W.BOOL)
        return security,INFO,load,unload,directory

    def _token(self,security):
        def info(kind):
            n=W.DWORD();security.info(self.token,kind,None,0,C.byref(n))
            if not 1<=n.value<=65536:raise PermissionError('Service token metadata bound')
            b=C.create_string_buffer(n.value)
            if not security.info(self.token,kind,b,n,C.byref(n)):raise PermissionError('Service token metadata unavailable')
            return b
        user=info(1)  # retain the TOKEN_USER allocation while its SID is read
        sid=security.sid(C.c_void_p.from_buffer(user).value)
        if sid!=ACCOUNT_SID or W.DWORD.from_buffer(info(8)).value!=1:raise PermissionError('Exact primary custody token required')
        class LUID(C.Structure):_fields_=[('low',W.DWORD),('high',W.LONG)]
        class US(C.Structure):_fields_=[('length',W.USHORT),('maximum',W.USHORT),('buffer',C.c_void_p)]
        class DATA(C.Structure):_fields_=[('size',W.ULONG),('id',LUID),('user',US),('domain',US),('package',US),('kind',W.ULONG)]
        stats=info(10);auth=LUID.from_buffer_copy(stats.raw[8:16]);lsa=C.WinDLL('secur32');p=C.POINTER(DATA)()
        get=lsa.LsaGetLogonSessionData;get.argtypes=[C.POINTER(LUID),C.POINTER(C.POINTER(DATA))];get.restype=W.ULONG
        free=lsa.LsaFreeReturnBuffer;free.argtypes=[C.c_void_p]
        try:
            if get(C.byref(auth),C.byref(p)) or not p or p.contents.size<C.sizeof(DATA) or p.contents.kind!=5:
                raise PermissionError('Actual service-logon token required')
        finally:
            if p:free(p)
        return f'{auth.high & 0xffffffff:08x}{auth.low:08x}'

    def _boundary(self,security,directory):
        import winreg
        n=W.DWORD(32768);b=C.create_unicode_buffer(n.value)
        if not directory(self.token,b,C.byref(n)) or PureWindowsPath(b.value)!=PureWindowsPath(self.path):
            raise PermissionError('Unexpected/temporary service profile path')
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\'+ACCOUNT_SID) as key:
            value,kind=winreg.QueryValueEx(key,'ProfileImagePath')
            # No environment expansion or alternate path resolution from JSON.
            if kind not in (winreg.REG_SZ,winreg.REG_EXPAND_SZ) or '%' in value or PureWindowsPath(value)!=PureWindowsPath(self.path):
                raise PermissionError('ProfileList path not exact reviewed absolute path')
        with winreg.OpenKey(winreg.HKEY_USERS,ACCOUNT_SID,0,winreg.KEY_READ):pass
        p=Path(self.path);trusted=security.system_writers()
        for q in (p,*p.parents):
            if q.is_symlink() or q.is_junction():raise PermissionError('Profile reparse boundary')
            security.acl(q,trusted|{ACCOUNT_SID} if q==p else trusted,ancestor=q!=p)

    def load_owned(self,sid):
        self._admit(new=True)
        if sid!=ACCOUNT_SID or self.consumed:raise PermissionError('Profile SID/replay rejected')
        self.consumed=True
        security,INFO,load,unload,directory=self._native();self._bind_service(security);self._token(security)
        identity=security.identity()
        if identity['elevated'] is not True or identity['admin_enabled'] is not True:
            raise PermissionError('Actual elevated supervisor required')
        info=INFO();info.size=C.sizeof(INFO);info.flags=1;info.username='MyCyberAI_Teacher'
        # Backup/Restore must already be available to this protected supervisor.
        # API failure never grants/enables privileges or falls back to custody.
        if not load(self.token,C.byref(info)):raise PermissionError('Native profile load failed: '+str(C.get_last_error()))
        self.held=_HeldProfile(self.token,info.hive,self.path)
        try:
            if not info.hive:raise PermissionError('Native profile handle absent')
            self._boundary(security,directory);return self.held
        except BaseException:
            # Keep ownership if unload fails so independent recovery can retry.
            if unload(self.token,info.hive):self.held=None
            raise

    def verify_owned(self,held,sid):
        self._admit()
        if held is not self.held or held is None or sid!=ACCOUNT_SID:raise PermissionError('Unowned profile lease')
        security,_,_,_,directory=self._native();self._bind_service(security);self._token(security);self._boundary(security,directory)
        return True

    def unload_owned(self,held):
        # Cleanup is independent of consent/guard expiry; exact object identity
        # and token/hive ownership restrict it to this supervisor's load.
        if not self.enabled or os.name!='nt' or held is not self.held or held is None:
            raise PermissionError('Unowned profile unload rejected')
        _,_,_,unload,_=self._native()
        if not unload(held.token,held.hive):raise PermissionError('Native profile unload unconfirmed: '+str(C.get_last_error()))
        self.held=None;return True

    def reconcile_owned(self):
        # On failed load validation ProfileLease may not receive a handle.
        # The independent supervisor still retains and can release its load.
        if self.held is None:return True
        return self.unload_owned(self.held)

    def close_after_service_exit(self):
        """Bounded independent cleanup; never stops an unrelated process.
        Called after owned watchdog stop. On timeout retain the profile handle.
        """
        if not self.enabled or os.name!='nt' or self.process is None:raise PermissionError('Owned service exit handle required')
        security,*_=self._native();wait=security.k.WaitForSingleObject
        wait.argtypes=[W.HANDLE,W.DWORD];wait.restype=W.DWORD
        if wait(self.process,5000)!=0:raise PermissionError('Service exit/profile cleanup unconfirmed')
        return self.reconcile_owned()

    def service_authentication_id(self):
        self._admit();security,*_=self._native()
        return self._token(security)
