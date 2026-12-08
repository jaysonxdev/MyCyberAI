"""Native control of the pre-existing, exact Q1 candidate only. No install API."""
import ctypes as C
from ctypes import wintypes as W
from .q1_native import api
from .host_custody_enrollment import SERVICE,ACCOUNT_SID,CODE_ROOT

class STATUS(C.Structure):_fields_=[(x,W.DWORD) for x in ('kind','state','accepted','win32','specific','checkpoint','hint','pid','flags')]
class CONFIG(C.Structure):_fields_=[('kind',W.DWORD),('start',W.DWORD),('error',W.DWORD),('binary',W.LPWSTR),('group',W.LPWSTR),('tag',W.DWORD),('dependencies',W.LPWSTR),('account',W.LPWSTR),('display',W.LPWSTR)]

class CandidateService:
    def __init__(self,native):
        self.n=native;self.handle=None
        manager=api(native.a,'OpenSCManagerW',[W.LPCWSTR,W.LPCWSTR,W.DWORD],W.HANDLE)(None,None,1)
        if not manager:raise PermissionError('SCM query unavailable')
        self.close_api=api(native.a,'CloseServiceHandle',[W.HANDLE],W.BOOL)
        try:self.handle=api(native.a,'OpenServiceW',[W.HANDLE,W.LPCWSTR,W.DWORD],W.HANDLE)(manager,SERVICE,1|2|4|16|32)
        finally:self.close_api(manager)
        if not self.handle:raise PermissionError('Installed disabled candidate required')
        try:self.config()
        except BaseException:self.close();raise
    def config(self):
        n=W.DWORD();query=api(self.n.a,'QueryServiceConfigW',[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)],W.BOOL)
        query(self.handle,None,0,C.byref(n))
        if not 1<=n.value<=32768:raise PermissionError('Service config bound')
        b=C.create_string_buffer(n.value)
        if not query(self.handle,b,n,C.byref(n)):raise C.WinError(C.get_last_error())
        c=C.cast(b,C.POINTER(CONFIG)).contents
        expected='"'+CODE_ROOT+r'\authority\python.exe" -I -B -m mycyberai.tutor.host_custody_entry'
        # Compare explicit local account spelling, never substitute another SID.
        aliases={'.\\mycyberai_teacher',(self.n.computer()+'\\MyCyberAI_Teacher').casefold()}
        if c.kind!=0x10 or c.binary!=expected or c.account.casefold() not in aliases:raise PermissionError('Candidate service configuration drift')
        return {'start':int(c.start),'kind':int(c.kind)}
    def qualification_config(self):
        query=api(self.n.a,'QueryServiceConfig2W',[W.HANDLE,W.DWORD,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)],W.BOOL)
        def read(kind):
            n=W.DWORD();query(self.handle,kind,None,0,C.byref(n))
            if not 1<=n.value<=32768:raise PermissionError('Service extended config bound')
            b=C.create_string_buffer(n.value)
            if not query(self.handle,kind,b,n,C.byref(n)):raise C.WinError(C.get_last_error())
            return b
        sid=read(5)
        if W.DWORD.from_buffer(sid).value!=1:raise PermissionError('Exact unrestricted additional service SID required')
        privileges=read(6);pointer=C.c_void_p.from_buffer(privileges).value
        offset=(pointer or 0)-C.addressof(privileges)
        if not 0<=offset<len(privileges):raise PermissionError('Required privilege pointer unavailable')
        raw=privileges.raw[offset:];raw=raw[:len(raw)//2*2]
        if [x for x in raw.decode('utf-16-le').split('\0') if x]!=['SeChangeNotifyPrivilege']:
            raise PermissionError('SCM required privileges mismatch')
        class FAILURE(C.Structure):_fields_=[('reset',W.DWORD),('reboot',C.c_void_p),('command',C.c_void_p),('count',W.DWORD),('actions',C.c_void_p)]
        f=read(2);x=FAILURE.from_buffer(f)
        if x.count:raise PermissionError('No service auto-restart/recovery action allowed')
        for pointer in (x.command,x.reboot):
            if pointer:
                if not C.addressof(f)<=pointer<=C.addressof(f)+len(f)-2:raise PermissionError('Service recovery metadata pointer invalid')
                if C.c_ushort.from_address(pointer).value:raise PermissionError('No service recovery command/message allowed')
        return True
    def status(self):
        s=STATUS();n=W.DWORD()
        if not api(self.n.a,'QueryServiceStatusEx',[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)],W.BOOL)(self.handle,0,C.byref(s),C.sizeof(s),C.byref(n)):raise C.WinError(C.get_last_error())
        return {'state':int(s.state),'pid':int(s.pid)}
    def start_type(self,value):
        if value not in (3,4):raise PermissionError('Only demand/disabled Q1 modes')
        self.config()
        if not api(self.n.a,'ChangeServiceConfigW',[W.HANDLE,W.DWORD,W.DWORD,W.DWORD,W.LPCWSTR,W.LPCWSTR,C.POINTER(W.DWORD),W.LPCWSTR,W.LPCWSTR,W.LPCWSTR,W.LPCWSTR],W.BOOL)(self.handle,0xffffffff,value,0xffffffff,None,None,None,None,None,None,None):raise C.WinError(C.get_last_error())
    def start(self):
        self.config()
        if not api(self.n.a,'StartServiceW',[W.HANDLE,W.DWORD,C.c_void_p],W.BOOL)(self.handle,0,None):raise C.WinError(C.get_last_error())
    def stop_owned(self,process,job,expected):
        """Normal SCM stop only after held identity and owned job verification."""
        from pathlib import PureWindowsPath
        if (expected.get('sid')!=ACCOUNT_SID or expected.get('elevated') is not False
            or PureWindowsPath(expected.get('image',''))!=PureWindowsPath(CODE_ROOT)/'authority/python.exe'):
            raise PermissionError('Exact custody cleanup identity required')
        if not self.n.alive(process):return # Do not signal any replacement SCM PID.
        if self.n.observe(process)!=expected or not self.n.member(process,job):
            raise PermissionError('Owned service cleanup binding changed')
        self.config();state=self.status()
        if state['pid']!=expected['pid']:raise PermissionError('SCM cleanup PID changed')
        if state['state']==3:return # Another owned cleanup path already requested stop.
        if state['state']!=4:raise PermissionError('Service not in stoppable owned state')
        status=STATUS()
        if not api(self.n.a,'ControlService',[W.HANDLE,W.DWORD,C.POINTER(STATUS)],W.BOOL)(self.handle,1,C.byref(status)):
            raise C.WinError(C.get_last_error())
    def close(self):
        if self.handle:
            if not self.close_api(self.handle):raise PermissionError('SCM handle closure unconfirmed')
            self.handle=None

def account_flags(native,new=None):
    net=C.WinDLL('netapi32',use_last_error=True)
    class USER23(C.Structure):_fields_=[('name',C.c_void_p),('full',C.c_void_p),('comment',C.c_void_p),('flags',W.DWORD),('sid',C.c_void_p)]
    p=C.c_void_p();get=api(net,'NetUserGetInfo',[W.LPCWSTR,W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p)],W.DWORD)
    free=api(net,'NetApiBufferFree',[C.c_void_p],W.DWORD)
    result=get(None,'MyCyberAI_Teacher',23,C.byref(p))
    if result:raise C.WinError(result)
    try:
        row=C.cast(p,C.POINTER(USER23)).contents
        if native.sec.sid(row.sid)!=ACCOUNT_SID:raise PermissionError('Dedicated account identity changed')
        before=int(row.flags)
    finally:free(p)
    if new is not None:
        if (new^before)&~2:raise PermissionError('Q1 may change only account-disabled bit')
        value=W.DWORD(new);bad=W.DWORD()
        result=api(net,'NetUserSetInfo',[W.LPCWSTR,W.LPCWSTR,W.DWORD,C.c_void_p,C.POINTER(W.DWORD)],W.DWORD)(None,'MyCyberAI_Teacher',1008,C.byref(value),C.byref(bad))
        if result:raise C.WinError(result)
    return before

def local_profile_policy(native):
    """Read only three relevant local SAM path metadata fields. Password and
    other USER_INFO_3 buffers are never dereferenced or logged. Q1 rejects a
    configured home/roaming/script path rather than clearing it or fetching it.
    """
    net=C.WinDLL('netapi32',use_last_error=True)
    P=C.c_void_p;D=W.DWORD
    class USER3(C.Structure):
        _fields_=[('name',P),('password',P),('age',D),('priv',D),('home',P),('comment',P),('flags',D),('script',P),
                  ('auth',D),('full',P),('user_comment',P),('parms',P),('workstations',P),('last_logon',D),('last_logoff',D),
                  ('expires',D),('storage',D),('units',D),('hours',P),('bad_count',D),('logons',D),('server',P),('country',D),
                  ('codepage',D),('user_id',D),('primary_group',D),('profile',P),('home_drive',P),('password_expired',D)]
    p=P();result=api(net,'NetUserGetInfo',[W.LPCWSTR,W.LPCWSTR,W.DWORD,C.POINTER(P)],D)(None,'MyCyberAI_Teacher',3,C.byref(p))
    if result:raise C.WinError(result)
    try:
        row=C.cast(p,C.POINTER(USER3)).contents
        for name in ('home','script','profile','home_drive'):
            pointer=getattr(row,name)
            if pointer and C.wstring_at(pointer):raise PermissionError('Q1 requires empty local SAM home/profile/script path metadata; no network fallback')
        return True
    finally:api(net,'NetApiBufferFree',[P],D)(p)
