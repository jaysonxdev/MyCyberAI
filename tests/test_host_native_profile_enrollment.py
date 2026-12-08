"""Offline native API shims only. Never loads a Windows profile/service."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import types
import unittest
from unittest.mock import patch
from mycyberai.tutor.host_profile_supervisor import WindowsProfileSupervisor,validate_profile_path
from mycyberai.tutor.host_native_enrollment import WindowsEnrollmentReader
from mycyberai.tutor.host_profile_lifecycle import ProfileLease
from mycyberai.tutor.host_custody_enrollment import ACCOUNT_SID,PROFILE_PATH
from mycyberai.tutor.host_profile_readiness import ProfileReadinessServer,CustodyProfileView

PATH=r'C:\Users\MyCyberAI_Teacher'
BOOT='11111111-1111-4111-8111-111111111111'

class INFO(C.Structure):_fields_=[('size',W.DWORD),('flags',W.DWORD),('username',W.LPWSTR),('hive',W.HANDLE)]

class SupervisorShim(WindowsProfileSupervisor):
    def __init__(self,**kwargs):
        super().__init__(object(),PATH,lambda:True,enabled=True,**kwargs)
        self.loads=0;self.unloads=0;self.boundary_ok=True;self.unload_ok=True;self.token_ok=True
    def _bind_service(self,security):return True
    def _token(self,security):
        if not self.token_ok:raise PermissionError('token mismatch')
        return '0000000000000042'
    def _boundary(self,*args):
        if not self.boundary_ok:raise PermissionError('path drift')
    def _native(self):
        def load(token,p):self.loads+=1;C.cast(p,C.POINTER(INFO)).contents.hive=123;return True
        def unload(token,h):self.unloads+=1;return self.unload_ok
        sec=types.SimpleNamespace(identity=lambda:{'elevated':True,'admin_enabled':True},k=types.SimpleNamespace(WaitForSingleObject=lambda h,t:0))
        return sec,INFO,load,unload,None

class Tests(unittest.TestCase):
    def setUp(self):
        self.os_patch=patch('mycyberai.tutor.host_profile_supervisor.os',types.SimpleNamespace(name='nt'));self.os_patch.start();self.addCleanup(self.os_patch.stop)
    def test_disabled_and_local_path_only(self):
        p=WindowsProfileSupervisor(None,PATH,None)
        with self.assertRaises(PermissionError):p.load_owned(ACCOUNT_SID)
        for path in ['relative',r'\\server\share\profile',r'C:\Users\..\other',r'C:\Users\x:stream']:
            with self.assertRaises(PermissionError):validate_profile_path(path)
    def test_load_verify_and_cleanup_after_expiry(self):
        clock=[0];p=SupervisorShim(monotonic=lambda:clock[0]);held=p.load_owned(ACCOUNT_SID)
        self.assertTrue(p.verify_owned(held,ACCOUNT_SID));clock[0]=100;p.guard=lambda:False
        self.assertTrue(p.unload_owned(held));self.assertEqual(p.unloads,1)
        with self.assertRaises(PermissionError):p.unload_owned(held)
    def test_wrong_token_no_load_and_failed_boundary_cleanup(self):
        p=SupervisorShim();p.token_ok=False
        with self.assertRaises(PermissionError):p.load_owned(ACCOUNT_SID)
        self.assertEqual(p.loads,0)
        p=SupervisorShim();p.boundary_ok=False
        with self.assertRaises(PermissionError):p.load_owned(ACCOUNT_SID)
        self.assertEqual(p.unloads,1);self.assertIsNone(p.held)
    def test_failed_load_cleanup_retains_owner_for_recovery(self):
        p=SupervisorShim();p.boundary_ok=False;p.unload_ok=False
        lease=ProfileLease(p,enabled=True)
        with self.assertRaises(PermissionError):lease.acquire({'stage':'H-SERIAL-CUSTODY-Q1','sid':ACCOUNT_SID,'profile_changes_approved':True,'disposable_only':True})
        self.assertEqual(lease.state,'CLEANUP_UNCONFIRMED');self.assertIsNotNone(p.held)
        p.unload_ok=True;lease.close();self.assertEqual(lease.state,'CLOSED')
    def test_no_unowned_handle_or_expired_new_load(self):
        p=SupervisorShim();held=p.load_owned(ACCOUNT_SID)
        with self.assertRaises(PermissionError):p.verify_owned(object(),ACCOUNT_SID)
        with self.assertRaises(PermissionError):p.unload_owned(object())
        self.assertIs(p.held,held)
        clock=[0];p=SupervisorShim(monotonic=lambda:clock[0]);clock[0]=61
        with self.assertRaises(PermissionError):p.load_owned(ACCOUNT_SID)
        self.assertEqual(p.loads,0)
    def test_native_binding_requires_held_process_and_job(self):
        p=WindowsProfileSupervisor(object(),PATH,lambda:True,enabled=True)
        with self.assertRaises(PermissionError):p._bind_service(None)
    def test_cleanup_waits_for_owned_service_exit(self):
        p=SupervisorShim();p.process=object();p.load_owned(ACCOUNT_SID)
        self.assertTrue(p.close_after_service_exit());self.assertEqual(p.unloads,1)
        p=SupervisorShim();p.process=object();p.load_owned(ACCOUNT_SID);native=p._native
        def timed_out():
            parts=list(native());parts[0].k.WaitForSingleObject=lambda h,t:258;return parts
        p._native=timed_out
        with self.assertRaises(PermissionError):p.close_after_service_exit()
        self.assertIsNotNone(p.held);self.assertEqual(p.unloads,0)
    def test_enrolled_startup_reader_always_released(self):
        from mycyberai.tutor.host_custody_entry import make_native_enrolled_startup
        events=[]
        class Reader:
            def __init__(self,*a,**kw):events.append('open')
            def close(self):events.append('closed')
        def fail(*a,**kw):
            def run():raise PermissionError('startup rejected')
            return run
        with self.assertRaises(PermissionError):make_native_enrolled_startup('a'*64,None,None)
        with patch('mycyberai.tutor.host_native_enrollment.WindowsEnrollmentReader',Reader),patch('mycyberai.tutor.host_custody_entry.make_enrolled_startup',fail):
            start=make_native_enrolled_startup('a'*64,None,None,enabled=True)
            with self.assertRaises(PermissionError):start()
        self.assertEqual(events,['open','closed'])
    def test_native_reader_path_and_digest_lock_release(self):
        import mycyberai.tutor.host_native_enrollment as mod
        raw=b'public metadata';h=hashlib.sha256(raw).hexdigest();events=[]
        path=types.SimpleNamespace(is_file=lambda:True,stat=lambda:types.SimpleNamespace(st_size=len(raw)),read_bytes=lambda:raw)
        class Closure:
            def __init__(self,*a,**k):pass
            def seal(self):events.append('lock');return True
            def check(self):return True
            def release(self):events.append('release')
        security=types.SimpleNamespace(system_writers=lambda:{'SYSTEM'})
        with patch.object(mod,'os',types.SimpleNamespace(name='nt')),patch.object(mod,'Path',lambda x:path),patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity',lambda:security),patch('deployment.teacher_candidate.windows_integrity.ProtectedClosure',Closure):
            r=WindowsEnrollmentReader(h,enabled=True)
            with self.assertRaises(PermissionError):r('C:\\other')
            self.assertEqual(r(PROFILE_PATH),raw);r.close();self.assertEqual(events,['lock','release'])
            with self.assertRaises(PermissionError):r(PROFILE_PATH)
            r=WindowsEnrollmentReader('0'*64,enabled=True)
            with self.assertRaises(PermissionError):r(PROFILE_PATH)
            self.assertEqual(events[-1],'release')
    def test_readiness_exact_peer_nonce_and_authentication(self):
        sup=SupervisorShim();held=sup.load_owned(ACCOUNT_SID)
        lease=types.SimpleNamespace(require_ready=lambda:sup.verify_owned(held,ACCOUNT_SID))
        server=ProfileReadinessServer(sup,lease,lambda:True,BOOT,enabled=True)
        view=CustodyProfileView(server.status,lambda:True,'0000000000000042',PATH,BOOT,enabled=True)
        self.assertTrue(view.require_ready())
        saved={}
        def replay(req):
            if not saved:saved.update(server.status(req))
            return saved
        view.exchange=replay;self.assertTrue(view.require_ready())
        with self.assertRaises(PermissionError):view.require_ready()
        view.exchange=server.status;view.auth='0000000000000043'
        with self.assertRaises(PermissionError):view.require_ready()
        view.close()
        with self.assertRaises(PermissionError):view.require_ready()
        server.guard=lambda:False
        with self.assertRaises(PermissionError):server.status({})

if __name__=='__main__':unittest.main()
