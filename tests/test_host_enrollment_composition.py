"""Offline composition tests: native evidence/handlers/cleanup are doubles."""
import copy
import hashlib
import json
import unittest
from types import SimpleNamespace
from mycyberai.tutor.host_custody_enrollment import validate_enrollment,load_enrollment,CODE_ROOT,STATE_ROOT,SERVICE,ACCOUNT_SID
from mycyberai.tutor.host_custody_composition import HostComposition
from mycyberai.tutor.host_roles import METHODS
from mycyberai.tutor.host_service_evidence import WindowsServiceEvidence
from mycyberai.tutor.host_custody_scm import make_running_host
from mycyberai.tutor.host_custody_entry import make_enrolled_startup
from mycyberai.tutor.host_owned_launches import WindowsOwnedLaunches,HostNativeCapabilities


def profile():
    return {'version':1,'stage':'H-SERIAL-CUSTODY-Q1','service_name':SERVICE,'account_sid':ACCOUNT_SID,
            'operator_sid':'S-1-5-21-0000000001-0000000001-0000000001-1001','code_root':CODE_ROOT,'state_root':STATE_ROOT,
            'boot_id':'11111111-1111-4111-8111-111111111111','runtime_digest':'a'*64,
            'key_mode':'DISPOSABLE_ONLY','qualification_seconds':60,
            'roles':{r:{'sid':'S-1-5-21-0000000001-0000000001-0000000001-1001','image':CODE_ROOT+'\\'+r+'\\python.exe','runtime_digest':'b'*64} for r in METHODS}}


class NativeDouble:
    def __init__(self):self.cleaned=False
    def profile_ready(self):return True
    def service_evidence(self):
        return {'service_name':SERVICE,'sid':ACCOUNT_SID,'image':CODE_ROOT+r'\authority\python.exe','runtime_digest':'a'*64,
                'scm_pid':42,'pid':42,'start_identity':1,'elevated':False,'admin_member':False,
                'enabled_privileges':['SeChangeNotifyPrivilege'],'present_privileges':['SeChangeNotifyPrivilege'],
                'logon_type':5,'service_sid_enabled':True,'owned_job':True,'closure_locked':True}
    def typed_handlers(self):return {m:lambda p:None for m in set.union(*METHODS.values())}
    def launch_closure_guard(self,*args):return False
    def owned_launch_bindings(self):return {}
    async def cleanup_owned(self):self.cleaned=True;return True


class EnrollmentTests(unittest.IsolatedAsyncioTestCase):
    async def test_running_state_before_final_guard_and_failed_report_loads_nothing(self):
        state=[]
        def factory():
            self.assertEqual(state,[4]);return 'guarded-host'
        self.assertEqual(make_running_host(state.append,factory),'guarded-host')
        calls=[]
        def failed_report(value):raise PermissionError('SCM reporting failed')
        with self.assertRaises(PermissionError):make_running_host(failed_report,lambda:calls.append('secret-loaded'))
        self.assertFalse(calls)
        with self.assertRaises(PermissionError):make_enrolled_startup(None,'a'*64,None,None)
    async def test_pinned_metadata_loader_and_tampering_reject(self):
        p=profile();raw=json.dumps(p).encode();digest=hashlib.sha256(raw).hexdigest()
        self.assertEqual(load_enrollment(lambda path:raw,digest,enabled=True),p)
        with self.assertRaises(PermissionError):load_enrollment(lambda path:raw,digest)
        with self.assertRaises(PermissionError):load_enrollment(lambda path:raw+b' ',digest,enabled=True)
        for key,value in [('key_mode','OPERATIONAL'),('qualification_seconds',125),('account_sid','other'),('service_name','old')]:
            with self.assertRaises(PermissionError):validate_enrollment({**p,key:value})
        p['roles']['app']['image']='C:\\untrusted\\python.exe'
        with self.assertRaises(PermissionError):validate_enrollment(p)
    async def test_disabled_composition_and_actual_evidence_guard(self):
        with self.assertRaises(PermissionError):HostComposition(profile(),NativeDouble())
        native=NativeDouble();native.service_evidence=lambda:{}
        with self.assertRaises(ValueError):HostComposition(profile(),native,enabled=True)
        with self.assertRaises(PermissionError):WindowsServiceEvidence(None,'a'*64,None)()
        launches=WindowsOwnedLaunches(profile())
        with self.assertRaises(PermissionError):launches.register('app',None,None,None)
    async def test_handler_factory_is_lazy_until_after_service_guard(self):
        calls=[]
        native=NativeDouble();native.service_evidence=lambda:{}
        native.typed_handlers=lambda:calls.append('would-load-key')
        with self.assertRaises(ValueError):HostComposition(profile(),native,enabled=True)
        self.assertFalse(calls)
    async def test_cleanup_survives_expiry_and_failed_local_close(self):
        native=NativeDouble();clock=[0];host=HostComposition(profile(),native,enabled=True,monotonic=lambda:clock[0])
        clock[0]=61
        with self.assertRaises(PermissionError):await host.once()
        async def bad_close():return False
        host.rpc.shutdown=bad_close
        with self.assertRaises(PermissionError):await host.shutdown()
        self.assertTrue(native.cleaned);self.assertFalse(host.clean)
    async def test_normal_shutdown_and_no_handler_omission(self):
        native=NativeDouble();host=HostComposition(profile(),native,enabled=True)
        self.assertTrue(await host.shutdown());self.assertTrue(native.cleaned)
        native=NativeDouble();native.typed_handlers=lambda:{}
        with self.assertRaises(PermissionError):HostComposition(profile(),native,enabled=True)
