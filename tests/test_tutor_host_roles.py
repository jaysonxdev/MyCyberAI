"""Offline role/rights checks only. No native token, account or key creation."""
import copy
import unittest
from mycyberai.tutor.host_roles import ProtectedHostRoles,verify_service_token,directory_sddl,METHODS
from mycyberai.tutor.host_role_pipe import pipe_sddl,CustodyPipeFactory,CLIENT_RIGHTS,NAMES
from mycyberai.tutor.host_peer_binding import WindowsRolePeerBinder


class HostRoleTests(unittest.TestCase):
    def setUp(self):
        self.peer={'role':'transport','sid':'S-1-5-21-1-2-3-1004','image':'C:/candidate/transport/python.exe',
                   'runtime_digest':'a'*64,'pid':42,'start_identity':123,'boot_id':'test-boot','owned_launch':True,'elevated':False}
        self.calls=[];self.bindings={role:{k:v for k,v in self.peer.items() if k not in ('role','owned_launch')} for role in METHODS}
        handlers={m:lambda params,m=m:self.calls.append((m,params)) for ops in METHODS.values() for m in ops}
        self.gate=ProtectedHostRoles(self.bindings,lambda:self.peer,lambda:True,handlers,enabled=True)
    def request(self,method):return {'version':1,'method':method,'parameters':{}}
    def test_every_role_has_only_its_exact_methods(self):
        for role,methods in METHODS.items():
            self.peer['role']=role
            self.peer['elevated']=role in {'operator','recovery'}
            for method in set.union(*METHODS.values()):
                if method in methods:self.gate.dispatch(self.request(method))
                else:
                    with self.assertRaises(PermissionError):self.gate.dispatch(self.request(method))
    def test_no_raw_key_sign_or_decrypt_oracle(self):
        for role in METHODS:
            self.peer['role']=role
            self.peer['elevated']=role in {'operator','recovery'}
            for method in ('sign','decrypt','export_key','install','sudo','renew'):
                with self.assertRaises(PermissionError):self.gate.dispatch(self.request(method))
        self.assertFalse(self.calls)
    def test_pid_image_sid_start_boot_or_launch_tamper_rejects(self):
        for key,bad in [('sid','S-1-0-0'),('image','other.exe'),('pid',43),('start_identity',124),
                        ('boot_id','other'),('runtime_digest','b'*64),('owned_launch',False)]:
            before=self.peer[key];self.peer[key]=bad
            with self.assertRaises(PermissionError):self.gate.dispatch(self.request('submit_ciphertext'))
            self.peer[key]=before
        self.assertFalse(self.calls)
    def test_client_cannot_assert_a_role_or_enable_a_disabled_gate(self):
        bad=self.request('submit_ciphertext');bad['role']='operator'
        with self.assertRaises(ValueError):self.gate.dispatch(bad)
        self.gate.enabled=False
        with self.assertRaises(PermissionError):self.gate.dispatch(self.request('submit_ciphertext'))
    def test_elevated_transport_or_nonelevated_consent_rejects(self):
        self.peer['elevated']=True
        with self.assertRaises(PermissionError):self.gate.dispatch(self.request('submit_ciphertext'))
        self.peer['role']='operator';self.peer['elevated']=False
        with self.assertRaises(PermissionError):self.gate.dispatch(self.request('approve_operation'))
        self.assertFalse(self.calls)
    def test_custody_token_rejects_unproven_or_excess_privilege(self):
        token={'service_name':'MyCyberAI-TutorCustody','sid':'account','image':'authority.exe','runtime_digest':'a'*64,
               'scm_pid':42,'pid':42,'start_identity':1,'elevated':False,'admin_member':False,
               'enabled_privileges':['SeChangeNotifyPrivilege'],'present_privileges':['SeChangeNotifyPrivilege'],
               'logon_type':5,'service_sid_enabled':True,'owned_job':True,'closure_locked':True}
        self.assertTrue(verify_service_token(token,'account','MyCyberAI-TutorCustody','authority.exe','a'*64))
        for key,value in [('sid','wrong'),('scm_pid',43),('logon_type',2),('owned_job',False),
                          ('elevated',True),('present_privileges',['SeImpersonatePrivilege'])]:
            with self.assertRaises(PermissionError):verify_service_token({**token,key:value},'account','MyCyberAI-TutorCustody','authority.exe','a'*64)
    def test_private_acl_has_no_operator_or_everyone_grant(self):
        service='S-1-5-21-1-2-3-1007';operator='S-1-5-21-1-2-3-1004'
        acl=directory_sddl(service,operator,'private')
        self.assertNotIn(operator,acl);self.assertNotIn(';;;WD',acl);self.assertIn('D:P',acl)
        with self.assertRaises(ValueError):directory_sddl(service+'(A;;GA;;;WD)',operator,'private')
    def test_separate_pipe_acl_and_no_native_creation_by_default(self):
        service='S-1-5-21-1-2-3-1007';operator='S-1-5-21-1-2-3-1004'
        self.assertNotIn(operator,pipe_sddl(service,operator,'private'))
        self.assertIn(operator,pipe_sddl(service,operator,'control'))
        self.assertEqual(CLIENT_RIGHTS & 4,0)
        self.assertTrue(all('TeacherAuthority' not in name for name in NAMES.values()))
        with self.assertRaises(PermissionError):CustodyPipeFactory(service,operator,lambda:True).create('control')
        with self.assertRaises(PermissionError):CustodyPipeFactory(service,operator,lambda:False,enabled=True).create('control')
        with self.assertRaises(PermissionError):WindowsRolePeerBinder(operator,'boot',None)(None,None)
