import copy
import unittest
from mycyberai.tutor.serial_acceptance import verify_vm_process,VMX,IMAGE,verify_serial_receipts,verify_q1_evidence,verify_token_profile_component

class Tests(unittest.TestCase):
    def pair(self):
        expected={'pid':42,'start_filetime':123,'image':IMAGE,'vmx':VMX,'vmx_sha256':'a'*64,'image_sha256':'b'*64}
        return expected,{**expected,'alive':True,'argv':[IMAGE,'-s','displayName=public',VMX]}
    def test_exact_vm_binding(self):
        e,o=self.pair();self.assertTrue(verify_vm_process(e,o))
    def test_identity_negative_matrix(self):
        for key,value in [('pid',99),('start_filetime',999),('image',r'C:\wrong.exe'),('vmx',r'C:\wrong.vmx'),('vmx_sha256','c'*64),('alive',False),('argv',[IMAGE,VMX+'.bak']),('argv',[IMAGE,VMX,r'C:\second.vmx'])]:
            e,o=self.pair();o[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(PermissionError):verify_vm_process(e,o)
    def test_missing_or_unresolved_binding(self):
        e,o=self.pair();e['pid']=0
        with self.assertRaises(PermissionError):verify_vm_process(e,o)
        with self.assertRaises(PermissionError):verify_vm_process({},o)
    def test_missing_receipt_is_not_acceptance(self):
        with self.assertRaises(PermissionError):verify_serial_receipts(None,{}, {},'139eb722-487e-4d84-844a-6ab24559510b')
    def test_cleanup_failure_unknown_and_stale_receipts(self):
        run='139eb722-487e-4d84-844a-6ab24559510b'
        good={'required':True,'attempted':True,'state':'SUCCESSFUL'}
        h={'run_id':run,'passed':True,'communication_seconds':.1,'guest_execution_accepted':False,'cleanup_details':{k:dict(good) for k in ('pipe','vm_process_handle')}}
        g={**h,'cleanup_details':{k:dict(good) for k in ('endpoint','uart_restore','uart_fd')}};p={'run_id':run,'OwnedProbeExited':True,'ExitCode':0,'OwnedProcessObjectDisposed':True,'ObservationErrors':[],'DeadlineOverrun':False}
        self.assertTrue(verify_serial_receipts(h,g,p,run))
        for state in ('FAILED','UNVERIFIED','ATTEMPTED'):
            bad=copy.deepcopy(g);bad['cleanup_details']['uart_restore']['state']=state
            with self.assertRaises(PermissionError):verify_serial_receipts(h,bad,p,run)
        p['run_id']='stale'
        with self.assertRaises(PermissionError):verify_serial_receipts(h,g,p,run)
    def test_q1_never_accepted_without_activation_authorization(self):
        with self.assertRaises(PermissionError):verify_q1_evidence({},'new')
        r={'run_id':'new','evidence_kind':'ACTUAL_WINDOWS_HOST_Q1','passed':True,'events':['watchdog_armed','candidate_started'],'cleanup':{k:True for k in ('workers_exited','job_empty','profile_unloaded','account_disabled','service_disabled','handles_closed')}}
        self.assertTrue(verify_q1_evidence(r,'new',allow_activation=True))
        r['cleanup']['profile_unloaded']=False
        with self.assertRaises(PermissionError):verify_q1_evidence(r,'new',allow_activation=True)
    def test_profile_owner_masks_and_cleanup_are_mandatory(self):
        r={'scope':'TOKEN_PROFILE_COMPONENT','run_id':'new','evidence_kind':'ACTUAL_WINDOWS_HOST_COMPONENT','token_descriptor_changed':False,'security_write_requested':False,'query_mask':8,'profile_mask':14,'lease_owner_start_identity':42,'unload_owner_start_identity':42}
        keys=('query_succeeded','duplicate_denied_for_filtered_operator','owned_profile_loaded','owned_profile_unloaded','failure_cleanup_verified','cancel_cleanup_verified','expiry_cleanup_verified')
        r.update({k:True for k in keys})
        self.assertTrue(verify_token_profile_component(r,'new'))
        for k,v in [('unload_owner_start_identity',99),('query_mask',0xc0000),('owned_profile_unloaded',False),('evidence_kind','test_fixture'),('run_id','stale')]:
            bad={**r,k:v}
            with self.subTest(k=k),self.assertRaises(PermissionError):verify_token_profile_component(bad,'new')
    def test_q1_cleanup_overrun_and_watchdog_order_rejected(self):
        r={'run_id':'new','evidence_kind':'ACTUAL_WINDOWS_HOST_Q1','passed':True,'events':['candidate_started','watchdog_armed'],'cleanup':{k:True for k in ('workers_exited','job_empty','profile_unloaded','account_disabled','service_disabled','handles_closed')}}
        with self.assertRaises(PermissionError):verify_q1_evidence(r,'new',allow_activation=True)
        r['events'].reverse();r['cleanup']['cleanup_deadline_exceeded']=True
        with self.assertRaises(PermissionError):verify_q1_evidence(r,'new',allow_activation=True)
