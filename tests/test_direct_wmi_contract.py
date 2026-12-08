import unittest
from mycyberai.tutor.direct_wmi_contract import ApartmentLedger,bind,enumeration_status

class Backend:
    evidence_kind='OFFLINE_DOUBLE_ONLY'
    def __init__(self):self.calls=[];self.final=False;self.fail=None;self.changed=False
    def release(self,k,i):self.calls.append((k,i));return i!=self.fail
    def uninitialize(self):self.calls.append(('uninitialize',));return True
    def identity(self):return dict(pid=7,start_filetime=42,image='C:\\vm.exe',alive=not(self.changed and self.final))
    def row(self):return dict(pid=7,creation_filetime_floor=40,image='C:\\vm.exe',command_line='EXACT immutable BSTR copy')
    def parse_exact(self,c):self.calls.append(('parse',c));return ['C:\\vm.exe','C:\\approved.vmx']
    def hashes(self):self.final=True;return dict(vmx_sha256='a'*64,image_sha256='b'*64)
    def elapsed(self):return 3
E=dict(pid=7,start_filetime=42,image='C:\\vm.exe',vmx='C:\\approved.vmx',vmx_sha256='a'*64,image_sha256='b'*64)
class Contract(unittest.TestCase):
    def test_s_ok_and_s_false_balance_once(self):
        for hr in (0,1):
            b=Backend();l=ApartmentLedger(1);l.initialize(hr);l.acquire('variant','v');l.acquire('argv','a')
            self.assertEqual(l.cleanup(b,1)['state'],'SUCCESSFUL');self.assertEqual(b.calls,[('argv','a'),('variant','v'),('uninitialize',)])
            with self.assertRaises(PermissionError):l.cleanup(b,1)
    def test_failed_init_and_wrong_thread(self):
        l=ApartmentLedger(1)
        with self.assertRaises(PermissionError):l.initialize(0x80010106)
        b=Backend();l.cleanup(b,1);self.assertEqual(b.calls,[])
        l=ApartmentLedger(1);l.initialize(0)
        with self.assertRaises(PermissionError):l.cleanup(b,2)
    def test_cleanup_failure_continues_and_no_variant_double_free(self):
        b=Backend();b.fail='v';l=ApartmentLedger(1);l.initialize(0);l.acquire('variant','v');l.acquire('interface','i')
        with self.assertRaises(PermissionError):l.acquire('input_bstr','v')
        self.assertEqual(l.cleanup(b,1)['state'],'FAILED');self.assertEqual(b.calls[-1],('uninitialize',))
    def test_parser_provenance_and_final_check(self):
        b=Backend();r=bind(E,b,enumeration_complete=True,cleanup_success=True,elapsed=3,contract_approved=True)
        self.assertFalse(r['native_execution_authorized']);self.assertIn(('parse',b.row()['command_line']),b.calls)
        b=Backend();b.changed=True
        with self.assertRaises(PermissionError):bind(E,b,enumeration_complete=True,cleanup_success=True,elapsed=3,contract_approved=True)
    def test_timing_and_cleanup_requirements(self):
        for kw in ({'elapsed':131},{'elapsed':-1},{'contract_approved':False},{'cleanup_success':False},{'enumeration_complete':False}):
            args=dict(enumeration_complete=True,cleanup_success=True,elapsed=3,contract_approved=True);args.update(kw)
            with self.assertRaises(PermissionError):bind(E,Backend(),**args)
    def test_enumeration_timeout_is_not_eof(self):
        self.assertEqual(enumeration_status(1,1,1),'COMPLETE')
        self.assertEqual(enumeration_status(0,1,1),'MORE_REQUIRED')
        with self.assertRaises(TimeoutError):enumeration_status(0x40004,1,1)
        with self.assertRaises(PermissionError):enumeration_status(1,2,2)
    def test_late_final_parse_and_timestamp_conflict_rejected(self):
        b=Backend();b.elapsed=lambda:131
        with self.assertRaises(PermissionError):bind(E,b,enumeration_complete=True,cleanup_success=True,elapsed=3,contract_approved=True)
    def test_utf16_units_and_invalid_enumeration_counts(self):
        b=Backend();row=b.row();b.row=lambda:{**row,'command_line':'\U0001f600'*16385}
        with self.assertRaises(PermissionError):bind(E,b,enumeration_complete=True,cleanup_success=True,elapsed=3,contract_approved=True)
        for n,total in ((0,-1),(0,True),(1,0),(1,1.5),(True,1)):
            with self.subTest(n=n,total=total),self.assertRaises(PermissionError):enumeration_status(1,n,total)
        b=Backend();row=b.row();b.row=lambda:{**row,'creation_filetime_floor':50}
        with self.assertRaises(PermissionError):bind(E,b,enumeration_complete=True,cleanup_success=True,elapsed=3,contract_approved=True)
