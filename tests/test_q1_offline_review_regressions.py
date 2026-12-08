"""Fixes from integrated review; no Windows calls, workers or guest access."""
import unittest
import tempfile
from pathlib import Path
from mycyberai.tutor.direct_wmi_contract import ApartmentLedger,enumeration_status,bind
from tests.test_direct_wmi_contract import Backend,E
from mycyberai.tutor.vm_query_lifecycle import run
from tests.test_vm_query_lifecycle import Backend as QueryBackend

class ReviewRegressions(unittest.TestCase):
    def test_hresult_booleans_never_mean_success(self):
        for hr in (True,False):
            with self.subTest(hr=hr),self.assertRaises(PermissionError):ApartmentLedger(1).initialize(hr)
            with self.subTest(hr=hr),self.assertRaises(PermissionError):enumeration_status(hr,1,1)
    def test_rejected_130_seconds_cannot_authorize_even_model(self):
        for elapsed in (True,False,3.001,129,130,float('nan')):
            with self.subTest(elapsed=elapsed),self.assertRaises(PermissionError):
                bind(E,Backend(),enumeration_complete=True,cleanup_success=True,elapsed=elapsed,contract_approved=True)
    def test_final_elapsed_retains_original_window(self):
        b=Backend();b.elapsed=lambda:4
        with self.assertRaises(PermissionError):bind(E,b,enumeration_complete=True,cleanup_success=True,elapsed=0,contract_approved=True)
    def test_late_eof_cannot_be_successful_capture(self):
        class Late(QueryBackend):
            def read(self,p,s):
                b=super().read(p,s)
                if s=='stdout' and b==b'':self.now=4
                return b
        with tempfile.TemporaryDirectory() as d:
            b=Late();_,_,r=run(b,Path(d)/'receipt',lambda:b.now)
            self.assertEqual(r['status'],'QUERY_TIMEOUT');self.assertFalse(r['passed']);self.assertIn('dispose',b.calls)
    def test_bool_exit_code_is_not_verified_exit(self):
        b=QueryBackend();b.poll=lambda p:False
        with tempfile.TemporaryDirectory() as d:
            _,_,r=run(b,Path(d)/'receipt',lambda:b.now)
            self.assertEqual(r['status'],'INVALID_EXIT_OBSERVATION');self.assertFalse(r['passed'])
            self.assertEqual(r['cleanup']['termination_or_already_exited']['state'],'FAILED')
            self.assertIn('dispose',b.calls)
