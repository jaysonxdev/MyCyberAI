"""Native API shims: compile/ABI/ordering checks, NOT Windows job acceptance."""
import ctypes as C
import os
import unittest
from unittest.mock import Mock
from types import SimpleNamespace
from mycyberai.tutor.q1_native import Job, Native, get_last_error, set_last_error

class Tests(unittest.TestCase):
    def native(self,collision=False):
        flags=[]
        def create(*args):
            if collision:set_last_error(183)
            return 501
        def limits(handle,kind,pointer,size):
            flags.append(int.from_bytes(C.string_at(pointer,size)[16:20],'little'));return True
        n=SimpleNamespace(a=SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=Mock(return_value=True)),
                          k=SimpleNamespace(CreateJobObjectW=Mock(side_effect=create),SetInformationJobObject=Mock(side_effect=limits)),
                          sec=SimpleNamespace(free=Mock()),close=Mock(return_value=True))
        return n,flags
    def test_worker_and_control_job_flags_distinct(self):
        n,flags=self.native();worker=Job(n,'Global\\Q1-test',kill_on_close=True)
        self.assertTrue(flags[0]&0x2000);self.assertFalse(flags[0]&0x800);worker.close()
        n,flags=self.native();control=Job(n,'Global\\Q1-test-control',kill_on_close=False,query_account=True)
        self.assertFalse(flags[0]&0x2000);self.assertTrue(flags[0]&0x800);control.close()
    def test_colliding_job_handle_closed_and_not_admitted(self):
        n,_=self.native(collision=True)
        with self.assertRaises(PermissionError):Job(n,'Global\\Q1-test-collision',kill_on_close=True)
        n.close.assert_called_once_with(501);n.k.SetInformationJobObject.assert_not_called()
    def test_last_error_roundtrip_and_non_windows_refusal(self):
        set_last_error(0)
        self.assertEqual(get_last_error(), 0)
        set_last_error(183)
        self.assertEqual(get_last_error(), 183)
        if os.name != 'nt':
            with self.assertRaises(PermissionError):
                Native()

if __name__=='__main__':unittest.main()
