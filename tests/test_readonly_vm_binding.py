import copy
import importlib.util
from pathlib import Path
import unittest

p=Path(__file__).resolve().parents[1]/'artifacts/standalone-serial-link-probe/native-acceptance-v2/ReadVmBinding.py'
if p.is_file():
    s=importlib.util.spec_from_file_location('binding_review',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
else:
    m = None
class Backend:
    def __init__(self):
        expected = m.EXPECTED if m else {}
        argv = [m.IMAGE, m.VMX] if m else []
        self.observed={**expected,'alive':True,'argv':argv};self.closed=False;self.denied=False;self.calls=0
    def open(self,p):return 7
    def identity(self,h):return {k:self.observed[k] for k in ('pid','start_filetime','image','alive')}
    def observe(self,h):
        self.calls+=1
        if self.denied:raise PermissionError('CIM denied')
        return self.observed
    def close(self,h):self.closed=True;return True
class Binding(unittest.TestCase):
    def setUp(self):
        if m is None:
            raise unittest.SkipTest('Historical VM binding script excluded from checkout: ReadVmBinding.py')
    def test_success(self):
        b=Backend();self.assertTrue(m.collect(b)['live_command_line_verified']);self.assertTrue(b.closed)
    def test_stale_pid_rejected_before_query(self):
        b=Backend();b.observed['start_filetime']+=1
        with self.assertRaises(PermissionError):m.collect(b)
        self.assertEqual(b.calls,0);self.assertTrue(b.closed)
    def test_denied_missing_and_ambiguous_command_line(self):
        for mode in ('denied','missing','ambiguous','wrong'):
            b=Backend()
            if mode=='denied':b.denied=True
            elif mode=='missing':b.observed.pop('argv')
            elif mode=='ambiguous':b.observed['argv'].append(m.VMX)
            else:b.observed['argv']=[m.IMAGE,'C:\\other.vmx']
            with self.subTest(mode=mode),self.assertRaises(PermissionError):m.collect(b)
            self.assertTrue(b.closed)
    def test_close_failure_rejected(self):
        b=Backend();b.close=lambda h:False
        with self.assertRaises(PermissionError):m.collect(b)
