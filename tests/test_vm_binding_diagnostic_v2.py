import base64
import importlib.util
import json
from pathlib import Path
import unittest
p=Path(__file__).resolve().parents[1]/'artifacts/standalone-serial-link-probe/vm-binding-diagnostic-v2/collector.py'
if p.is_file():
    s=importlib.util.spec_from_file_location('diag_v2',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
else:
    m = None
def envelope(status='OK',command='test',error=None):
    return json.dumps(dict(version=2,status=status,command_b64=base64.b64encode(command.encode()).decode() if command is not None else None,error_code=error)).encode()
class Backend:
    def __init__(self):self.count=0;self.closed=False;self.changed=False;self.argv=[m.IMAGE,m.VMX] if m else []
    def open(self,p):return 7
    def identity(self,h):
        self.count+=1
        return {**{k:m.EXPECTED[k] for k in ('pid','start_filetime','image')},'alive':not(self.changed and self.count>1)} if m else {}
    def query(self,p):return 'PARSED_NOT_BOUND','secret arguments',{}
    def hashes(self):return {k:m.EXPECTED[k] for k in ('vmx_sha256','image_sha256')} if m else {}
    def split(self,c):return self.argv
    def close(self,h):self.closed=True;return True
class Diagnostic(unittest.TestCase):
    def setUp(self):
        if m is None:
            raise unittest.SkipTest("Historical diagnostic collector excluded from checkout")
    def test_failure_classifications(self):
        cases=[(b'',{},'EMPTY_OUTPUT'),(b'bad',{},'MALFORMED_JSON'),('"x"'.encode('utf-16'),{},'UNEXPECTED_ENCODING'),(envelope(),{'truncated':True},'TRUNCATED_OUTPUT'),(envelope(),{'timed_out':True},'QUERY_TIMEOUT'),(envelope(),{'capture_complete':False},'CAPTURE_INCOMPLETE'),(envelope('ACCESS_DENIED',None,0x80041003),{},'ACCESS_DENIED'),(envelope('MISSING_COMMAND_LINE',None),{},'MISSING_COMMAND_LINE'),(envelope('SERIALIZATION_ERROR',None),{},'SERIALIZATION_ERROR')]
        for raw,kw,expected in cases:
            with self.subTest(expected=expected):self.assertEqual(m.classify(raw,b'',0,**kw)[0],expected)
    def test_success_and_sanitized_diagnostics(self):
        status,command,d=m.classify(envelope(command='secret command'),b'',0)
        self.assertEqual(status,'PARSED_NOT_BOUND');self.assertEqual(command,'secret command')
        self.assertNotIn('secret',json.dumps(d));self.assertEqual(len(d['stdout']['sha256']),64)
    def test_bound_and_handle_closed(self):
        b=Backend();r=m.collect(b);self.assertTrue(r['passed']);self.assertTrue(b.closed)
    def test_changed_ambiguous_missing_and_close_fail(self):
        for mode in ('changed','ambiguous','missing','close'):
            b=Backend()
            if mode=='changed':b.changed=True
            if mode=='ambiguous':b.argv.append(m.VMX)
            if mode=='missing':b.query=lambda p:('MISSING_COMMAND_LINE',None,{})
            if mode=='close':b.close=lambda h:False
            with self.subTest(mode=mode):self.assertFalse(m.collect(b)['passed'])
            if mode!='close':self.assertTrue(b.closed)
    def test_query_exception_still_closes(self):
        b=Backend()
        def denied(p):raise PermissionError()
        b.query=denied;r=m.collect(b);self.assertTrue(b.closed);self.assertFalse(r['passed'])
    def test_exit_during_argument_parse_rejected(self):
        b=Backend()
        def split(c):b.changed=True;return b.argv
        b.split=split;self.assertEqual(m.collect(b)['status'],'PROCESS_IDENTITY_CHANGED');self.assertTrue(b.closed)
    def test_execution_remains_disabled(self):
        with self.assertRaises(PermissionError):m.main()
    def test_query_is_exact_read_only_and_fixed(self):
        q=m.query_script(13836);self.assertIn('ProcessId=13836',q)
        for name in ('Start-Process','Set-ExecutionPolicy','Start-Service','Stop-Service'):self.assertNotIn(name,q)
        with self.assertRaises(ValueError):m.query_script('1; unsafe')
