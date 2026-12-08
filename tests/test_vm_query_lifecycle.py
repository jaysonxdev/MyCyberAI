import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from mycyberai.tutor.vm_query_lifecycle import run

class Backend:
    evidence_kind='OFFLINE_DOUBLE_ONLY'
    def __init__(self,mode='ok'):self.mode=mode;self.now=0;self.reads={};self.calls=[]
    def launch(self):self.calls.append('launch');return 7
    def read(self,p,s):
        n=self.reads.get(s,0);self.reads[s]=n+1
        if self.mode=='reader' and s=='stdout':raise OSError()
        if self.mode=='hang':return None
        if self.mode=='partial' and s=='stdout':return b'{' if n==0 else None
        if self.mode=='overflow' and s=='stdout':return b'x'*50
        return (b'{}' if s=='stdout' else b'') if n==0 else b''
    def poll(self,p):
        if self.mode=='poll':raise OSError()
        return None if self.mode in ('hang','kill','wait','partial') else (9 if self.mode=='crash' else 0)
    def pause(self,n):self.now+=n
    def terminate_owned(self,p):
        self.calls.append('terminate')
        if self.mode=='kill':raise OSError()
        return True
    def wait_owned(self,p,t):self.calls.append('wait');return self.mode!='wait'
    def close_stream(self,p,s):
        self.calls.append('close_'+s)
        if self.mode=='pipe' and s=='stdout':raise OSError()
        return True
    def dispose_process(self,p):
        self.calls.append('dispose')
        if self.mode=='dispose':raise OSError()
        if self.mode=='cleanup_late':self.now+=3
        return True

class Lifecycle(unittest.TestCase):
    def test_success(self):
        with tempfile.TemporaryDirectory() as d:
            b=Backend();out,err,r=run(b,Path(d)/'receipt',lambda:b.now)
            self.assertTrue(r['passed']);self.assertEqual(out,b'{}');self.assertTrue(r['receipt_verified'])
    def test_faults_do_not_skip_cleanup(self):
        for mode in ('reader','hang','partial','overflow','crash','kill','wait','pipe','dispose','cleanup_late','poll'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                b=Backend(mode);_,_,r=run(b,Path(d)/'receipt',lambda:b.now,limit=32)
                self.assertFalse(r['passed']);self.assertIn('wait',b.calls);self.assertIn('dispose',b.calls)
                self.assertIn('close_stdout',b.calls);self.assertIn('close_stderr',b.calls)
                if mode=='reader':self.assertTrue(r['streams']['stdout']['read_error']);self.assertFalse(r['streams']['stdout']['eof'])
    def test_missing_or_existing_receipt_never_passes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'receipt';p.write_text('PRESERVED');b=Backend();_,_,r=run(b,p,lambda:b.now)
            self.assertFalse(r['passed']);self.assertFalse(r['receipt_verified']);self.assertEqual(p.read_text(),'PRESERVED')
    def test_native_backend_denied_before_launch(self):
        b=Backend();b.evidence_kind='ACTUAL_WINDOWS_HOST_COMPONENT'
        with self.assertRaises(PermissionError):run(b,'unused',lambda:0)
        self.assertEqual(b.calls,[])
    def test_missing_final_receipt_fails_after_cleanup(self):
        from mycyberai.tutor import vm_query_lifecycle as module
        original=module.receipt
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'receipt';b=Backend()
            def write(path,record):
                if str(path).endswith('.intent'):return original(path,record)
                raise OSError('Injected disk failure')
            with patch.object(module,'receipt',side_effect=write):_,_,r=run(b,p,lambda:b.now)
            self.assertFalse(p.exists());self.assertFalse(r['passed']);self.assertFalse(r['receipt_verified'])
            self.assertIn('dispose',b.calls)
    @unittest.skipUnless((Path(__file__).resolve().parents[1] / 'artifacts/standalone-serial-link-probe/vm-binding-diagnostic-v2/revision-3/collector.py').is_file(),
                         'Historical revision-3 collector excluded from checkout')
    def test_revision_integration_never_accepts_reader_error(self):
        import importlib.util
        p=Path(__file__).resolve().parents[1]/'artifacts/standalone-serial-link-probe/vm-binding-diagnostic-v2/revision-3/collector.py'
        s=importlib.util.spec_from_file_location('collector_r3',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
        with tempfile.TemporaryDirectory() as d:
            b=Backend('reader');status,command,details=m.offline_query(b,Path(d)/'receipt',lambda:b.now)
            self.assertEqual(status,'OWNED_QUERY_LIFECYCLE_UNVERIFIED');self.assertIsNone(command)
            self.assertFalse(details['lifecycle']['passed'])
        with self.assertRaises(PermissionError):m.bounded_query(13836)
    def test_receipt_fsync_failure_and_readback_failure_do_not_self_verify(self):
        import json
        from mycyberai.tutor import vm_query_lifecycle as module
        original=module.receipt
        for failure in ('fsync','readback'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as d:
                p=Path(d)/'receipt';b=Backend()
                def write(path,record):
                    if str(path).endswith('.intent'):return original(path,record)
                    if failure=='fsync':
                        with patch.object(module.os,'fsync',side_effect=OSError()):return original(path,record)
                    with patch.object(Path,'read_text',side_effect=OSError()):return original(path,record)
                with patch.object(module,'receipt',side_effect=write):_,_,r=run(b,p,lambda:b.now)
                self.assertFalse(r['passed']);self.assertFalse(r['receipt_verified']);self.assertIn('dispose',b.calls)
                stored=json.loads(p.read_text());self.assertNotIn('receipt_verified',stored)
                self.assertEqual(stored['receipt_verification'],'REQUIRES_CALLER_READBACK')
