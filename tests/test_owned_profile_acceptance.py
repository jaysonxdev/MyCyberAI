import json
import tempfile
import unittest
from pathlib import Path
from mycyberai.tutor.owned_profile_acceptance import run_case

RUN='274bc94b-7a6a-437c-b88b-92e5c7a4c080'
class Fake:
    evidence_kind='OFFLINE_DOUBLE_ONLY'
    def __init__(self, fail=None):self.fail=fail;self.loaded=False;self.calls=[];self.now=0
    def identity(self):return 99 if self.fail=='owner' and self.loaded else 42
    def precheck(self):
        if self.fail=='precheck':raise PermissionError()
    def acquire_token(self,mask):assert mask==14;return 7
    def load(self,t):
        if self.fail=='load':raise OSError()
        self.loaded=True;return 8
    def unload(self,t,h):
        self.calls.append('unload');assert (t,h)==(7,8)
        if self.fail=='unload':raise OSError()
        if self.fail=='slow':self.now+=9
        self.loaded=False;return True
    def absent(self):return not self.loaded and self.fail!='absence'
    def close(self,t):
        self.calls.append('close')
        if self.fail=='close':raise OSError()
        return True
    def wait(self,n):self.now+=n

class Cases(unittest.TestCase):
    def test_four_paths(self):
        for mode in ('normal','failure','cancel','expiry'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory() as d:
                a=Fake();r=run_case(a,Path(d)/'new',RUN,mode,clock=lambda:a.now)
                self.assertTrue(r['passed']);self.assertEqual(a.calls,['unload','close'])
                self.assertEqual(json.loads((Path(d)/'new/FINAL.json').read_text()),r)
    def test_faults_and_owner_loss_fail_closed(self):
        for fault in ('precheck','load','owner','unload','slow','absence','close'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                a=Fake(fault);r=run_case(a,Path(d)/'new',RUN,'normal',clock=lambda:a.now)
                self.assertFalse(r['passed'])
                if fault not in ('precheck',):self.assertIn('close',a.calls)
                if fault=='owner':self.assertNotIn('unload',a.calls)
    def test_consumed_directory_not_reused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileExistsError):run_case(Fake(),d,RUN,'normal')
