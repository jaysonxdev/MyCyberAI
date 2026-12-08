"""Versioned pipeline coverage using explicit public references; old tests stay intact."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
import test_gate_c_c0 as original
from tools.qwen_eval import runner
from tools.qwen_eval.models import EvalCase

ROOT=Path(__file__).resolve().parents[1]


class GraderPipeline(unittest.TestCase):
    def setUp(self):
        self.fixture=original.C0Controls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_signed_approved_cli_still_works_with_an_explicit_closed_reference(self):
        f=self.fixture;config=f.provision_files();bundle=f.folder/'approval.json'
        bundle.write_text(json.dumps({'protocol_version':2,'records':{'C0':f.record}}))
        response=original.Response().body['response']
        criteria={'factual_reference':{'kind':'exact_text','expected':response,'source':'Synthetic transport fixture'}}
        case=EvalCase('C0','C0',f.case.prompt,criteria)
        args=['runner','--client','ollama','--allow-live-inference','--authority-config',str(config),'--approval-file',str(bundle),'--output-dir',str(f.folder/'approved')]
        with patch.object(sys,'argv',args),patch.object(runner,'get_all_suites',return_value=[('C0','synthetic',[case],1.0)]),patch('urllib.request.build_opener') as transport,contextlib.redirect_stdout(io.StringIO()):
            transport.return_value.open.return_value=original.Response()
            runner.main()
        transport.return_value.open.assert_called_once()
        manifest=json.loads(next((f.folder/'approved').glob('*_manifest.json')).read_text())
        row=manifest['suites']['C0']['results'][0]
        self.assertEqual(row['status'],'PASS')
        self.assertTrue(row['metadata']['approval_verified'])
        self.assertEqual(row['grading_audit']['dimensions']['factual']['status'],'PASS')

    def test_stdlib_authenticated_cli_with_reference_and_no_network(self):
        f=self.fixture;config=f.provision_files();bundle=f.folder/'stdlib.json'
        bundle.write_text(json.dumps({'protocol_version':2,'records':{'C0':f.record}}))
        code="""import sys,json,socket,contextlib,io
from unittest.mock import patch
sys.path.insert(0,sys.argv[1])
def deny(*a,**k):raise AssertionError('NETWORK_DENIED')
socket.socket.connect=deny;socket.create_connection=deny;socket.getaddrinfo=deny
from tools.qwen_eval import runner
from tools.qwen_eval.models import EvalCase
class Reply:
 def __enter__(self):return self
 def __exit__(self,*a):pass
 def read(self):return json.dumps({'response':'Synthetic closed reference','model':'qwen2.5:7b','done':True}).encode()
config,bundle,out=sys.argv[2:5]
sys.argv=['runner','--client','ollama','--allow-live-inference','--authority-config',config,'--approval-file',bundle,'--output-dir',out]
criteria={'factual_reference':{'kind':'exact_text','expected':'Synthetic closed reference','source':'Public synthetic fixture'}}
with patch.object(runner,'get_all_suites',return_value=[('C0','synthetic',[EvalCase('C0','C0','Synthetic offline question',criteria)],1.0)]),patch('urllib.request.build_opener') as transport,contextlib.redirect_stdout(io.StringIO()):
 transport.return_value.open.return_value=Reply()
 runner.main()
 transport.return_value.open.assert_called_once()
assert not any('site-packages' in p for p in sys.path)
print('STDLIB_SYNTHETIC_REFERENCE_PASS')
"""
        r=subprocess.run([sys.executable,'-I','-S','-B','-c',code,str(ROOT),str(config),str(bundle),str(f.folder/'stdlib')],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('STDLIB_SYNTHETIC_REFERENCE_PASS',r.stdout)

    def test_recorded_cli_arguments_work_without_implicit_factual_passes(self):
        f=self.fixture;data=f.folder/'responses.json';data.write_text(json.dumps({'C0':'DNS'}))
        descriptor=f.folder/'manifest.json';descriptor.write_text(json.dumps({'label':'SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT'}))
        case=EvalCase('C0','C0','Closed public protocol-name task',{'factual_reference':{'kind':'exact_text','expected':'DNS','source':'Public fixture'}})
        args=['runner','--client','recorded','--fixtures-cases',str(data),'--fixtures-manifest',str(descriptor),'--output-dir',str(f.folder/'recorded')]
        with patch.object(sys,'argv',args),patch.object(runner,'get_all_suites',return_value=[('C0','synthetic',[case],1.0)]),contextlib.redirect_stdout(io.StringIO()):runner.main()
        manifest=json.loads(next((f.folder/'recorded').glob('*_manifest.json')).read_text())
        self.assertEqual(manifest['evidence_classification'],'SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT')
        self.assertTrue(manifest['overall_passed'])
        self.assertEqual(manifest['grader_validation'],'PRIVATE_HELD_OUT_RETEST_PENDING')

    def test_versioned_instrument_hashes_do_not_rewrite_the_old_manifest(self):
        manifest=json.loads((ROOT/'docs/c0-grader/INSTRUMENT.v2.json').read_text())
        for name,digest in manifest['sha256'].items():self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(),digest,name)
        original_file=ROOT/'docs/gate-c-c0/C1_CASE_MANIFEST.json'
        self.assertEqual(hashlib.sha256(original_file.read_bytes()).hexdigest(),manifest['supersedes_original_manifest_sha256'])
        self.assertFalse(manifest['private_v3_validated'])


if __name__=='__main__':unittest.main()
