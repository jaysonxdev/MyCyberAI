"""Replay independent Phase 12 defects against the unmodified feature archive."""
import argparse,json,shutil,subprocess,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='aab66867dff500de0ce050fa4317ecbb5fc5b8f3'
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
 if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('New evidence path required')
 with tempfile.TemporaryDirectory(prefix='phase12-source-') as d:
  temp=Path(d);app=temp/'app';app.mkdir();archive=temp/'source.tar';subprocess.run(['git','-c','safe.directory=*','archive','--format=tar','-o',str(archive),SOURCE],cwd=ROOT,check=True)
  with tarfile.open(archive) as t:t.extractall(app,filter='data')
  for n in ['tools/final_strict.py','tests/test_phase12_integration.py','tests/test_academy_integration.py','tests/test_final_teaching.py']:
   target=app/n;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/n,target)
  wrapper="""import tempfile,unittest
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_phase12_integration import Phase12EvidenceTests,Phase12LifecycleTests,Phase12AppTests
from mycyberai.research_orchestrator import routes
from mycyberai.research_orchestrator.adapter import attach_research_to_app
from mycyberai.research_orchestrator.queue import ResearchJobQueue
from mycyberai.research_orchestrator.orchestrator import ResearchOrchestrator

def setup(self):
 self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'queue.sqlite')
 routes.orchestrator=ResearchOrchestrator(ResearchJobQueue(self.db))
 self.app=FastAPI();attach_research_to_app(self.app);self.c=TestClient(self.app);self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None)
Phase12AppTests.setUp=setup

def load_tests(loader,tests,pattern):
 suite=unittest.TestSuite();suite.addTests(loader.loadTestsFromTestCase(Phase12EvidenceTests));suite.addTests(loader.loadTestsFromTestCase(Phase12LifecycleTests))
 cases=['test_blank_reviewer_cannot_approve','test_invalid_source_budget_rejected','test_missing_job_transitions_are_not_server_errors','test_stale_report_approval_is_rejected','test_summary_does_not_claim_hashes_verify_findings','test_missing_cve_evidence_does_not_confirm_unrelated_answers']
 suite.addTests(Phase12AppTests(n) for n in cases);return suite
"""
  (app/'tests/test_phase12_source.py').write_text(wrapper,encoding='utf-8');local='docs/final-integration/source.json'
  r=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',local,'test_phase12_source'],cwd=app,capture_output=True,text=True,encoding='utf-8',timeout=420)
  result=app/local
  if not result.exists():raise RuntimeError(r.stdout+r.stderr)
  data=json.loads(result.read_text(encoding='utf-8'));data['source_commit']=SOURCE;data['mode']='Unmodified feature archive; source standalone adapter and isolated route-global queue per API fixture; unchanged independent assertions'
  out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2),encoding='utf-8');print(data['counts']);return r.returncode
if __name__=='__main__':raise SystemExit(main())
