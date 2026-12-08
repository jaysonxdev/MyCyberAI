"""Replay eight independent acceptance checks against an archived Phase 9 source commit."""
import argparse,json,shutil,subprocess,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='8d4647f73c0e1f6f469a4ece4b84c22dba04f308'
CASES=['test_keyword_list_is_not_proof_of_reasoning','test_out_of_order_steps_cannot_complete_investigation','test_partial_report_cannot_award_distinction','test_report_is_explicitly_simulated','test_report_requires_findings_before_claiming_confirmation','test_restart_clears_persisted_evidence_findings_and_report','test_scenario_change_does_not_inherit_old_evidence','test_uninspected_citations_cannot_pass']
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
 if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('New evidence path required')
 with tempfile.TemporaryDirectory(prefix='phase9-original-') as d:
  temp=Path(d);archive=temp/'source.tar';app=temp/'app';app.mkdir()
  subprocess.run(['git','-c','safe.directory=*','archive','--format=tar','-o',str(archive),SOURCE],cwd=ROOT,check=True)
  with tarfile.open(archive) as t:t.extractall(app,filter='data')
  # Add only independent test code and the existing strict runner to the disposable archive.
  for name in ['tools/final_strict.py','tests/test_investigation_integration.py','tests/test_final_teaching.py']:
   target=app/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,target)
  wrapper="""import tempfile,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from test_investigation_integration import InvestigationIntegrationTests
from mycyberai.investigation.adapter import create_standalone_investigation_app
from mycyberai.investigation.scenarios import get_all_scenarios
def setup(self):
 self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'app.sqlite')
 self.c=TestClient(create_standalone_investigation_app(self.db));self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None);self.scenario=get_all_scenarios()[0]
InvestigationIntegrationTests.setUp=setup
def load_tests(loader,tests,pattern):
 return unittest.TestSuite(InvestigationIntegrationTests(name) for name in CASES)
""".replace('for name in CASES','for name in '+repr(CASES))
  (app/'tests/test_phase9_source_reproduction.py').write_text(wrapper,encoding='utf-8')
  local='docs/final-integration/source-reproduction.json'
  r=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',local,'test_phase9_source_reproduction'],cwd=app,capture_output=True,text=True,encoding='utf-8',timeout=420)
  result=app/local
  if not result.exists():raise RuntimeError(r.stdout+r.stderr)
  data=json.loads(result.read_text(encoding='utf-8'));data['source_commit']=SOURCE;data['mode']='Original standalone adapter; identical independent assertions; disposable archive only'
  out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2),encoding='utf-8')
  print(json.dumps({k:data[k] for k in ['source_commit','counts','details','actual_inference']}));return r.returncode
if __name__=='__main__':raise SystemExit(main())
