"""Replay six independent security checks against an archived Phase 9 source commit."""
import argparse,json,shutil,subprocess,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='bf2eb32478312a47e7e53b7dd524c95ea82f48af'
CASES=['test_audit_actor_tampering_is_detected', 'test_canonical_path_scope_rejects_traversal', 'test_command_preview_cannot_change_after_approval', 'test_preapproved_actions_cannot_bypass_execution_quota', 'test_scope_rejects_unapproved_ports', 'test_stale_proposal_read_cannot_replay_consumed_approval']
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
 if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('New evidence path required')
 with tempfile.TemporaryDirectory(prefix='phase10-original-') as d:
  temp=Path(d);archive=temp/'source.tar';app=temp/'app';app.mkdir()
  subprocess.run(['git','-c','safe.directory=*','archive','--format=tar','-o',str(archive),SOURCE],cwd=ROOT,check=True)
  with tarfile.open(archive) as t:t.extractall(app,filter='data')
  # Add only independent test code and the existing strict runner to the disposable archive.
  for name in ['tools/final_strict.py','tests/test_phase10_integration.py','tests/test_academy_integration.py','tests/test_final_teaching.py']:
   target=app/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,target)
  wrapper="""import tempfile,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from test_phase10_integration import Phase10IntegrationTests
from mycyberai.supervised_lab.adapter import create_standalone_supervised_app
def setup(self):
 self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'app.sqlite')
 self.app=create_standalone_supervised_app(self.db);self.c=TestClient(self.app);self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None)
Phase10IntegrationTests.setUp=setup
def load_tests(loader,tests,pattern):
 return unittest.TestSuite(Phase10IntegrationTests(name) for name in CASES)
""".replace('for name in CASES','for name in '+repr(CASES))
  (app/'tests/test_phase10_source_reproduction.py').write_text(wrapper,encoding='utf-8')
  local='docs/final-integration/source-reproduction.json'
  r=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',local,'test_phase10_source_reproduction'],cwd=app,capture_output=True,text=True,encoding='utf-8',timeout=420)
  result=app/local
  if not result.exists():raise RuntimeError(r.stdout+r.stderr)
  data=json.loads(result.read_text(encoding='utf-8'));data['source_commit']=SOURCE;data['mode']='Original standalone adapter; identical independent assertions; disposable archive only'
  out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2),encoding='utf-8')
  print(json.dumps({k:data[k] for k in ['source_commit','counts','details','actual_inference']}));return r.returncode
if __name__=='__main__':raise SystemExit(main())
