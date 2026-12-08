"""Run explicit unittest modules under the project strict guard in a disposable source copy."""
import argparse,json,os,re,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('modules',nargs='+');a=p.parse_args()
 out=a.output.resolve()
 if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('New evidence file required')
 if any(not re.fullmatch(r'test_[a-z0-9_]+',m) for m in a.modules):raise ValueError('Explicit unittest module names required')
 with tempfile.TemporaryDirectory(prefix='final-strict-') as d:
  dest=Path(d)/'app';dest.mkdir()
  for folder in ('mycyberai','kali_desktop','kali_browser','kali_agent','lab_runner','deployment','research_samples','tests','tools','static','scripts','docs'):
   if (ROOT/folder).exists():shutil.copytree(ROOT/folder,dest/folder,ignore=shutil.ignore_patterns('__pycache__','final-integration'))
  for f in ROOT.iterdir():
   if f.is_file() and f.name!='.env' and f.suffix not in ('.sqlite','.sqlite3','.db'):shutil.copyfile(f,dest/f.name)
  (dest/'data').mkdir(exist_ok=True)
  # Collect names/reasons without changing the strict guard or test expectations.
  bootstrap="""import json,runpy,sys,unittest
original=unittest.TextTestRunner.run
def record(self,suite):
 result=original(self,suite)
 print('TEST_DETAILS '+json.dumps(dict(skipped=[dict(test=str(t),reason=r) for t,r in result.skipped],failures=[str(t) for t,_ in result.failures],errors=[str(t) for t,_ in result.errors])))
 return result
unittest.TextTestRunner.run=record
sys.argv=['tools/offline_guard/run_offline_strict.py',*sys.argv[1:]]
runpy.run_path(sys.argv[0],run_name='__main__')
"""
  command=[sys.executable,'-X','utf8','-B','-c',bootstrap,*a.modules]
  r=subprocess.run(command,cwd=dest,env={**os.environ,'PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1','PYTHONPATH':str(dest/'tools/offline_guard'),'QT_QPA_PLATFORM':'offscreen','STRICT_EXTRA_BLOCK_PORTS':'8000,8765,8767,9227'},capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=360)
  counts=re.search(r'SUMMARY run=(\d+) failures=(\d+) errors=(\d+) skipped=(\d+) blocked_network_attempts=(\d+)',r.stdout)
  detail=next((json.loads(line.removeprefix('TEST_DETAILS ')) for line in r.stdout.splitlines() if line.startswith('TEST_DETAILS ')),{})
  result=dict(command=command,modules=a.modules,returncode=r.returncode,counts=list(map(int,counts.groups())) if counts else None,details=detail,log=r.stdout+'\n'+r.stderr,actual_inference=False)
  out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2),encoding='utf-8')
  print(json.dumps({k:v for k,v in result.items() if k!='log'}));return r.returncode
if __name__=='__main__':raise SystemExit(main())
