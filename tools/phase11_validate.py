"""Manual Phase 11 offline matrix runner. Existing baseline modules/expectations are unchanged."""
import argparse,json,shutil,subprocess,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='f324e4a6efe3cb451fcc65096dd82b72fdfd32bf'
def save(path,data):
 if path.exists():raise FileExistsError(path)
 path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(data,indent=2),encoding='utf-8')
def main():
 p=argparse.ArgumentParser();p.add_argument('stage',choices=['python','source']);p.add_argument('--prefix',required=True);a=p.parse_args()
 if not a.prefix.replace('-','').isalnum():raise ValueError('Simple new evidence prefix required')
 evidence=ROOT/'docs/final-integration';out=evidence/a.prefix
 if a.stage=='python':
  codes=[]
  for group in ['python','additional','security']:
   old=json.loads((evidence/('phase10-repair-final-'+group+'.json')).read_text(encoding='utf-8'));modules=old['modules'][:]
   if group=='python':modules+=['test_android_academy','test_phase11_integration','test_phase11_axml','test_android_analyzer','test_phase11_android_repair']
   r=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',str(out)+'-'+group+'.json',*modules],cwd=ROOT);codes.append(r.returncode)
  return max(codes)
 with tempfile.TemporaryDirectory(prefix='phase11-feature-') as d:
  temp=Path(d);app=temp/'app';app.mkdir();archive=temp/'source.tar';subprocess.run(['git','-c','safe.directory=*','archive','--format=tar','-o',str(archive),SOURCE],cwd=ROOT,check=True)
  with tarfile.open(archive) as t:t.extractall(app,filter='data')
  # Only independent test code/guard is copied into the archived source, never application changes.
  for n in ['tools/final_strict.py','tests/test_phase11_integration.py','tests/test_phase11_axml.py','tests/test_academy_integration.py','tests/test_final_teaching.py']:
   target=app/n;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/n,target)
  (app/'tests/test_phase11_source.py').write_text('from test_phase11_integration import AndroidArchiveContracts,AndroidTeachingContracts,AndroidGradingContracts\nfrom test_phase11_axml import AndroidBinaryFormatContracts',encoding='utf-8')
  local='docs/final-integration/original.json';r=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',local,'test_phase11_source'],cwd=app,capture_output=True,text=True,encoding='utf-8',timeout=420)
  result=app/local
  if not result.exists():raise RuntimeError(r.stdout+r.stderr)
  data=json.loads(result.read_text(encoding='utf-8'));data['source_commit']=SOURCE;data['mode']='Unmodified archived Android source; standalone parser, tutor, grading checks';save(Path(str(out)+'-source.json'),data);print(data['counts']);return r.returncode
if __name__=='__main__':raise SystemExit(main())
