"""Manual offline preflight of exact Phase 13 source without mounting it in the master app."""
import argparse,hashlib,io,json,shutil,subprocess,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='ca6226ec82087ab9c96b98dc0786ebcf66547acd'
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--candidate-ref');a=p.parse_args();out=a.output.resolve()
 if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('Fresh evidence path required')
 git=['git','-c','safe.directory=*'];head=subprocess.check_output(git+['rev-parse','HEAD'],cwd=ROOT,text=True).strip()
 source=subprocess.check_output(git+['rev-parse',a.candidate_ref or SOURCE],cwd=ROOT,text=True).strip()
 files=['mycyberai/model_training','tests/test_model_training_eval.py']
 archive=subprocess.check_output(git+['archive','--format=zip',source,*files],cwd=ROOT)
 with tempfile.TemporaryDirectory(prefix='master-phase13-preflight-') as folder:
  temp=Path(folder).resolve();assert temp.is_relative_to(Path(tempfile.gettempdir()).resolve()) and temp.name.startswith('master-phase13-preflight-')
  for name in ['mycyberai','kali_desktop','kali_browser','kali_agent','lab_runner','deployment','research_samples','tests','tools','static','scripts','docs']:
   if (ROOT/name).exists():shutil.copytree(ROOT/name,temp/name,ignore=shutil.ignore_patterns('__pycache__','final-integration'))
  for f in ROOT.iterdir():
   if f.is_file() and f.name!='.env' and f.suffix not in ['.db','.sqlite','.sqlite3']:shutil.copyfile(f,temp/f.name)
  with zipfile.ZipFile(io.BytesIO(archive)) as z:
   for entry in z.infolist():
    target=(temp/entry.filename).resolve()
    if not target.is_relative_to(temp):raise ValueError('Unsafe archive path')
   z.extractall(temp)
  shutil.copyfile(ROOT/'docs/master-integration/stage2/test_phase13_preflight.py',temp/'tests/test_phase13_preflight.py')
  result=temp/'docs/final-integration/preflight.json';result.parent.mkdir(parents=True,exist_ok=True)
  run=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',str(result),'test_model_training_eval','test_phase13_preflight'],cwd=temp,capture_output=True,text=True,encoding='utf-8',timeout=360)
  data=json.loads(result.read_text(encoding='utf-8')) if result.exists() else {'counts':None,'returncode':run.returncode,'log':run.stdout+'\n'+run.stderr}
  data.update(source_commit=source,master_runtime=head,source_archive_sha256=hashlib.sha256(archive).hexdigest(),scope='Standalone source adapter in disposable copy; not integrated into active master app',actual_inference=False)
  out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2),encoding='utf-8');print(json.dumps({k:data.get(k) for k in ['source_commit','master_runtime','counts','returncode','details','actual_inference']}));return run.returncode
if __name__=='__main__':raise SystemExit(main())
