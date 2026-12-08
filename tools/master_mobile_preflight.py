"""Manual offline preflight of Phase 14 plus the exact later Phase 15 pairing hardening."""
import argparse,hashlib,io,json,shutil,subprocess,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='9c50662494e3850531dbb5baaddf1816fb24838f'
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--candidate-ref');a=p.parse_args();out=a.output.resolve()
 if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('Fresh evidence path required')
 git=['git','-c','safe.directory=*'];head=subprocess.check_output(git+['rev-parse','HEAD'],cwd=ROOT,text=True).strip()
 source=subprocess.check_output(git+['rev-parse',a.candidate_ref or SOURCE],cwd=ROOT,text=True).strip()
 files=['mycyberai/mobile_companion','tests/test_mobile_companion.py']
 archive=subprocess.check_output(git+['archive','--format=zip',source,*files],cwd=ROOT)
 with tempfile.TemporaryDirectory(prefix='master-mobile-preflight-') as folder:
  temp=Path(folder).resolve();assert temp.is_relative_to(Path(tempfile.gettempdir()).resolve()) and temp.name.startswith('master-mobile-preflight-')
  for name in ['mycyberai','kali_desktop','kali_browser','kali_agent','lab_runner','deployment','research_samples','tests','tools','static','scripts','docs']:
   if (ROOT/name).exists():shutil.copytree(ROOT/name,temp/name,ignore=shutil.ignore_patterns('__pycache__','final-integration'))
  for f in ROOT.iterdir():
   if f.is_file() and f.name!='.env' and f.suffix not in ['.db','.sqlite','.sqlite3']:shutil.copyfile(f,temp/f.name)
  with zipfile.ZipFile(io.BytesIO(archive)) as z:
   for entry in z.infolist():
    target=(temp/entry.filename).resolve()
    if not target.is_relative_to(temp):raise ValueError('Unsafe archive path')
   z.extractall(temp)
  shutil.copyfile(ROOT/'docs/master-integration/phase14-preflight/test_mobile_security_preflight.py',temp/'tests/test_mobile_security_preflight.py')
  result=temp/'docs/final-integration/preflight.json';result.parent.mkdir(parents=True,exist_ok=True)
  run=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',str(result),'test_mobile_companion','test_mobile_security_preflight'],cwd=temp,capture_output=True,text=True,encoding='utf-8',timeout=360)
  data=json.loads(result.read_text(encoding='utf-8')) if result.exists() else {'counts':None,'returncode':run.returncode,'log':run.stdout+'\n'+run.stderr}
  data.update(source_commit=source,master_runtime=head,source_archive_sha256=hashlib.sha256(archive).hexdigest(),scope='Phase 14 backend from Phase 15-hardened tree; in-memory mock pairing only; mobile adapter not mounted in master',actual_inference=False)
  out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2),encoding='utf-8');print(json.dumps({k:data.get(k) for k in ['source_commit','master_runtime','counts','returncode','details','actual_inference']}));return run.returncode
if __name__=='__main__':raise SystemExit(main())
