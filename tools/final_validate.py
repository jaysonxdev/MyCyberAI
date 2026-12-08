"""Offline validation using an immutable temporary copy of independent QA 15895a0.
The real QA repository and other application worktrees are never written.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT=Path(__file__).resolve().parents[1]
QA=Path(r'C:\Users\Jayson\Desktop\MyCyberAI-independent-qa')
QA_COMMIT='15895a0a1d1bab90d0ca8c5eef75691be02a8699'
BASE='e7e7efce6366fdb85d52cce18f8ee05f97dae86c'
PYTHON=Path(r'C:\Users\Jayson\Desktop\cybersecurity_AI\.venv\Scripts\python.exe')


def git(repo,*args):return subprocess.check_output(['git','--no-optional-locks','-c','safe.directory=*','-C',str(repo),*args],stderr=subprocess.PIPE)


def main():
    p=argparse.ArgumentParser();p.add_argument('--baseline',action='store_true');p.add_argument('--pinned',action='store_true',help='Evaluate exact current HEAD instead of a development overlay');p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve()
    if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('NEW Round 3 evidence directory required')
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix='research-round3-validation-') as temp:
        temp=Path(temp);qa=temp/'qa';qa.mkdir()
        subprocess.run(['git','clone','--shared','--no-checkout',str(QA),str(qa)],check=True,capture_output=True)
        subprocess.run(['git','-C',str(qa),'config','core.autocrlf','false'],check=True,capture_output=True)
        subprocess.run(['git','-c','safe.directory=*','-C',str(qa),'checkout','--detach',QA_COMMIT],check=True,capture_output=True)
        if a.baseline and a.pinned:raise ValueError('Choose baseline or pinned, not both')
        app=ROOT;commit=BASE if a.baseline else git(ROOT,'rev-parse','HEAD').decode().strip()
        if a.pinned:
            changed=git(ROOT,'status','--porcelain','--','mycyberai','kali_desktop','static','tests').decode().strip()
            if changed:raise ValueError('Pinned evaluation requires clean runtime/test files: '+changed)
        if not a.baseline and not a.pinned:
            app=temp/'app'
            subprocess.run(['git','clone','--shared','--no-checkout',str(ROOT),str(app)],check=True,capture_output=True)
            subprocess.run(['git','-C',str(app),'config','core.autocrlf','false'],check=True,capture_output=True)
            subprocess.run(['git','-c','safe.directory=*','-C',str(app),'checkout','--detach',BASE],check=True,capture_output=True)
            # Overlay only development runtime/test/tool files. Reports never become input fixtures.
            paths=git(ROOT,'ls-files','--cached','--others','--exclude-standard','-z').decode().split('\0')
            for name in paths:
                if not name or name.startswith(('docs/','.git/')):continue
                path=ROOT/name;destination=app/name
                if path.is_file():destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,destination)
                elif destination.is_file():destination.unlink()
            subprocess.run(['git','-C',str(app),'add','.'],check=True,capture_output=True)
            subprocess.run(['git','-C',str(app),'-c','user.name=Offline Validation','-c','user.email=offline@example.invalid','commit','--allow-empty','-m','Temporary source snapshot for offline QA'],check=True,capture_output=True)
            commit=git(app,'rev-parse','HEAD').decode().strip()
            subprocess.run(['git','-C',str(app),'branch','recovery/research-recovery-round2',BASE],check=True,capture_output=True)
        env={**os.environ,'PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1','PYTHONPATH':str(qa)}
        command=[str(PYTHON),'-B','-m','qa_lab','evaluate','--repo',str(app),'--ref',commit,'--python',str(PYTHON),'--previous',str(qa/'qa/lab-validation/research-round2-67b30cc/results.json'),'--output',str(qa/'qa/lab-validation/round3-run')]
        r=subprocess.run(command,cwd=qa,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=300)
        (out/'laboratory-process.log').write_text(r.stdout+'\n'+r.stderr,encoding='utf-8')
        if r.returncode not in (0,1):raise RuntimeError(r.stderr)
        shutil.copytree(qa/'qa/lab-validation/round3-run',out/'laboratory')
        code="import importlib.util,sys;from pathlib import Path;p=Path(sys.argv[1]);s=importlib.util.spec_from_file_location('audit',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);m.APP=Path(sys.argv[2]);m.OLD=sys.argv[3];m.NEW=sys.argv[4];sys.argv=[str(p),'--output',sys.argv[5]];m.main()"
        command=[str(PYTHON),'-B','-c',code,str(qa/'qa/research-round2/run.py'),str(app),BASE,commit,str(qa/'qa/lab-validation/round3-paired')]
        r=subprocess.run(command,cwd=qa,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=600)
        (out/'paired-process.log').write_text(r.stdout+'\n'+r.stderr,encoding='utf-8')
        shutil.copytree(qa/'qa/lab-validation/round3-paired',out/'paired')
        paired_status=r.returncode
        (out/'paired-status.json').write_text(json.dumps(dict(returncode=paired_status,note='Nonzero retained as a failure; original coordinator assertions unchanged.')),encoding='utf-8')
        runtime={str(p.relative_to(app)).replace('\\','/'):hashlib.sha256(p.read_bytes()).hexdigest() for folder in ('mycyberai','kali_desktop','tests','static') for p in (app/folder).rglob('*') if p.is_file() and '__pycache__' not in str(p)}
        (out/'source.json').write_text(json.dumps(dict(starting_commit=BASE,test_snapshot_commit=commit,qa_commit=QA_COMMIT,baseline=a.baseline,pinned=a.pinned,runtime=runtime,actual_inference=False),indent=2),encoding='utf-8')
    print('Saved offline evidence: '+str(out))

if __name__=='__main__':main()

