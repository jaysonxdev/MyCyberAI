"""Guarded application-unit runner; all databases/process defaults are disposable."""
import argparse
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
QA=Path(r'C:\Users\Jayson\Desktop\MyCyberAI-independent-qa')


def main():
    p=argparse.ArgumentParser();p.add_argument('--pattern',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve()
    if out.exists() or not out.is_relative_to(ROOT/'docs/research-round3'):raise ValueError('New Round 3 evidence file required')
    sys.path.insert(0,str(QA));from qa_lab.isolation import environment,offline_guard
    sys.path.insert(0,str(ROOT));sys.path.insert(1,str(ROOT/'tests'))
    with tempfile.TemporaryDirectory(prefix='round3-unit-') as directory:
        os.environ.update(environment(Path(directory)/'source'))
        with offline_guard() as blocked:
            log=io.StringIO();result=unittest.TextTestRunner(stream=log,verbosity=2).run(unittest.defaultTestLoader.discover(str(ROOT/'tests'),pattern=a.pattern))
        payload=dict(pattern=a.pattern,tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),skipped=len(result.skipped),log=log.getvalue(),blocked_operations=blocked,real_inference=False)
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('x',encoding='utf-8') as f:json.dump(payload,f,indent=2)
    print(log.getvalue())
    return 0 if result.wasSuccessful() and result.testsRun and not result.skipped else 1

if __name__=='__main__':raise SystemExit(main())
