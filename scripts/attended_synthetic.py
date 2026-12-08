"""Root-owned staging entry point. No work at import; no service registration."""
import os
from pathlib import Path
import sys


def main():
    if sys.platform!='linux':raise SystemExit('Native Linux only')
    source=Path(__file__).absolute();root=source.parents[1]
    for path in (source,*source.parents):
        info=path.lstat()
        if path.resolve()!=path or info.st_uid!=0 or info.st_mode&0o022:raise SystemExit('Untrusted root-owned staging tree')
    if any(root.rglob('*.pyc'))or any(root.rglob('__pycache__')):raise SystemExit('Remove staged bytecode through separately approved staging; refusing activation')
    sys.path.insert(0,str(root))
    from mycyberai.kali_framework.attended_runner import main as run
    run()


if __name__=='__main__':main()
