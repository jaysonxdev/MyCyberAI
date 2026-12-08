"""Compatibility entry point; all executions now use the Windows-aware strict guard."""
import argparse,re,sys
from pathlib import Path
from final_strict import main
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--pattern',required=True);p.add_argument('--output',required=True);a=p.parse_args()
 if not re.fullmatch(r'test_[a-z0-9_]+\.py',a.pattern):p.error('One explicit module required; wildcards are refused')
 sys.argv=[sys.argv[0],'--output',a.output,Path(a.pattern).stem]
 raise SystemExit(main())
