"""Minimal diagnostic entry: import failures are reported without traceback text."""
import argparse
import json
import sys
from uuid import UUID


def run(run_id,handles,load,emit):
    def phase(name,error=None):
        # No exception messages, filenames, locals, payloads or keys.
        name_type=type(error).__name__ if error else None
        if name_type is not None and name_type not in {
            'ImportError','ModuleNotFoundError','OSError','PermissionError','FileNotFoundError',
            'ValueError','TypeError','KeyError','RuntimeError','TimeoutError','MemoryError',
            'AssertionError','KeyboardInterrupt','SystemExit'}:name_type='UNKNOWN'
        record={'run_id':run_id,'phase':name,'error_type':name_type,
                'winerror':getattr(error,'winerror',None) if error else None}
        try:emit(record)
        except BaseException:pass  # Diagnostics never bypass watchdog cleanup.
    phase('ENTRY')
    try:
        phase('IMPORT');watchdog=load()
        phase('CONFIGURATION')
        if str(UUID(run_id))!=run_id or len(handles)!=3 or any(type(h) is not int or h<=0 for h in handles):
            raise ValueError('Invalid fixed startup scope')
        watchdog(*handles,diagnostic=phase)
        phase('RETURN');return 0
    except BaseException as error:
        phase('FAILURE',error);return 2


def main():
    p=argparse.ArgumentParser();p.add_argument('--run-id',required=True)
    p.add_argument('--watchdog',nargs=3,type=int,required=True);a=p.parse_args()
    def load():
        from .q1_watchdog import watchdog
        return watchdog
    def emit(record):
        sys.stderr.write(json.dumps(record,separators=(',',':'))+'\n');sys.stderr.flush()
    return run(a.run_id,a.watchdog,load,emit)


if __name__=='__main__':raise SystemExit(main())
