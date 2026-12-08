"""One offline unittest entry point. No native acceptance imports or execution."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
MODULES=('tests.test_serial_link_probe','tests.test_serial_host_failure_receipt',
         'tests.test_serial_acceptance','tests.test_serial_transport_edges')

def main():
    sys.path.insert(0,str(ROOT))
    suite=unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    result=unittest.TextTestRunner(verbosity=1).run(suite)
    pins={m:hashlib.sha256((ROOT/(m.replace('.','/')+'.py')).read_bytes()).hexdigest() for m in MODULES}
    print(json.dumps(dict(scope='OFFLINE_TRANSPORT_REGRESSION_ONLY',tests=result.testsRun,
                         failures=len(result.failures),errors=len(result.errors),
                         skipped=len(result.skipped),passed=result.wasSuccessful(),
                         test_source_sha256=pins,native_execution=False)))
    return 0 if result.wasSuccessful() else 1

if __name__=='__main__':raise SystemExit(main())
