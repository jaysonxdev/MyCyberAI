"""Verified existing public provider + disposable keys. No installation/enrollment.

Run with project Python -I -B. Imports provider through process-local sys.path;
never executes the staged/installed authority runtime or reads operational keys.
"""
import hashlib
import json
import pathlib
import sys
import time
import unittest
from uuid import uuid4

MANIFEST_SHA='26ced7fd686b9c9e36716f268814c994d0485ed78ea1b3c17b1abe39bb66557e'

def hashes(root):
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}

def main(modules=None,run_prefix='real-ed25519-',report_scope='ACTUAL_ED25519_SOFTWARE_INTEGRATION_DISPOSABLE_KEYS',setup=None,fake_boundaries=None):
    if not sys.flags.isolated or not sys.dont_write_bytecode:raise PermissionError('Use -I -B for read-only provider evaluation')
    root=pathlib.Path(__file__).resolve().parents[1]
    manifest=root/'artifacts/live-deployment-20261103/STAGED_RUNTIME_MANIFEST.json'
    raw=manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=MANIFEST_SHA:raise PermissionError('Existing provider manifest changed')
    provider=root/'artifacts/live-deployment-20261103/verified-crypto-public-files'
    before=hashes(provider)
    rows={r['relative'].replace('\\','/'):r for r in json.loads(raw)['files']}
    checked=0
    for relative,h in before.items():
        path=provider/relative
        for q in (path,*path.parents):
            if q.is_symlink() or q.is_junction():raise PermissionError('Reparse provider path')
            if q==root:break
        if '__pycache__' in path.parts:continue
        key='Lib/site-packages/'+path.relative_to(provider).as_posix()
        if key not in rows or rows[key]['sha256']!=h:raise PermissionError('Provider file not pinned: '+key)
        checked+=1
    run=root/'artifacts/tutor-native-review-20261104'/(run_prefix+uuid4().hex);run.mkdir(parents=True)
    venv=root/'.venv';venv_before=hashes(venv)
    sys.pycache_prefix=str(run/'unused-bytecode-prefix') # ignore any old .pyc; -B prevents writes
    sys.path.insert(0,str(root));sys.path.insert(0,str(provider))
    import cryptography
    import importlib.metadata
    from cryptography.hazmat.bindings import _rust
    if cryptography.__version__!='50.0.2' or not pathlib.Path(cryptography.__file__).resolve().is_relative_to(provider):raise PermissionError('Wrong imported provider')
    if not pathlib.Path(_rust.__file__).resolve().is_relative_to(provider):raise PermissionError('Wrong native provider binary')
    from tests import tutor_protocol_fixtures as fixtures
    from tests.tutor_ed25519_fixtures import Ed25519Keys
    fixtures.Keys=Ed25519Keys
    if setup is not None:setup(fixtures)
    modules=modules or ['tests.test_tutor_protocol','tests.test_tutor_journal_service','tests.test_tutor_real_ed25519']
    suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(m) for m in modules)
    started=time.monotonic()
    with (run/'TEST_LOG.txt').open('w',encoding='utf8') as log:
        result=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
    provider_after=hashes(provider);venv_after=hashes(venv)
    report={'scope':report_scope,'python':sys.version,'provider':cryptography.__version__,
            'provider_path':str(pathlib.Path(cryptography.__file__).resolve()),'rust_binary':str(pathlib.Path(_rust.__file__).resolve()),
            'manifest_sha256':MANIFEST_SHA,'provider_files_verified':checked,'provider_files_unchanged':before==provider_after,
            'project_venv_unchanged':venv_before==venv_after,'key_handling':'Fresh process-memory keys only; none serialized/printed/enrolled',
            'tests_run':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
            'seconds':time.monotonic()-started,'fake_boundaries':fake_boundaries if fake_boundaries is not None else ['transport','executor','model','OS peer/cleanup guards'],
            'not_accepted':['operational keys','protected provider isolation','native SSH/SCM/WFP','Linux execution/crypto','native cleanup'],
            'source_hashes':{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (root/'mycyberai/tutor').glob('*.py')}}
    (run/'RESULTS.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2));print('EvidenceDirectory='+str(run))
    if not result.wasSuccessful() or before!=provider_after or venv_before!=venv_after:raise SystemExit(1)

if __name__=='__main__':main()
