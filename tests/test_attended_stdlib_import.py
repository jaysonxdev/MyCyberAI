"""Real isolated interpreter checks; no site-packages, services, credentials or network."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

MODULES=('attended_runner','attended_readonly_runner','attended_evidence',
         'attended_payload','attended_policy','attended_activation')

class StdlibImports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch=tempfile.TemporaryDirectory(prefix='attended-stdlib-')
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.root=Path(cls.scratch.name)
        shutil.copytree(Path(__file__).resolve().parents[1]/'mycyberai',cls.root/'mycyberai',
                        ignore=shutil.ignore_patterns('__pycache__','*.pyc'))

    def probe(self,modules,command=None):
        code="""# B1_STDLIB_IMPORT_PROBE
import sys, importlib, json
assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
assert 'site' not in sys.modules
root, modules, command = json.loads(sys.argv[1])
sys.path.insert(0, root)  # Only the clean application bundle, never site-packages.
def deny(event, args):
    if event.startswith('socket.') or event == 'subprocess.Popen':
        raise RuntimeError('Isolated import probe forbids transport/process creation')
sys.addaudithook(deny)
for name in modules:
    importlib.import_module('mycyberai.kali_framework.' + name)
if command is not None:
    from mycyberai.kali_framework.attended_runner import main
    sys.argv = ['attended', '--policy', '/UNUSED', '--policy-sha256', '0'*64, command, '--help']
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 0, exc.code
    else:
        raise AssertionError('Help must exit without activating a command')
unknown = sorted(name for name in sys.modules
                 if name.split('.')[0] not in sys.stdlib_module_names | {'mycyberai', '__main__'})
assert not unknown, unknown
assert not any(part in str(path).lower() for path in sys.path
               for part in ('site-packages', 'dist-packages'))
assert not any(name in sys.modules for name in ('pydantic','httpx','fastapi',
               'mycyberai.kali_framework.native_service','mycyberai.kali_framework.inventory'))
print('B1_STDLIB_IMPORT_OK')
"""
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',code,
            json.dumps([str(self.root),list(modules),command])],cwd=self.root,
            stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stdout+'\n'+result.stderr)
        self.assertIn('B1_STDLIB_IMPORT_OK',result.stdout)

    def test_all_six_modules_import_without_any_third_party(self):
        for modules in (MODULES, *((name,)for name in MODULES)):
            with self.subTest(modules=modules):self.probe(modules)

    def test_readonly_subcommand_help_needs_no_site_packages(self):
        for command in ('init-replay','prepare-readonly','sign','run','stop','verify-evidence'):
            with self.subTest(command=command):self.probe(MODULES,command)
