"""Regression tests for the local-services approval gate (t76u).

Nothing here starts Chrome, a server or a listening socket. Scripts that WOULD start one are run only with a tripwire in front
of them (subprocess/spawn/listen/bind raise exit 99), so a broken gate fails this test instead of launching anything.
The gate must refuse by default, and these tests never set the approval variables in a child process that runs a gated script.
"""
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / 'tests'
sys.path.insert(0, str(TESTS))
import local_services_gate as gate  # noqa: E402

GATED_CJS = ['browser_kali_live', 'browser_laboratory', 'browser_research', 'browser_serious', 'browser_smoke']
GATED_PY_SCRIPTS = ['browser_sidebar_layout', 'browser_v05_offline']
SERVICE_PATTERNS = re.compile(
    r'remote-debugging|chrome\.exe|msedge|uvicorn\.Server\(|uvicorn\.run\(|\.listen\(|createServer|http\.server|HTTPServer|'
    r'asyncio\.start_server|serve_forever|socketserver')
APPROVED = {gate.FLAG: '1', gate.APPROVAL: 'test reference'}


def clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith('MYCYBERAI_')}
    return env


NODE_TRIPWIRE = '''
const cp = require('node:child_process');
for (const k of ['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork']) cp[k] = () => { console.error('TRIPWIRE ' + k); process.exit(99); };
require('node:net').Server.prototype.listen = () => { console.error('TRIPWIRE listen'); process.exit(99); };
'''
PY_TRIPWIRE = '''
import os, runpy, socket, subprocess, sys
def boom(name):
    def f(*a, **k):
        sys.stderr.write('TRIPWIRE ' + name + '\\n'); os._exit(99)
    return f
subprocess.Popen = boom('Popen'); os.system = boom('system')
socket.socket.bind = boom('bind'); socket.socket.listen = boom('listen')
sys.path.insert(0, sys.argv[2]); script = sys.argv[1]; sys.argv = [script]
runpy.run_path(script, run_name='__main__')
'''


class GateHelperTests(unittest.TestCase):
    def test_refuses_by_default_and_for_partial_or_wrong_values(self):
        self.assertFalse(gate.approved({}))
        self.assertFalse(gate.approved({gate.FLAG: '1'}))                         # flag without an approval reference
        self.assertFalse(gate.approved({gate.APPROVAL: 'ref'}))                   # reference without the flag
        self.assertFalse(gate.approved({gate.FLAG: 'true', gate.APPROVAL: 'ref'}))
        self.assertFalse(gate.approved({gate.FLAG: '0', gate.APPROVAL: 'ref'}))
        self.assertFalse(gate.approved({gate.FLAG: '1', gate.APPROVAL: '   '}))
        self.assertTrue(gate.approved(APPROVED))

    def test_require_exits_3_with_a_clear_message_and_names_the_script(self):
        import io
        from contextlib import redirect_stderr
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            gate.require('browser_smoke.cjs', env={})
        self.assertEqual(caught.exception.code, 3)
        text = err.getvalue()
        for needle in ('REFUSED', 'browser_smoke.cjs', 'explicit approval', 'nothing was started', gate.FLAG, gate.APPROVAL, 'docs/TESTING.md'):
            self.assertIn(needle, text)
        err = io.StringIO()
        with redirect_stderr(err):
            gate.require('x', env=APPROVED)       # approved: returns, announces who approved
        self.assertIn('APPROVED', err.getvalue());self.assertIn('test reference', err.getvalue())

    def test_unittest_gate_skips_by_default_and_marks_the_target(self):
        calls = []
        with unittest.mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith('MYCYBERAI_')}, clear=True):
            @gate.skip_unless_approved('demo')
            class Demo(unittest.TestCase):
                def test_x(self): calls.append(1)
            result = unittest.TextTestRunner(stream=open(os.devnull, 'w')).run(unittest.defaultTestLoader.loadTestsFromTestCase(Demo))
        self.assertEqual((result.testsRun, len(result.skipped), calls), (1, 1, []))
        self.assertTrue(Demo.__local_services_gated__)
        self.assertIn('explicit approval', result.skipped[0][1])


class NodeParityTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_cjs_gate_matches_the_python_gate(self):
        code = ("const g=require(%s);const e=(o)=>g.approved(o);"
                "console.log(JSON.stringify([e({}),e({%s:'1'}),e({%s:'ref'}),e({%s:'true',%s:'ref'}),e({%s:'1',%s:'ref'}),g.FLAG,g.APPROVAL]))"
                % (json.dumps(str(TESTS / 'local_services_gate.cjs')), gate.FLAG, gate.APPROVAL, gate.FLAG, gate.APPROVAL, gate.FLAG, gate.APPROVAL))
        out = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=30, env=clean_env())
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout), [False, False, False, False, True, gate.FLAG, gate.APPROVAL])


class ScriptsRefuseByDefaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        (Path(self.tmp.name) / 'tripwire.cjs').write_text(NODE_TRIPWIRE)
        (Path(self.tmp.name) / 'tripwire.py').write_text(PY_TRIPWIRE)

    def tearDown(self):
        self.tmp.cleanup()

    @unittest.skipUnless(shutil.which('node'), 'node is not installed')
    def test_every_browser_cjs_refuses_before_spawning_anything(self):
        for name in GATED_CJS:
            for env_extra in ({}, {gate.FLAG: '1'}):                  # no approval, and a flag with no reference
                with self.subTest(script=name, extra=env_extra):
                    env = clean_env();env.update(env_extra)
                    out = subprocess.run(['node', '--require', str(Path(self.tmp.name) / 'tripwire.cjs'), str(TESTS / (name + '.cjs'))],
                                         capture_output=True, text=True, timeout=60, env=env, cwd=self.tmp.name)
                    self.assertNotEqual(out.returncode, 99, 'gate missing: ' + out.stderr)
                    self.assertEqual(out.returncode, 3, out.stdout + out.stderr)
                    self.assertIn('REFUSED', out.stderr)
                    self.assertIn(name + '.cjs', out.stderr)
                    self.assertFalse((Path(self.tmp.name) / 'artifacts').exists(), 'script touched artifacts before the gate')

    def test_every_chrome_python_script_refuses_before_spawning_anything(self):
        for name in GATED_PY_SCRIPTS:
            with self.subTest(script=name):
                out = subprocess.run([sys.executable, '-B', str(Path(self.tmp.name) / 'tripwire.py'), str(TESTS / (name + '.py')), str(TESTS)],
                                     capture_output=True, text=True, timeout=60, env=clean_env(), cwd=self.tmp.name)
                self.assertNotEqual(out.returncode, 99, 'gate missing: ' + out.stderr)
                self.assertEqual(out.returncode, 3, out.stdout + out.stderr)
                self.assertIn('REFUSED', out.stderr)
                self.assertIn(name, out.stderr)
                self.assertFalse((Path(self.tmp.name) / 'artifacts').exists())


class CoverageOfTheGateTests(unittest.TestCase):
    def test_every_file_that_looks_like_it_starts_a_service_uses_the_gate(self):
        offenders = []
        for path in sorted(list(TESTS.glob('*.py')) + list(TESTS.glob('*.cjs'))):
            if path.name in ('local_services_gate.py', 'local_services_gate.cjs', Path(__file__).name):
                continue
            text = path.read_text(encoding='utf-8', errors='replace')
            if SERVICE_PATTERNS.search(text) and 'local_services_gate' not in text:
                offenders.append(path.name)
        self.assertEqual(offenders, [], 'these look like they start a local service but do not use tests/local_services_gate')

    def test_service_starting_unittest_cases_are_marked_gated(self):
        for module, target in (('test_integration', 'RealOllamaTests'), ('test_lab_loopback', 'IsolatedNmapTests')):
            with self.subTest(module=module):
                cls = getattr(importlib.import_module(module), target)
                self.assertTrue(getattr(cls, '__local_services_gated__', False))
        publication = importlib.import_module('test_kali_publication').PublicationTests
        self.assertTrue(getattr(publication.test_busy_port_never_starts_application, '__local_services_gated__', False))
        # The socket-free twin keeps the behaviour covered in every offline run and is not gated.
        self.assertFalse(getattr(publication.test_busy_port_never_starts_application_without_a_real_listener, '__local_services_gated__', False))

    def test_documentation_names_the_gate_and_the_approval_requirement(self):
        text = (ROOT / 'docs' / 'TESTING.md').read_text(encoding='utf-8')
        for needle in (gate.FLAG, gate.APPROVAL, 'explicit approval', 'browser_smoke.cjs', 'run_offline_strict.py'):
            self.assertIn(needle, text)


class GateOrderingStaticTests(unittest.TestCase):
    """t83u: the gate must be the first thing a browser_* script does. Pure text/AST analysis, nothing is run."""
    SAFE_PY_IMPORTS = {'json', 'pathlib', 're', 'subprocess', 'tempfile', 'sys', 'os', 'local_services_gate'}   # importing these starts nothing
    GATE_CJS = "require('./local_services_gate.cjs').requireLocalServices(__filename);"

    @staticmethod
    def _strip_js_comments(text):
        text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
        return '\n'.join(re.sub(r'(?<![:\'"])//.*$', '', line) for line in text.splitlines())

    def test_every_cjs_script_calls_the_gate_before_any_other_statement(self):
        for name in GATED_CJS:
            with self.subTest(script=name):
                lines = [l.strip() for l in self._strip_js_comments((TESTS / (name + '.cjs')).read_text(encoding='utf-8')).splitlines() if l.strip()]
                statements = [l for l in lines if l not in ("'use strict';", '"use strict";')]
                self.assertEqual(statements[0], self.GATE_CJS, 'the gate call must be the first statement of ' + name)

    def test_every_python_script_calls_the_gate_before_anything_but_harmless_imports(self):
        import ast
        for name in GATED_PY_SCRIPTS:
            with self.subTest(script=name):
                body = ast.parse((TESTS / (name + '.py')).read_text(encoding='utf-8')).body
                gate_index = next((i for i, node in enumerate(body) if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                                   and getattr(node.value.func, 'id', '') == 'require'), None)
                self.assertIsNotNone(gate_index, 'no top-level require(...) call in ' + name)
                for node in body[:gate_index]:
                    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                        continue                                               # the module docstring
                    self.assertIsInstance(node, (ast.Import, ast.ImportFrom), 'only imports may precede the gate in %s (line %d)' % (name, node.lineno))
                    modules = [a.name.split('.')[0] for a in node.names] if isinstance(node, ast.Import) else [node.module.split('.')[0]]
                    for module in modules:
                        self.assertIn(module, self.SAFE_PY_IMPORTS, 'import of %s precedes the gate in %s' % (module, name))
                self.assertIn('local_services_gate', [getattr(n, 'module', None) for n in body[:gate_index] if isinstance(n, ast.ImportFrom)])

    def test_the_gate_exits_3_before_returning_and_nothing_else_runs_in_it(self):
        text = (TESTS / 'local_services_gate.cjs').read_text(encoding='utf-8')
        body = text[text.index('function requireLocalServices'):]
        self.assertLess(body.index('process.exit(REFUSED_EXIT)'), body.index('APPROVED'))
        self.assertEqual(gate.REFUSED_EXIT, 3)
        code = GateOrderingStaticTests._strip_js_comments(text)
        self.assertEqual(re.findall(r"require\(\s*['\"]([^'\"]+)['\"]", code), ['node:path'], 'the gate module may only load node:path')
        for forbidden in ('child_process', 'spawn', 'listen', 'createServer', 'net'):
            self.assertIsNone(re.search(r'\b' + forbidden + r'\b', code), 'the gate module must not spawn or bind: ' + forbidden)


@unittest.skipUnless(os.name == 'nt' and shutil.which('node'), 'needs Windows and node (Job Object enforcement)')
class OsEnforcedNoProcessTests(unittest.TestCase):
    """t83u: the strongest proof the gate blocks before launching anything. Each browser_* script is run SUSPENDED inside a Windows Job Object
    whose ActiveProcessLimit is 1 (the OS refuses any child process), so even a broken gate could not start Chrome; the job's accounting must
    show exactly one process (the script's own interpreter) and the script must exit 3. Uses the base interpreter, not a venv redirector."""
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / 'tools' / 'offline_guard'))
        import job_sandbox
        cls.sandbox = job_sandbox
        cls.tmp = tempfile.mkdtemp(prefix='t83u_gate_')

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_negative_control_the_job_really_blocks_a_child_process(self):
        code = "const r=require('node:child_process').spawnSync('cmd.exe',['/c','echo hi'],{stdio:'ignore'});console.log('status='+r.status+' error='+(r.error&&r.error.code))"
        result = self.sandbox.run_no_spawn([shutil.which('node'), '-e', code], env=clean_env(), cwd=self.tmp)
        self.assertIn('status=null', result['stdout'])
        self.assertIn('error=', result['stdout'])
        self.assertNotIn('error=undefined', result['stdout'])           # the spawn FAILED; if the job did not work this test fails instead of passing quietly
        self.assertEqual(result['total_processes'], 1)

    def test_every_browser_script_refuses_with_exit_3_and_exactly_one_process(self):
        base_python = getattr(sys, '_base_executable', sys.executable)
        for name in GATED_CJS + GATED_PY_SCRIPTS:
            for extra in ({}, {gate.FLAG: '1'}):
                with self.subTest(script=name, extra=extra):
                    argv = ([shutil.which('node'), str(TESTS / (name + '.cjs'))] if name in GATED_CJS
                            else [base_python, '-B', str(TESTS / (name + '.py'))])
                    env = clean_env(); env.update(extra)
                    result = self.sandbox.run_no_spawn(argv, env=env, cwd=self.tmp)
                    self.assertEqual(result['returncode'], 3, result['stdout'] + result['stderr'])
                    self.assertIn('REFUSED', result['stderr'])
                    self.assertEqual(result['total_processes'], 1, 'a second process existed in the job')
                    self.assertFalse((Path(self.tmp) / 'artifacts').exists())

if __name__ == '__main__':
    unittest.main()
