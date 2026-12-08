"""Safeguards against accidentally starting a service, a browser or a listening socket from tests/ or tools/ (t82u).

Everything here is text analysis plus one subprocess that must exit at the refusal, before the runner loads any test. Nothing starts a
server, Chrome or a socket, and no browser_* script is run.
"""
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD_DIR = ROOT / 'tools' / 'offline_guard'
sys.path.insert(0, str(GUARD_DIR))
import service_scan as scan  # noqa: E402

RUNNER = GUARD_DIR / 'run_offline_strict.py'
SUITES_PS1 = GUARD_DIR / 'run_milestone_suites.ps1'


def rules(name, text, allowlist=None):
    return sorted({rule for rule, _ in scan.offenders_for(name, text, scan.ALLOWLIST if allowlist is None else allowlist)})


class RealTreeTests(unittest.TestCase):
    def test_no_file_under_tests_or_tools_starts_a_service_without_the_gate(self):
        self.assertEqual(scan.scan_tree(ROOT), {})

    def test_the_scan_really_covers_subdirectories_scripts_and_tools(self):
        names = {p.relative_to(ROOT).as_posix() for p in scan.iter_files(ROOT)}
        for expected in ('tests/browser_smoke.cjs', 'tests/browser_v05_offline.py', 'tools/offline_guard/run_milestone_suites.ps1',
                         'tools/offline_guard/run_offline_strict.py', 'tests/test_local_services_gate.py'):
            self.assertIn(expected, names)

    def test_allowlist_entries_exist_and_each_has_a_written_reason(self):
        for rel, reason in scan.ALLOWLIST.items():
            with self.subTest(file=rel):
                self.assertTrue((ROOT / rel).is_file(), 'stale allowlist entry')
                self.assertGreaterEqual(len(reason.split()), 3)
        self.assertLessEqual(len(scan.ALLOWLIST), 10, 'keep the allowlist short; justify any new entry in review')

    def test_every_browser_script_calls_the_gate(self):
        scripts = sorted((ROOT / 'tests').glob('browser_*.*'))
        self.assertGreaterEqual(len(scripts), 7)
        for path in scripts:
            with self.subTest(script=path.name):
                self.assertTrue(scan.uses_gate(path.name, path.read_text(encoding='utf-8')))


class DetectionTests(unittest.TestCase):
    CASES = [
        ('tests/test_a.py', 'import uvicorn\nuvicorn.run(app)\n', 'uvicorn'),
        ('tests/test_a.py', 'cfg = uvicorn.Config(app)\n', 'uvicorn'),
        ('tools/x.ps1', 'python -m uvicorn app:app\n', 'uvicorn'),
        ('tools/x.ps1', 'python -m http.server 8000\n', 'http-server'),
        ('tests/test_a.py', 'from http.server import ThreadingHTTPServer\n', 'http-server'),
        ('tests/test_a.py', 'srv.serve_forever()\n', 'http-server'),
        ('tests/test_a.py', 's = socket.socket()\ns.bind(("127.0.0.1", 0))\n', 'socket-listen'),
        ('tests/test_a.py', 'listener.listen(4)\n', 'socket-listen'),
        ('tests/test_a.py', 'server = await asyncio.start_server(h, "127.0.0.1", 0)\n', 'async-server'),
        ('tests/test_a.py', 'await loop.create_server(f, "127.0.0.1", 0)\n', 'async-server'),
        ('tests/a.cjs', "require('http').createServer(h)\n", 'node-server'),
        ('tests/a.js', 'server.listen(3000)\n', 'socket-listen'),
        ('tests/a.mjs', 'const s = new net.Server()\n', 'node-server'),
        ('tests/test_a.py', "subprocess.run(['node', 'tests/browser_smoke.cjs'])\n", 'browser-script'),
        ('tests/test_a.py', "files = glob.glob('tests/browser_*.cjs')\n", 'browser-script'),
        ('tests/test_a.py', "path = TESTS / ('browser_' + kind + '.cjs')\n", 'browser-script'),
        ('tools/run.ps1', 'Get-ChildItem tests\\browser_*.cjs | ForEach-Object { node $_ }\n', 'browser-script'),
        ('tools/run.sh', 'for f in tests/browser_*.py; do python "$f"; done\n', 'browser-script'),
        ('tools/run.ps1', 'Start-Process chrome\n', 'start-process'),
        ('tests/test_a.py', "subprocess.Popen(['chrome.exe', '--remote-debugging-port=9222'])\n", 'browser'),
        ('tests/test_a.py', "subprocess.run(['msedge', '--headless=new'])\n", 'browser'),
        ('tools/run.sh', 'npx playwright test\n', 'browser'),
        ('tests/test_a.py', 'webbrowser.open("http://127.0.0.1")\n', 'browser'),
        ('tests/browser_new.cjs', "console.log('no gate here')\n", 'browser-file'),
        # t82u cross-review bypasses (each one was NOT flagged by the first version of the scan)
        ('tests/test_a.py', "__import__('uvicorn').run(app)\n", 'dynamic-import'),
        ('tests/test_a.py', "importlib.import_module('uvicorn').run(app)\n", 'dynamic-import'),
        ('tests/test_a.py', "getattr(sock, 'bind')(('127.0.0.1', 0))\n", 'dynamic-attr'),
        ('tests/test_a.py', "getattr(sock, 'listen')(1)\n", 'dynamic-attr'),
        ('tests/test_a.py', 's = socket.socket()\ns\n    .bind(\n        ("127.0.0.1", 0))\n', 'socket-listen'),
        ('tests/test_a.py', 'bind = sock.bind\n', 'socket-listen'),
        ('tests/test_a.py', "import subprocess\nsubprocess.run(['powershell', '-c', 'Start-Process notepad'])\n", 'launcher-token'),
        ('tests/test_a.py', "import subprocess\nsubprocess.run(['node', 'some_server.js'])\n", 'launcher-token'),
        ('tests/test_a.py', "import subprocess\nsubprocess.run(['no' + 'de', 'x.js'])\n", 'launcher-token'),
        ('tests/test_a.py', "import subprocess\nsubprocess.Popen('node x.js', shell=True)\n", 'launcher-token'),
        ('tests/test_a.py', "import os as o\no.startfile('x')\n", 'process-launch'),
        ('tests/test_a.py', "from os import system as run_it\nrun_it('x')\n", 'process-launch'),
        ('tests/test_a.py', "await asyncio.create_subprocess_exec('x')\n", 'process-launch'),
        ('tests/test_a.py', "p = 'brow' + 'ser_smoke.cjs'\n", 'browser-script'),
        ('tests/test_a.py', "p = ('brow'\n     'ser_smoke.cjs')\n", 'browser-script'),
        ('tests/test_a.py', "p = f'browser_{kind}.cjs'\n", 'browser-script'),
        ('tests/test_a.py', "p = 'browser_%s.cjs' % kind\n", 'browser-script'),
        ('tools/x.ps1', '<# header #>\nStart-Process chrome\n', 'start-process'),
    ]

    def test_each_launch_pattern_is_flagged(self):
        for name, text, rule in self.CASES:
            with self.subTest(name=name, rule=rule, text=text.strip()[:50]):
                self.assertIn(rule, rules(name, text))

    def test_ordinary_test_code_is_not_flagged(self):
        quiet = [('tests/test_a.py', "from fastapi.testclient import TestClient\nbrowser_owned = False\nrow['browser_download_url'] = 'x'\n"),
                 ('tests/test_a.py', "db.execute('DELETE FROM browser_interface_audit')\n"),
                 ('tests/test_a.py', "DENY = ('Start-Process', 'Invoke-Expression')\n"),            # data in a Python deny-list
                 ('tests/test_a.py', "# uvicorn.run(app) would start a server, so we never do\nx = 1\n"),
                 ('tools/x.ps1', "# Start-Process chrome is forbidden\nWrite-Output ok\n"),
                 ('tests/a.cjs', "// http.createServer is forbidden here\nconsole.log('PASS')\n")]
        for name, text in quiet:
            with self.subTest(text=text[:40]):
                self.assertEqual(rules(name, text), [])

    def test_comments_strings_and_mocks_are_not_launches(self):
        quiet = [('tests/test_a.py', "import subprocess\nsubprocess.run(['git', 'status'])\n"),
                 ('tests/test_a.py', "FORBIDDEN = ('powershell', 'os.system', 'create_subprocess_exec')\n"),
                 ('tests/test_a.py', "m = {'cmd': 'x'}\nwith patch.object(asyncio, 'create_subprocess_exec') as spawn: pass\n"),
                 ('tests/test_a.py', "self.assertEqual(sock.bind.call_args.args[0], ('127.0.0.1', 0))\n"),
                 ('tests/test_a.py', "x = 'a' + 'b'\nprint('hello' 'world')\nd = {'a': 1, 'b': ''}\n"),
                 ('tools/x.ps1', '<#\nStart-Process chrome is forbidden\n#>\nWrite-Output ok\n')]
        for name, text in quiet:
            with self.subTest(text=text[:40]):
                self.assertEqual(rules(name, text), [])

    def test_reported_line_numbers_survive_joined_and_split_literals(self):
        text = "x = 1\np = ('brow'\n     'ser_smoke.cjs')\ny = 2\nsock.bind(('127.0.0.1', 0))\n"
        self.assertEqual(scan.scan_text('tests/test_a.py', text), [('browser-script', 2), ('socket-listen', 5)])

    def test_the_documented_residual_limits_are_real(self):
        # Honest record of what the scan does NOT catch (see service_scan docstring); if one starts being caught, update the docs.
        for name, text in [('tests/test_a.py', "p = ''.join(['brow', 'ser_smoke.cjs'])\n"),
                           ('tests/test_a.py', "import subprocess\nsubprocess.run([os.environ['LAUNCH']])\n"),
                           ('tests/test_a.py', "exec(open('hidden.txt').read())\n")]:
            with self.subTest(text=text[:40]):
                self.assertEqual(rules(name, text), [])
        self.assertIn('NOT a sandbox', scan.__doc__)
        self.assertIn('RESIDUAL LIMITS', scan.__doc__)

    def test_a_script_may_name_itself(self):
        text = "from local_services_gate import require\nrequire('browser_new.py (headless Chrome)')\n"
        self.assertEqual(rules('tests/browser_new.py', text), [])


class GateExemptionTests(unittest.TestCase):
    def test_a_real_import_excuses_server_patterns(self):
        for text in ('from local_services_gate import skip_unless_approved\nuvicorn.run(app)\n',
                     'try:\n    from tests.local_services_gate import skip_unless_approved\nexcept ImportError:\n    pass\ns.bind(("127.0.0.1", 0))\n',
                     'import local_services_gate\nawait asyncio.start_server(h, "127.0.0.1", 0)\n'):
            with self.subTest(text=text[:40]):
                self.assertEqual(rules('tests/test_a.py', text), [])
        self.assertEqual(rules('tests/a.cjs', "require('./local_services_gate.cjs').requireLocalServices(__filename);\nserver.listen(3000)\n"), [])

    def test_mentioning_the_gate_is_not_using_it(self):
        # The previous scan accepted any file containing the text "local_services_gate", so these slipped through.
        for text in ('# local_services_gate would normally guard this\nuvicorn.run(app)\n',
                     'NOTE = "uses local_services_gate"\nuvicorn.run(app)\n',
                     '"""See tests/local_services_gate."""\nsock.bind(("127.0.0.1", 0))\n'):
            with self.subTest(text=text[:40]):
                self.assertNotEqual(rules('tests/test_a.py', text), [])
        self.assertNotEqual(rules('tests/a.cjs', "// require('./local_services_gate.cjs')\nserver.listen(3000)\n"), [])

    def test_the_gate_never_excuses_launching_a_browser_script(self):
        text = "from local_services_gate import require\nsubprocess.run(['node', 'tests/browser_smoke.cjs'])\n"
        self.assertEqual(rules('tests/test_a.py', text), ['browser-script'])

    def test_only_the_allowlist_excuses_a_browser_script_launcher(self):
        text = "cmd = ['tests/browser_smoke.cjs']\n"
        self.assertEqual(rules('tests/test_x.py', text, allowlist={'tests/test_x.py': 'reviewed because of x y z'}), [])
        self.assertEqual(rules('tests/test_y.py', text, allowlist={'tests/test_x.py': 'reviewed because of x y z'}), ['browser-script'])

    def test_windows_style_paths_match_the_allowlist(self):
        self.assertEqual(rules('tests\\test_local_services_gate.py', "x = 'browser_smoke.cjs'\n"), [])


class RunnerRefusalTests(unittest.TestCase):
    def test_name_refusal_rules(self):
        refused = [n for n, _ in scan.refused_suite_names(
            ['browser_smoke', 'tests/browser_smoke.cjs', 'tests\\browser_v05_offline.py', 'tests.browser_research', 'test_*', 'tests/*.py', 'x.js', 'y.mjs'])]
        self.assertEqual(len(refused), 8)
        for ok in ('test_chat_routing', 'test_kali_browser', 'test_kali_browser_x', 'test_phase3_research', 'test_local_services_gate'):
            self.assertEqual(scan.refused_suite_names([ok]), [], ok)

    def _run_runner(self, *names):
        env = {k: v for k, v in os.environ.items() if not k.startswith('MYCYBERAI_')}
        return subprocess.run([sys.executable, '-B', str(RUNNER), *names], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)

    def test_strict_runner_refuses_browser_globs_and_js_before_loading_anything(self):
        for names in (['browser_smoke'], ['test_app', 'browser_kali_live'], ['browser_*'], ['tests/browser_research.cjs'], ['test_*'], ['x.cjs']):
            with self.subTest(names=names):
                done = self._run_runner(*names)
                self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
                self.assertIn('REFUSED by the offline runner', done.stderr)
                self.assertNotIn('SUMMARY', done.stdout)           # nothing was loaded or run
                self.assertNotIn('Ran ', done.stderr)

    def test_strict_runner_still_accepts_an_ordinary_module_name_syntax(self):
        # The refusal must not trigger for reviewed names (checked statically; running them is the suite runner's job).
        self.assertEqual(scan.refused_suite_names(['test_app', 'test_chat_routing', 'test_phase3_security']), [])

    def test_milestone_suite_runner_lists_contain_no_browser_scripts_and_the_runner_checks(self):
        text = SUITES_PS1.read_text(encoding='utf-8')
        names = re.findall(r"'((?:test|[a-z0-9]+_ui|chat_scroll|conversation_menu|markdown_v05|qwen3b_ui_inspection|browser)[A-Za-z0-9_]*)'", text)
        self.assertGreater(len(names), 90)
        self.assertEqual(scan.refused_suite_names(names), [])
        for name in "accuracy_ui chat_demonstrations_ui chat_scroll conversation_menu demonstrations_ui kali_curriculum_ui kali_workspace_ui learning_studio_ui live_teacher_ui markdown_v05 qwen3b_ui_inspection supervised_ui teacher_commands_ui tutor_ui vision_ui phase3_dashboard_ui".split():
            self.assertTrue((ROOT / 'tests' / (name + '.cjs')).is_file(), name)
        self.assertIn('function Assert-NoBrowserSuites', text)
        self.assertLess(text.index('\nAssert-NoBrowserSuites @('), text.index('$before = ChatCount'), 'the check must run before any suite')


if __name__ == '__main__':
    unittest.main()