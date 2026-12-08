"""Phase 3 static safety (t80u): every module in mycyberai/phase3/ may import only an allowlist of pure-computation modules and may not
reach a process, a socket, a network client, dynamic code, or a file-writing call. Imports are checked with `ast`, so a nested or aliased
import is still found. The scanner has negative controls so a silent scanner failure cannot pass.
"""
import ast
import re
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / 'mycyberai' / 'phase3'
STATIC = Path(__file__).resolve().parent.parent / 'static'

ALLOWED_EXTERNAL = {'json', 're', 'hashlib', 'unicodedata', 'bisect', 'stat', 'sqlite3', 'contextlib', 'pathlib', 'random', 'math', 'ipaddress', 'typing',
                    'dataclasses', 'functools', 'itertools', 'collections', 'textwrap', 'logging', 'enum', 'fastapi', 'pydantic', '__future__'}
# Existing application modules that are pure data or pure functions. Nothing that can execute, connect, authorise or call a model.
ALLOWED_INTERNAL = {'question_intent', 'concept_mastery', 'lesson_quiz', 'curriculum_explanations', 'kali_curriculum', 'modes', 'glossary',
                    'answer_screen', 'lessons', 'catalog'}
FORBIDDEN_CALLS = {'eval', 'exec', 'compile', '__import__', 'input', 'breakpoint', 'globals', 'locals', 'setattr', 'delattr'}
FORBIDDEN_ATTRS = {'system', 'popen', 'spawnl', 'spawnv', 'execv', 'execl', 'startfile', 'Popen', 'run', 'check_output', 'check_call', 'call',
                   'write_text', 'write_bytes', 'unlink', 'rmdir', 'rename', 'rmtree', 'touch', 'urlopen', 'connect_ex', 'create_connection',
                   'create_subprocess_exec', 'create_subprocess_shell', 'getaddrinfo', 'gethostbyname', 'executescript_from_file'}
# sqlite3's own `connect` is the database, not a network call: allowed only on the sqlite3 module, which research_db wraps.


def violations(source, filename='<mem>', package='mycyberai.phase3'):
    tree = ast.parse(source, filename)
    found = []
    siblings = {p.stem for p in PACKAGE.glob('*.py')}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split('.')[0] not in ALLOWED_EXTERNAL:
                    found.append('%s:%d import %s' % (filename, node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or '').split('.')[0]
            if node.level == 0:
                if top not in ALLOWED_EXTERNAL:
                    found.append('%s:%d from %s import' % (filename, node.lineno, node.module))
            elif node.level == 1:
                if node.module and node.module.split('.')[0] not in siblings:
                    found.append('%s:%d from .%s import' % (filename, node.lineno, node.module))
                if not node.module:
                    for alias in node.names:
                        if alias.name not in siblings:
                            found.append('%s:%d from . import %s' % (filename, node.lineno, alias.name))
            else:  # `from ..x import y` reaches into the application package
                names = [node.module.split('.')[0]] if node.module else [alias.name for alias in node.names]
                for name in names:
                    if name not in ALLOWED_INTERNAL:
                        found.append('%s:%d from ..%s import' % (filename, node.lineno, name))
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                found.append('%s:%d call %s()' % (filename, node.lineno, func.id))
            if isinstance(func, ast.Name) and func.id == 'open':
                mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == 'mode'), None)
                if not (isinstance(mode, ast.Constant) and mode.value in ('r', 'rb')):
                    found.append('%s:%d open() other than a constant read mode' % (filename, node.lineno))
            if isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_ATTRS:
                found.append('%s:%d attribute .%s' % (filename, node.lineno, func.attr))
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ('os', 'subprocess', 'socket', 'sys'):
            found.append('%s:%d use of %s.%s' % (filename, node.lineno, node.value.id, node.attr))
    return found


class StaticSafetyTests(unittest.TestCase):
    def test_package_exists_and_has_modules(self):
        self.assertTrue((PACKAGE / '__init__.py').is_file())
        self.assertGreaterEqual(len(list(PACKAGE.glob('*.py'))), 5)

    def test_no_phase3_module_reaches_a_process_a_socket_a_network_client_or_a_file_write(self):
        for path in sorted(PACKAGE.glob('*.py')):
            with self.subTest(module=path.name):
                self.assertEqual(violations(path.read_text(encoding='utf-8'), path.name), [])

    def test_no_phase3_module_imports_a_gate_or_execution_path(self):
        banned = re.compile(r'\b(?:execution|live_teacher\w*|supervised|teacher_commands|simulated_authorization|integration_boundary|ollama|vision|'
                            r'kali_agent|kali_browser|kali_workspace|lab_runner|laboratory|intelligence|knowledge|tutor|workspace)\b')
        for path in sorted(PACKAGE.glob('*.py')):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    text = ' '.join([getattr(node, 'module', '') or ''] + [a.name for a in node.names])
                    with self.subTest(module=path.name, line=node.lineno):
                        self.assertIsNone(banned.search(text), text)

    def test_negative_controls_the_scanner_finds_each_hazard(self):
        hazards = {
            'subprocess': 'import subprocess\n', 'socket': 'import socket\n', 'requests': 'import requests\n', 'httpx': 'from httpx import Client\n',
            'urllib': 'import urllib.request\n', 'http.client': 'import http.client\n', 'asyncio': 'import asyncio\n', 'os': 'import os\n',
            'os.system': 'os.system("x")\n', 'popen': 'import json\njson.os.popen("x")\n', 'eval': 'eval("1")\n', 'exec': 'exec("1")\n',
            '__import__': '__import__("socket")\n', 'open write': 'open("f", "w")\n', 'open dynamic mode': 'open("f", m)\n',
            'write_text': 'p.write_text("x")\n', 'unlink': 'p.unlink()\n', 'nested import': 'def f():\n    import subprocess\n',
            'aliased': 'import subprocess as sp\n', 'ctypes': 'import ctypes\n', 'internal exec path': 'from ..execution import x\n',
            'internal ssh': 'from ..live_teacher_ssh import x\n', 'internal relative bare': 'from .. import ollama\n', 'unknown sibling': 'from .nothing import x\n',
        }
        for label, source in hazards.items():
            with self.subTest(label):
                self.assertTrue(violations(source), label)

    def test_scanner_accepts_the_allowed_forms(self):
        ok = 'import json\nimport sqlite3\nfrom pathlib import Path\nfrom ..question_intent import keywords\nfrom .common import closed\nwith open("x", "rb") as h:\n    h.read()\n'
        self.assertEqual(violations(ok), [])

    def test_dashboard_script_only_talks_to_its_own_api(self):
        source = (STATIC / 'phase3-dashboard.js').read_text(encoding='utf-8') if (STATIC / 'phase3-dashboard.js').exists() else ''
        if not source:
            self.skipTest('dashboard script is added in stage 4')
        for url in re.findall(r"""fetch\(\s*(['"`])(.*?)\1""", source):
            self.assertTrue(url[1].startswith('/api/phase3/'), url)
        self.assertNotRegex(source, r'XMLHttpRequest|WebSocket|EventSource|sendBeacon|https?://')


if __name__ == '__main__':
    unittest.main()