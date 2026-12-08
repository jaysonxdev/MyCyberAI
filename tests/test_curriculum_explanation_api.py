"""API tests for simulated Kali teaching text.

The route returns the existing explanation payload. It does not start a
process, record a reading-log open, grant permission, or write an execution
audit.
"""
import ast
import json
import re
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.catalog import TOOLS
from mycyberai.config import Settings
from mycyberai.curriculum_explanations import explanation
from mycyberai.kali_curriculum import BY_ID, TRACK
from mycyberai.storage import Store

DOC_ADDRESSES = {'192.0.2.0', '192.0.2.10', '192.0.2.20'}
ADDRESS = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
ROUTE_PATH = Path('mycyberai/lesson_progress.py')
CATALOG_UI = Path('static/app.js')
FORBIDDEN_CALLS = {
    'record_visit',
    'save_note',
    'append_audit',
    'ensure',
    'system',
    'popen',
    'Popen',
    'run',
    'check_output',
    'Native',
}


def _walk(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


class FakeModel:
    received = None

    async def status(self):
        return True

    async def stream(self, messages):
        self.received = messages
        yield 'unused'


class ExplanationApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'notes.sqlite3')
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=self.path), self.model))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def _audit_count(self):
        with closing(sqlite3.connect(self.path)) as db:
            exists = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='execution_audit'"
            ).fetchone()
            if exists is None:
                return 0
            return db.execute('SELECT count(*) FROM execution_audit').fetchone()[0]

    def _assert_closed(self, payload):
        self.assertEqual(payload['status'], 'TEACHING_TEXT_ONLY')
        self.assertIs(payload['execution_enabled'], False)
        self.assertIs(payload['native_execution'], False)
        self.assertIs(payload['simulation'], True)
        self.assertEqual(payload['q1'], 'BLOCKED')
        self.assertIs(payload['graded'], False)
        self.assertIs(payload['mastery'], False)
        self.assertNotIn('score', payload)
        self.assertNotIn('permission', payload)
        blob = json.dumps(payload).lower()
        self.assertIn('the tool was not started', blob)
        self.assertIn('q1 remains blocked', blob)
        self.assertIn('not permission to execute', blob)
        for mapping in _walk(payload):
            self.assertNotIn('score', mapping)
            if 'execution_enabled' in mapping:
                self.assertIs(mapping['execution_enabled'], False)
            if 'native_execution' in mapping:
                self.assertIs(mapping['native_execution'], False)
            if 'q1' in mapping:
                self.assertEqual(mapping['q1'], 'BLOCKED')
            if 'graded' in mapping:
                self.assertIs(mapping['graded'], False)
            if 'mastery' in mapping:
                self.assertIs(mapping['mastery'], False)

    def test_lookup_rejects_non_catalog_ids_and_raw_commands(self):
        for tool_id in (
            'unknown',
            'NMAP',
            'nmap -sV 192.0.2.10',
            'strings -a sample.bin',
            '192.0.2.10',
            'sample.bin',
            ' strings',
            'strings\n',
            'safety',
        ):
            response = self.client.get('/api/kali/curriculum/' + quote(tool_id, safe='') + '/explanation')
            self.assertEqual(response.status_code, 404, tool_id)
            self.assertEqual(response.json()['detail'], 'Teaching explanation not found')
            self.assertNotIn(tool_id, response.text)
            self.assertNotIn('TEACHING_TEXT_ONLY', response.text)
            self.assertIsNone(explanation(tool_id))
        slashed = self.client.get('/api/kali/curriculum/' + quote('strings -a /etc/passwd', safe='') + '/explanation')
        self.assertEqual(slashed.status_code, 404)
        self.assertNotIn('/etc/passwd', slashed.text)
        self.assertNotIn('TEACHING_TEXT_ONLY', slashed.text)
        self.assertIsNone(explanation('strings -a /etc/passwd'))
        queried = self.client.get(
            '/api/kali/curriculum/strings/explanation',
            params={'command': 'nmap -sV 192.0.2.10', 'target': '192.0.2.10'},
        )
        self.assertEqual(queried.status_code, 422)
        self.assertNotIn('192.0.2.10', queried.text)
        self.assertNotIn('nmap -sV', queried.text)
        posted = self.client.post(
            '/api/kali/curriculum/strings/explanation',
            json={'command': 'id', 'target': '192.0.2.10'},
        )
        self.assertEqual(posted.status_code, 405)
        self.assertEqual(self._audit_count(), 0)
        self.assertEqual(Store(self.path).lesson_study_state(), [])
        self.assertEqual(Store(self.path).lesson_activity(), [])
        self.assertIsNone(self.model.received)

    def test_payloads_keep_safety_flags_for_every_catalog_tool(self):
        seen = []
        for entry in TRACK:
            response = self.client.get('/api/kali/curriculum/' + entry['id'] + '/explanation')
            self.assertEqual(response.status_code, 200, response.text)
            payload = response.json()
            self.assertEqual(payload, explanation(entry['id']))
            self._assert_closed(payload)
            self.assertEqual(payload['id'], entry['id'])
            self.assertEqual(payload['catalog_id'], entry['id'])
            self.assertEqual(payload['command_preview']['text'], entry['command_preview'])
            self.assertEqual(payload['command_preview']['label'], 'SIMULATED EXAMPLE - not executed')
            self.assertEqual(payload['command_preview']['shell_command'], entry['shell_command'])
            self.assertEqual(payload['simulated_output']['label'], 'SIMULATED OUTPUT - not executed')
            self.assertEqual(payload['simulated_output']['text'], entry['output'])
            self.assertEqual(payload['practice']['prompt'], entry['practice'])
            self.assertEqual(payload['mistakes'], list(entry['mistakes']))
            self.assertEqual(len(payload['levels']['beginner']['reading_order']), 5)
            self.assertEqual(tuple(payload['levels']), ('beginner', 'intermediate', 'advanced'))
            self.assertEqual(len(payload['notices']), 4)
            seen.append(payload['id'])
            found = set(ADDRESS.findall(json.dumps(payload)))
            self.assertTrue(found <= DOC_ADDRESSES)
        self.assertEqual(seen, ['strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'])
        self.assertEqual(len(TOOLS), 7)
        ghidra = explanation('ghidra')
        self.assertIs(ghidra['command_preview']['shell_command'], False)
        self.assertIn('Open a fictional sample', ghidra['command_preview']['text'])
        self.assertIn('192.0.2.10', explanation('nmap')['command_preview']['text'])
        self.assertIn('192.0.2.20', explanation('wireshark')['practice']['better_answer'])
        self.assertIsNone(self.model.received)

    def test_viewing_an_explanation_is_not_permission_and_writes_no_audit(self):
        status = self.client.get('/api/authorization/simulated')
        self.assertEqual(status.status_code, 200, status.text)
        self.assertIs(status.json()['execution_enabled'], False)
        self.assertIs(status.json()['native_execution'], False)
        self.assertEqual(status.json()['q1'], 'BLOCKED')
        self.assertEqual(self._audit_count(), 0)
        before_state = Store(self.path).lesson_study_state()
        before_activity = Store(self.path).lesson_activity()
        for entry in TRACK:
            payload = self.client.get('/api/kali/curriculum/' + entry['id'] + '/explanation').json()
            self._assert_closed(payload)
            self.assertIn('not permission to execute', payload['levels']['advanced']['not_permission'].lower())
            self.assertIn('approval record', json.dumps(payload).lower())
        noted = self.client.post('/api/learning/notes', json={
            'tool_id': 'strings',
            'source': 'kali_curriculum',
            'section_index': 0,
            'note': 'Readable text is a clue, not permission.',
        })
        self.assertEqual(noted.status_code, 201, noted.text)
        self.assertIs(noted.json()['execution_enabled'], False)
        self.assertIs(noted.json()['graded'], False)
        opened = self.client.post('/api/learning/visits', json={
            'tool_id': 'strings', 'source': 'kali_curriculum', 'kind': 'opened',
        })
        self.assertEqual(opened.status_code, 200, opened.text)
        marked = self.client.post('/api/learning/visits', json={
            'tool_id': 'strings', 'source': 'kali_curriculum', 'kind': 'reviewed',
        })
        self.assertEqual(marked.status_code, 200, marked.text)
        self.assertEqual(marked.json()['study_status'], 'walkthrough_marked')
        self.assertIs(marked.json()['mastery'], False)
        self.assertEqual(self._audit_count(), 0)
        state_after_mark = Store(self.path).lesson_study_state()
        activity_after_mark = Store(self.path).lesson_activity()
        again = self.client.get('/api/kali/curriculum/strings/explanation')
        self.assertEqual(again.status_code, 200, again.text)
        self._assert_closed(again.json())
        self.assertEqual(self._audit_count(), 0)
        self.assertEqual(Store(self.path).lesson_study_state(), state_after_mark)
        self.assertEqual(Store(self.path).lesson_activity(), activity_after_mark)
        self.assertNotEqual(state_after_mark, before_state)
        self.assertNotEqual(activity_after_mark, before_activity)
        strings = next(row for row in state_after_mark if row['tool_id'] == 'strings')
        self.assertEqual(strings['open_count'], 1)
        self.assertIsNotNone(strings['reviewed_at'])
        after = self.client.get('/api/authorization/simulated').json()
        self.assertIs(after['execution_enabled'], False)
        self.assertIs(after['native_execution'], False)
        self.assertEqual(after['q1'], 'BLOCKED')
        self.assertEqual(self._audit_count(), 0)
        self.assertIsNone(self.model.received)

    def test_opening_a_catalog_lesson_still_does_not_record_an_open(self):
        for tool in TOOLS:
            lesson = self.client.get('/api/tools/' + tool['id'] + '/lesson')
            self.assertEqual(lesson.status_code, 200, lesson.text)
            body = lesson.json()
            self.assertIs(body['curriculum']['execution_enabled'], False)
            self.assertTrue(body['curriculum']['risk_placeholder'])
            explained = self.client.get('/api/kali/curriculum/' + tool['id'] + '/explanation')
            self.assertEqual(explained.status_code, 200, explained.text)
            self._assert_closed(explained.json())
        overview = self.client.get('/api/learning/overview').json()
        self.assertEqual(overview['status_counts'], {'not_opened': 7, 'opened': 0, 'walkthrough_marked': 0})
        self.assertEqual(overview['next_lesson']['tool_id'], 'strings')
        self.assertIs(overview['permission'], False)
        self.assertEqual(overview['q1'], 'BLOCKED')
        self.assertEqual(Store(self.path).lesson_study_state(), [])
        self.assertEqual(Store(self.path).lesson_activity(), [])
        self.assertEqual(self._audit_count(), 0)
        source = CATALOG_UI.read_text(encoding='utf-8')
        opener = source[source.index('async function openLesson'):source.index('function renderLesson')]
        self.assertNotIn('/api/learning/visits', opener)
        self.assertNotIn('/explanation', opener)
        self.assertIsNone(self.model.received)

    def test_bindings_fail_closed_when_curriculum_examples_drift(self):
        route = _explanation_route()
        calls = []
        for node in ast.walk(route):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    calls.append(func.id)
                elif isinstance(func, ast.Attribute):
                    calls.append(func.attr)
        self.assertFalse(set(calls) & FORBIDDEN_CALLS)
        self.assertIn('explanation', calls)
        strings = BY_ID['strings']
        original = strings['command_preview']
        strings['command_preview'] = 'strings -a /etc/passwd'
        try:
            with self.assertRaises(ValueError):
                explanation('strings')
            response = self.client.get('/api/kali/curriculum/strings/explanation')
            self.assertEqual(response.status_code, 409)
            self.assertNotIn('/etc/passwd', response.text)
            self.assertNotIn('strings -a /etc/passwd', response.text)
            self.assertEqual(self._audit_count(), 0)
        finally:
            strings['command_preview'] = original
        restored = self.client.get('/api/kali/curriculum/strings/explanation')
        self.assertEqual(restored.status_code, 200, restored.text)
        self.assertEqual(restored.json()['command_preview']['text'], original)
        self._assert_closed(restored.json())
        ghidra = BY_ID['ghidra']
        shell = ghidra['shell_command']
        ghidra['shell_command'] = True
        try:
            with self.assertRaises(ValueError):
                explanation('ghidra')
            response = self.client.get('/api/kali/curriculum/ghidra/explanation')
            self.assertEqual(response.status_code, 409)
            self.assertNotIn('shell_command', response.json())
        finally:
            ghidra['shell_command'] = shell
        self.assertIs(explanation('ghidra')['command_preview']['shell_command'], False)
        self.assertIs(self.client.get('/api/kali/curriculum/ghidra/explanation').json()['command_preview']['shell_command'], False)

    def test_route_source_imports_no_runner(self):
        tree = ast.parse(ROUTE_PATH.read_text(encoding='utf-8'))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        self.assertIn('curriculum_explanations', imported)
        for name in imported:
            self.assertFalse(set(name.split('.')) & {'subprocess', 'socket', 'paramiko', 'laboratory'})
        ui = Path('static/kali-curriculum.js').read_text(encoding='utf-8')
        self.assertIn("/explanation", ui)
        self.assertIn('shell_command===false', ui)
        self.assertNotIn('subprocess', ui)
        self.assertNotIn('/api/authorization', ui)


def _explanation_route():
    tree = ast.parse(ROUTE_PATH.read_text(encoding='utf-8'))
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name != 'router':
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.FunctionDef) and child.name == 'curriculum_explanation':
                return child
    raise AssertionError('curriculum explanation route was not found')


if __name__ == '__main__':
    unittest.main()
