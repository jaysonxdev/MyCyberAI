"""Fixture tests for the simulated Kali curriculum and local study notes.

No process, socket, SSH client, or model call is part of this module.
"""
import ast
import re
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.catalog import TOOLS
from mycyberai.config import Settings
from mycyberai.kali_curriculum import RISK_CLASSES, TRACK, catalog_hooks, tool_card
from mycyberai.lessons import tool_lesson
from mycyberai.storage import Store

DOC_ADDRESSES = {'192.0.2.0', '192.0.2.10', '192.0.2.20'}
FORBIDDEN_PREVIEW = ('sudo', 'wget', 'curl', 'bash', 'powershell', 'hydra', 'msfconsole', 'nc ', 'nmap -A', '--script', 'ssh ')


class FakeModel:
    received = None

    async def status(self):
        return True

    async def stream(self, messages):
        self.received = messages
        yield 'unused'


class CurriculumTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'notes.sqlite3')
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=self.path), self.model))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def test_track_hooks_every_catalog_tool_without_execution(self):
        index = self.client.get('/api/kali/curriculum').json()
        self.assertFalse(index['execution_enabled'])
        self.assertFalse(index['native_execution'])
        self.assertTrue(index['simulation'])
        self.assertEqual(index['q1'], 'BLOCKED')
        self.assertEqual([tool['id'] for tool in index['tools']], [entry['id'] for entry in TRACK])
        self.assertEqual(index['catalog_hooks'], catalog_hooks())
        self.assertEqual(set(index['catalog_hooks']), {tool['id'] for tool in TOOLS})
        self.assertEqual([tool['order'] for tool in index['tools']], list(range(1, len(TOOLS) + 1)))
        orders = [tool['order'] for tool in index['tools']]
        self.assertEqual(orders, sorted(orders))
        self.assertIsNone(self.model.received)

    def test_previous_and_next_follow_track_order(self):
        ids = [entry['id'] for entry in TRACK]
        self.assertEqual(ids, [
            'strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'])
        index = self.client.get('/api/kali/curriculum').json()
        self.assertEqual([tool['id'] for tool in index['tools']], ids)
        for index_no, tool in enumerate(index['tools']):
            card = self.client.get('/api/kali/curriculum/' + tool['id']).json()
            previous_id = ids[index_no - 1] if index_no else None
            next_id = ids[index_no + 1] if index_no + 1 < len(ids) else None
            self.assertEqual(tool['previous_id'], previous_id)
            self.assertEqual(tool['next_id'], next_id)
            self.assertEqual(card['previous_id'], previous_id)
            self.assertEqual(card['next_id'], next_id)
            self.assertEqual(card['order'], index_no + 1)
            self.assertEqual(card['track_count'], len(ids))
            self.assertNotIn('score', card)
            self.assertNotIn('graded', card)
            self.assertNotIn('mastery', card)
            self.assertFalse(card['execution_enabled'])
            self.assertFalse(card['native_execution'])
            self.assertEqual(Store(self.path).lesson_activity(), [])
        self.assertIsNone(tool_card('strings')['previous_id'])
        self.assertEqual(tool_card('strings')['next_id'], 'yara')
        self.assertIsNone(tool_card('nmap')['next_id'])
        self.assertEqual(tool_card('nmap')['previous_id'], 'wireshark')
        self.assertEqual(tool_card('ghidra')['previous_id'], 'binwalk')
        self.assertEqual(tool_card('ghidra')['next_id'], 'volatility')
        self.assertFalse(tool_card('ghidra')['command_preview']['shell_command'])
        self.assertIsNone(self.model.received)

    def test_each_card_is_a_labeled_simulation_with_a_stop_step(self):
        for tool in TOOLS:
            card = self.client.get('/api/kali/curriculum/' + tool['id']).json()
            self.assertFalse(card['execution_enabled'])
            self.assertFalse(card['native_execution'])
            self.assertTrue(card['simulation'])
            self.assertEqual(card['catalog_id'], tool['id'])
            self.assertEqual(card['command_preview']['label'], 'SIMULATED EXAMPLE - not executed')
            self.assertEqual(card['simulated_output']['label'], 'SIMULATED OUTPUT - not executed')
            self.assertTrue(card['risk']['placeholder'])
            self.assertFalse(card['risk']['live_assessment'])
            self.assertIn(card['risk']['class'], RISK_CLASSES)
            self.assertEqual(card['practice'], tool_lesson(tool['id'])['sections'][-1]['question'])
            self.assertEqual(card['workflow'][-1]['id'], 'stop')
            self.assertIn('nothing to kill', card['workflow'][-1]['explanation'])
            if card['command_preview']['shell_command']:
                self.assertEqual(card['command_preview']['text'], ' '.join(part['token'] for part in card['command_preview']['tokens']))
            else:
                self.assertGreater(len(card['command_preview']['tokens']), 0)
            self.assertEqual(card['simulated_output']['text'], '\n'.join(line['line'] for line in card['simulated_output']['lines']))
            lesson = self.client.get('/api/tools/' + tool['id'] + '/lesson').json()
            self.assertEqual(lesson['curriculum']['id'], tool['id'])
            self.assertFalse(lesson['curriculum']['execution_enabled'])
            self.assertTrue(lesson['curriculum']['risk_placeholder'])
        self.assertEqual(self.client.get('/api/kali/curriculum/unknown').status_code, 404)
        self.assertIsNone(self.model.received)

    def test_safety_design_stays_offline_and_text_has_no_live_commands(self):
        safety = self.client.get('/api/kali/curriculum/safety').json()
        self.assertEqual(safety['status'], 'DESIGN_ONLY')
        self.assertFalse(safety['execution_enabled'])
        self.assertFalse(safety['native_execution'])
        self.assertEqual(safety['q1'], 'BLOCKED')
        for key in ('approvals', 'audit_logs', 'timeouts', 'emergency_stop', 'output_explanation', 'catalog_hooks'):
            self.assertGreater(len(safety[key]), 40)
        blob = []
        for entry in TRACK:
            for value in entry.values():
                blob.append(value if isinstance(value, str) else repr(value))
        found = set(re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', '\n'.join(blob)))
        self.assertIn('192.0.2.10', found)
        self.assertTrue(found <= DOC_ADDRESSES)
        for card in (tool_card(tool['id']) for tool in TOOLS):
            preview = card['command_preview']['text']
            lowered = preview.lower()
            for word in FORBIDDEN_PREVIEW:
                self.assertNotIn(word, lowered)
            self.assertNotIn('ssh', [part['token'] for part in card['command_preview']['tokens']])
            for mark in ('|', '&', '$', '`', '\n'):
                self.assertNotIn(mark, preview)
        imported = []
        for relative in ('mycyberai/kali_curriculum.py', 'mycyberai/lesson_progress.py', 'mycyberai/storage.py'):
            tree = ast.parse(Path(relative).read_text(encoding='utf-8-sig'))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.append(node.module)
        self.assertFalse(any(name.split('.')[0] in {'subprocess', 'socket', 'paramiko'} for name in imported))

    def test_notes_persist_and_do_not_grade_or_execute(self):
        created = self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'catalog_lesson', 'section_index': 4,
            'note': 'A filename in the output is not proof. nmap -sV 192.0.2.10 stays text.',
        })
        self.assertEqual(created.status_code, 201, created.text)
        row = created.json()
        self.assertFalse(row['execution_enabled'])
        self.assertFalse(row['graded'])
        self.assertEqual(row['section_title'], 'Practice exercise')
        self.assertIn('nmap -sV', row['note'])
        curriculum = self.client.post('/api/learning/notes', json={
            'tool_id': ' nmap ', 'source': 'kali_curriculum', 'section_index': 4,
            'note': 'Nothing was contacted.',
        })
        self.assertEqual(curriculum.status_code, 201, curriculum.text)
        self.assertEqual(curriculum.json()['section_title'], 'Stop')
        listed = self.client.get('/api/learning/notes').json()
        self.assertFalse(listed['graded'])
        self.assertEqual([note['tool_id'] for note in listed['notes']], ['nmap', 'strings'])
        only = self.client.get('/api/learning/notes', params={'tool_id': 'strings'}).json()['notes']
        self.assertEqual(len(only), 1)
        progress = self.client.get('/api/learning/progress').json()
        self.assertFalse(progress['mastery_claimed'])
        self.assertFalse(progress['graded'])
        self.assertEqual(progress['note_count'], 2)
        strings = next(item for item in progress['tools'] if item['tool_id'] == 'strings')
        self.assertEqual(strings['notes'], 1)
        self.assertFalse(strings['mastery'])
        with TestClient(create_app(Settings(database=self.path), self.model)) as restarted:
            again = restarted.get('/api/learning/notes', params={'tool_id': 'nmap'}).json()['notes']
            self.assertEqual(again[0]['note'], 'Nothing was contacted.')
        ident = self.client.post('/api/conversations', json={'mode': 'teacher'}).json()['id']
        self.assertTrue(self.client.delete(f'/api/conversations/{ident}').status_code in (200, 204))
        self.assertEqual(self.client.get('/api/learning/progress').json()['note_count'], 2)
        self.assertIsNone(self.model.received)

    def test_bad_notes_are_refused_and_history_is_not_trimmed(self):
        self.assertEqual(self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'catalog_lesson', 'section_index': 0, 'note': '   ',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'live', 'section_index': 0, 'note': 'no',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'catalog_lesson', 'section_index': 9, 'note': 'no',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/notes', json={
            'tool_id': 'missing', 'source': 'catalog_lesson', 'section_index': 0, 'note': 'no',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'catalog_lesson', 'section_index': 0, 'note': 'no', 'command': 'id',
        }).status_code, 422)
        self.assertEqual(self.client.get('/api/learning/notes', params={'tool_id': 'missing'}).status_code, 422)
        for index in range(200):
            response = self.client.post('/api/learning/notes', json={
                'tool_id': 'yara', 'source': 'kali_curriculum', 'section_index': index % 5,
                'note': f'study note {index}',
            })
            self.assertEqual(response.status_code, 201, response.text)
        full = self.client.post('/api/learning/notes', json={
            'tool_id': 'yara', 'source': 'kali_curriculum', 'section_index': 0, 'note': 'one more',
        })
        self.assertEqual(full.status_code, 409)
        self.assertIn('Nothing was deleted', full.text)
        self.assertEqual(self.client.get('/api/learning/progress').json()['note_count'], 200)
        self.assertTrue(self.client.get('/api/learning/notes', params={'limit': 1}).json()['notes'][0]['note'].startswith('study note'))

    def test_existing_database_gains_notes_without_losing_chats(self):
        path = str(Path(self.temp.name) / 'legacy.sqlite3')
        with closing(sqlite3.connect(path)) as db:
            db.executescript('''
                CREATE TABLE conversations (id TEXT PRIMARY KEY, title TEXT NOT NULL, mode TEXT NOT NULL,
                  created_at TEXT, updated_at TEXT);
                CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT,
                  role TEXT, content TEXT, status TEXT, created_at TEXT);
                INSERT INTO conversations VALUES ('old','Kept','teacher','before','before');
                INSERT INTO messages VALUES (1,'old','user','Keep my message','complete','before');
            ''')
        store = Store(path)
        store.initialize()
        store.initialize()
        self.assertEqual(store.get('old')['messages'][0]['content'], 'Keep my message')
        saved = store.append_lesson_note('binwalk', 'catalog_lesson', 0, 'A pattern is a clue.')
        self.assertEqual(saved['tool_id'], 'binwalk')
        self.assertEqual(len(store.lesson_notes('binwalk')), 1)
        state, logged = store.record_lesson_visit('binwalk', 'kali_curriculum', 'opened')
        self.assertTrue(logged)
        self.assertEqual(state['open_count'], 1)
        self.assertIsNone(state['reviewed_at'])
        self.assertEqual(store.get('old')['messages'][0]['content'], 'Keep my message')
        with self.assertRaises(ValueError):
            store.record_lesson_visit('binwalk', 'catalog_lesson', 'opened')
        with self.assertRaises(ValueError):
            store.record_lesson_visit('binwalk', 'kali_curriculum', 'executed')

    def test_reading_log_tracks_opens_and_walkthroughs_without_grading(self):
        before = self.client.get('/api/learning/progress').json()
        self.assertFalse(before['graded'])
        self.assertFalse(before['mastery_claimed'])
        self.assertFalse(before['execution_enabled'])
        self.assertFalse(before['native_execution'])
        self.assertIn('not a grade', before['study_meaning'])
        self.assertNotIn('score', before)
        self.assertEqual(before['opened_count'], 0)
        self.assertEqual(before['walkthrough_marked_count'], 0)
        self.assertTrue(all(tool['study_status'] == 'not_opened' and tool['open_count'] == 0 for tool in before['tools']))
        noted = self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'kali_curriculum', 'section_index': 0,
            'note': 'Readable text is a clue, not proof.',
        })
        self.assertEqual(noted.status_code, 201, noted.text)
        after_note = self.client.get('/api/learning/progress').json()
        strings = next(tool for tool in after_note['tools'] if tool['tool_id'] == 'strings')
        self.assertEqual(strings['study_status'], 'not_opened')
        self.assertEqual(strings['notes'], 1)
        self.assertFalse(strings['mastery'])
        self.assertFalse(strings['graded'])
        opened = self.client.post('/api/learning/visits', json={
            'tool_id': ' strings ', 'source': 'kali_curriculum', 'kind': 'opened',
        })
        self.assertEqual(opened.status_code, 200, opened.text)
        body = opened.json()
        self.assertEqual(body['study_status'], 'opened')
        self.assertEqual(body['open_count'], 1)
        self.assertTrue(body['activity_logged'])
        self.assertFalse(body['history_full'])
        self.assertIsNone(body['reviewed_at'])
        self.assertFalse(body['graded'])
        self.assertFalse(body['mastery'])
        self.assertFalse(body['execution_enabled'])
        self.assertFalse(body['native_execution'])
        self.assertNotIn('score', body)
        again = self.client.post('/api/learning/visits', json={
            'tool_id': 'strings', 'source': 'kali_curriculum', 'kind': 'opened',
        })
        self.assertEqual(again.json()['open_count'], 2)
        self.assertEqual(again.json()['study_status'], 'opened')
        marked = self.client.post('/api/learning/visits', json={
            'tool_id': 'strings', 'source': 'kali_curriculum', 'kind': 'reviewed',
        })
        self.assertEqual(marked.status_code, 200, marked.text)
        self.assertEqual(marked.json()['study_status'], 'walkthrough_marked')
        self.assertEqual(marked.json()['open_count'], 2)
        self.assertIsNotNone(marked.json()['reviewed_at'])
        self.assertFalse(marked.json()['mastery'])
        revisited = self.client.post('/api/learning/visits', json={
            'tool_id': 'strings', 'source': 'kali_curriculum', 'kind': 'opened',
        })
        self.assertEqual(revisited.json()['study_status'], 'walkthrough_marked')
        self.assertEqual(revisited.json()['open_count'], 3)
        progress = self.client.get('/api/learning/progress').json()
        strings = next(tool for tool in progress['tools'] if tool['tool_id'] == 'strings')
        self.assertEqual(strings['study_status'], 'walkthrough_marked')
        self.assertEqual(strings['notes'], 1)
        self.assertEqual(progress['opened_count'], 1)
        self.assertEqual(progress['walkthrough_marked_count'], 1)
        self.assertFalse(progress['mastery_claimed'])
        history = self.client.get('/api/learning/history').json()
        self.assertFalse(history['graded'])
        self.assertFalse(history['mastery_claimed'])
        self.assertFalse(history['execution_enabled'])
        self.assertEqual(history['events'][0]['kind'], 'opened')
        self.assertEqual(history['events'][0]['title'], 'GNU strings')
        self.assertFalse(history['events'][0]['mastery'])
        kinds = [event['kind'] for event in history['events']]
        self.assertEqual(kinds.count('opened'), 3)
        self.assertEqual(kinds.count('reviewed'), 1)
        self.assertEqual(kinds.count('note'), 1)
        note = next(event for event in history['events'] if event['kind'] == 'note')
        self.assertEqual(note['section_title'], 'Preview the fixed example')
        self.assertIn('clue', note['note'])
        self.assertFalse(note['graded'])
        ident = self.client.post('/api/conversations', json={'mode': 'teacher'}).json()['id']
        self.assertIn(self.client.delete(f'/api/conversations/{ident}').status_code, (200, 204))
        with TestClient(create_app(Settings(database=self.path), self.model)) as restarted:
            kept = restarted.get('/api/learning/progress').json()
            strings = next(tool for tool in kept['tools'] if tool['tool_id'] == 'strings')
            self.assertEqual(strings['study_status'], 'walkthrough_marked')
            self.assertEqual(strings['open_count'], 3)
            self.assertEqual(strings['notes'], 1)
        self.assertIsNone(self.model.received)

    def test_walkthrough_mark_can_be_first_and_still_is_not_a_grade(self):
        marked = self.client.post('/api/learning/visits', json={
            'tool_id': 'yara', 'source': 'kali_curriculum', 'kind': 'reviewed',
        })
        self.assertEqual(marked.status_code, 200, marked.text)
        body = marked.json()
        self.assertEqual(body['study_status'], 'walkthrough_marked')
        self.assertEqual(body['open_count'], 1)
        self.assertIsNotNone(body['opened_at'])
        self.assertFalse(body['mastery'])
        self.assertFalse(body['graded'])
        opened = self.client.post('/api/learning/visits', json={
            'tool_id': 'yara', 'source': 'kali_curriculum', 'kind': 'opened',
        })
        self.assertEqual(opened.json()['open_count'], 2)
        self.assertEqual(opened.json()['study_status'], 'walkthrough_marked')
        noted = self.client.post('/api/learning/notes', json={
            'tool_id': 'yara', 'source': 'catalog_lesson', 'section_index': 1, 'note': 'A match is not a verdict.',
        })
        self.assertEqual(noted.status_code, 201, noted.text)
        yara = next(tool for tool in self.client.get('/api/learning/progress').json()['tools'] if tool['tool_id'] == 'yara')
        self.assertEqual(yara['study_status'], 'walkthrough_marked')
        self.assertEqual(yara['notes'], 1)
        self.assertEqual(yara['open_count'], 2)
        catalog_note = next(event for event in self.client.get('/api/learning/history').json()['events'] if event['kind'] == 'note')
        self.assertEqual(catalog_note['source'], 'catalog_lesson')
        self.assertEqual(catalog_note['title'], 'YARA')

    def test_reading_log_rejects_commands_and_does_not_drop_history(self):
        self.assertEqual(self.client.post('/api/learning/visits', json={
            'tool_id': 'nmap', 'source': 'kali_curriculum', 'kind': 'executed',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/visits', json={
            'tool_id': 'nmap', 'source': 'catalog_lesson', 'kind': 'opened',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/visits', json={
            'tool_id': 'missing', 'source': 'kali_curriculum', 'kind': 'opened',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/visits', json={
            'tool_id': 'nmap', 'source': 'kali_curriculum', 'kind': 'opened', 'command': 'nmap -sV 192.0.2.10',
        }).status_code, 422)
        self.assertEqual(self.client.post('/api/learning/visits', json={
            'tool_id': 'nmap', 'source': 'kali_curriculum', 'kind': '   ',
        }).status_code, 422)
        self.assertEqual(self.client.get('/api/learning/history', params={'limit': 0}).status_code, 422)
        self.assertEqual(self.client.get('/api/learning/history', params={'limit': 201}).status_code, 422)
        self.assertEqual(self.client.get('/api/learning/progress').json()['opened_count'], 0)
        store = Store(self.path)
        for _ in range(200):
            state, logged = store.record_lesson_visit('volatility', 'kali_curriculum', 'opened')
            self.assertTrue(logged)
        self.assertEqual(state['open_count'], 200)
        self.assertEqual(len(store.lesson_activity(limit=200)), 200)
        overflow = self.client.post('/api/learning/visits', json={
            'tool_id': 'volatility', 'source': 'kali_curriculum', 'kind': 'opened',
        })
        self.assertEqual(overflow.status_code, 200, overflow.text)
        body = overflow.json()
        self.assertTrue(body['history_full'])
        self.assertFalse(body['activity_logged'])
        self.assertEqual(body['open_count'], 201)
        self.assertEqual(body['study_status'], 'opened')
        self.assertFalse(body['graded'])
        self.assertFalse(body['mastery'])
        marked = self.client.post('/api/learning/visits', json={
            'tool_id': 'volatility', 'source': 'kali_curriculum', 'kind': 'reviewed',
        })
        self.assertTrue(marked.json()['history_full'])
        self.assertEqual(marked.json()['study_status'], 'walkthrough_marked')
        self.assertEqual(marked.json()['open_count'], 201)
        self.assertEqual(len(Store(self.path).lesson_activity(limit=200)), 200)
        noted = self.client.post('/api/learning/notes', json={
            'tool_id': 'volatility', 'source': 'kali_curriculum', 'section_index': 4,
            'note': 'The snapshot in the lesson is fiction.',
        })
        self.assertEqual(noted.status_code, 201, noted.text)
        self.assertEqual(self.client.get('/api/learning/progress').json()['note_count'], 1)
        self.assertIsNone(self.model.received)

    def _assert_no_score(self, value):
        if isinstance(value, dict):
            self.assertNotIn('score', value)
            for item in value.values():
                self._assert_no_score(item)
        elif isinstance(value, list):
            for item in value:
                self._assert_no_score(item)

    def _assert_study_history(self, overview):
        self.assertFalse(overview['graded'])
        self.assertFalse(overview['mastery'])
        self.assertFalse(overview['mastery_claimed'])
        self.assertFalse(overview['execution_enabled'])
        self.assertFalse(overview['native_execution'])
        self.assertFalse(overview['permission'])
        self.assertEqual(overview['q1'], 'BLOCKED')
        self.assertTrue(overview['study_history'])
        meaning = overview['study_meaning']
        self.assertIn('study history', meaning)
        self.assertIn('not a grade', meaning)
        self.assertIn('not mastery', meaning)
        self.assertIn('not permission', meaning)
        self._assert_no_score(overview)
        counts = overview['status_counts']
        self.assertEqual(
            counts['not_opened'] + counts['opened'] + counts['walkthrough_marked'],
            overview['lesson_count'])
        self.assertEqual(overview['lesson_count'], len(TRACK))
        self.assertEqual([entry['id'] for entry in TRACK], [
            'strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'])
        self.assertEqual(set(overview['note_counts'][index]['tool_id'] for index in range(len(TRACK))), {tool['id'] for tool in TOOLS})
        self.assertEqual([row['tool_id'] for row in overview['note_counts']], [entry['id'] for entry in TRACK])
        self.assertEqual(overview['note_count'], sum(row['notes'] for row in overview['note_counts']))
        for row in overview['note_counts']:
            self.assertFalse(row['graded'])
            self.assertFalse(row['mastery'])
            self.assertIn(row['study_status'], ('not_opened', 'opened', 'walkthrough_marked'))
            self.assertIsInstance(row['title'], str)
            self.assertNotEqual(row['title'].strip(), '')
            self.assertIsInstance(row['notes'], int)
            self.assertNotIn('score', row)
        if overview['track_walkthroughs_marked']:
            self.assertIsNone(overview['next_lesson'])
            self.assertEqual(overview['recommendation'], 'walkthroughs_marked')
            self.assertEqual(counts['walkthrough_marked'], overview['lesson_count'])
            return
        nxt = overview['next_lesson']
        self.assertFalse(nxt['graded'])
        self.assertFalse(nxt['mastery'])
        self.assertEqual(nxt['study_status'], overview['recommendation'])
        self.assertIn(overview['recommendation'], ('not_opened', 'opened'))
        self.assertEqual(nxt['tool_id'], TRACK[nxt['order'] - 1]['id'])

    def _visit(self, tool_id, kind):
        response = self.client.post('/api/learning/visits', json={
            'tool_id': tool_id, 'source': 'kali_curriculum', 'kind': kind,
        })
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertFalse(body['graded'])
        self.assertFalse(body['mastery'])
        self.assertNotIn('score', body)
        return body

    def test_study_overview_recommends_the_next_lesson_without_opening_it(self):
        overview = self.client.get('/api/learning/overview').json()
        progress = self.client.get('/api/learning/progress').json()
        self.assertEqual(progress['overview'], overview)
        self.assertNotIn('score', progress)
        self._assert_study_history(overview)
        self.assertEqual(overview['status_counts'], {'not_opened': 7, 'opened': 0, 'walkthrough_marked': 0})
        self.assertEqual(overview['note_count'], 0)
        self.assertEqual(overview['recommendation'], 'not_opened')
        self.assertEqual(overview['next_lesson']['tool_id'], 'strings')
        self.assertEqual(overview['next_lesson']['title'], 'GNU strings')
        self.assertNotEqual(overview['next_lesson']['tool_id'], TOOLS[0]['id'])
        progress_by_id = {tool['tool_id']: tool for tool in progress['tools']}
        for row in overview['note_counts']:
            self.assertEqual(row['study_status'], progress_by_id[row['tool_id']]['study_status'])
            self.assertEqual(row['notes'], progress_by_id[row['tool_id']]['notes'])
            self.assertEqual(row['title'], progress_by_id[row['tool_id']]['title'])
        volatility = next(row for row in overview['note_counts'] if row['tool_id'] == 'volatility')
        self.assertEqual(volatility['title'], 'Volatility 3')
        self.assertEqual(volatility['notes'], 0)
        self.assertEqual(volatility['study_status'], 'not_opened')
        self.assertNotIn('0', volatility['title'])
        self.assertEqual(self.client.post('/api/learning/overview', json={'command': 'id'}).status_code, 405)
        for tool in TOOLS:
            lesson = self.client.get('/api/tools/' + tool['id'] + '/lesson')
            self.assertEqual(lesson.status_code, 200, lesson.text)
            self.assertFalse(lesson.json()['curriculum']['execution_enabled'])
        self.assertEqual(Store(self.path).lesson_study_state(), [])
        self.assertEqual(Store(self.path).lesson_activity(), [])
        noted = self.client.post('/api/learning/notes', json={
            'tool_id': 'strings', 'source': 'catalog_lesson', 'section_index': 0,
            'note': 'A filename is a clue, not proof.',
        })
        self.assertEqual(noted.status_code, 201, noted.text)
        after_note = self.client.get('/api/learning/overview').json()
        self._assert_study_history(after_note)
        self.assertEqual(after_note['status_counts']['not_opened'], 7)
        self.assertEqual(after_note['note_count'], 1)
        self.assertEqual(after_note['next_lesson']['tool_id'], 'strings')
        self.assertEqual(next(row['notes'] for row in after_note['note_counts'] if row['tool_id'] == 'strings'), 1)
        self._visit('yara', 'opened')
        after_yara = self.client.get('/api/learning/overview').json()
        self._assert_study_history(after_yara)
        self.assertEqual(after_yara['status_counts'], {'not_opened': 6, 'opened': 1, 'walkthrough_marked': 0})
        self.assertEqual(after_yara['recommendation'], 'not_opened')
        self.assertEqual(after_yara['next_lesson']['tool_id'], 'strings')
        self.assertEqual(next(row['study_status'] for row in after_yara['note_counts'] if row['tool_id'] == 'yara'), 'opened')
        self.assertEqual(next(row['study_status'] for row in after_yara['note_counts'] if row['tool_id'] == 'strings'), 'not_opened')
        self.assertEqual(next(row['notes'] for row in after_yara['note_counts'] if row['tool_id'] == 'volatility'), 0)
        self.assertEqual(self.client.get('/api/learning/progress').json()['opened_count'], 1)
        for entry in TRACK:
            if entry['id'] != 'yara':
                self._visit(entry['id'], 'opened')
        opened = self.client.get('/api/learning/overview').json()
        self._assert_study_history(opened)
        self.assertEqual(opened['status_counts'], {'not_opened': 0, 'opened': 7, 'walkthrough_marked': 0})
        self.assertEqual(opened['recommendation'], 'opened')
        self.assertEqual(opened['next_lesson']['tool_id'], 'strings')
        self.assertEqual(opened['next_lesson']['study_status'], 'opened')
        self._visit('strings', 'reviewed')
        marked = self.client.get('/api/learning/overview').json()
        self._assert_study_history(marked)
        self.assertEqual(marked['status_counts'], {'not_opened': 0, 'opened': 6, 'walkthrough_marked': 1})
        self.assertEqual(marked['recommendation'], 'opened')
        self.assertEqual(marked['next_lesson']['tool_id'], 'yara')
        progress = self.client.get('/api/learning/progress').json()
        self.assertEqual(progress['opened_count'], 7)
        self.assertEqual(progress['walkthrough_marked_count'], 1)
        self.assertEqual(progress['overview']['status_counts']['opened'], 6)
        for entry in TRACK:
            if entry['id'] != 'strings':
                self._visit(entry['id'], 'reviewed')
        done = self.client.get('/api/learning/overview').json()
        self._assert_study_history(done)
        self.assertTrue(done['track_walkthroughs_marked'])
        self.assertEqual(done['status_counts'], {'not_opened': 0, 'opened': 0, 'walkthrough_marked': 7})
        extra = self.client.post('/api/learning/notes', json={
            'tool_id': 'nmap', 'source': 'kali_curriculum', 'section_index': 4,
            'note': 'An open port in the fiction is not permission to scan.',
        })
        self.assertEqual(extra.status_code, 201, extra.text)
        final = self.client.get('/api/learning/overview').json()
        self._assert_study_history(final)
        self.assertTrue(final['track_walkthroughs_marked'])
        self.assertEqual(final['note_count'], 2)
        nmap = next(tool for tool in self.client.get('/api/learning/progress').json()['tools'] if tool['tool_id'] == 'nmap')
        self.assertEqual(nmap['study_status'], 'walkthrough_marked')
        self.assertEqual(nmap['notes'], 1)
        self.assertFalse(nmap['graded'])
        self.assertFalse(nmap['mastery'])
        refused = self.client.post('/api/learning/visits', json={
            'tool_id': 'nmap', 'source': 'kali_curriculum', 'kind': 'opened', 'command': 'nmap -sV 192.0.2.10',
        })
        self.assertEqual(refused.status_code, 422)
        self.assertTrue(self.client.get('/api/learning/overview').json()['track_walkthroughs_marked'])
        self.assertIsNone(self.model.received)

    def test_overview_does_not_skip_an_earlier_unopened_lesson(self):
        marked = self._visit('ghidra', 'reviewed')
        self.assertEqual(marked['study_status'], 'walkthrough_marked')
        self.assertFalse(marked['mastery'])
        overview = self.client.get('/api/learning/overview').json()
        self._assert_study_history(overview)
        self.assertEqual(overview['status_counts'], {'not_opened': 6, 'opened': 0, 'walkthrough_marked': 1})
        self.assertEqual(overview['recommendation'], 'not_opened')
        self.assertEqual(overview['next_lesson']['tool_id'], 'strings')
        progress = self.client.get('/api/learning/progress').json()
        self.assertEqual(progress['opened_count'], 1)
        self.assertEqual(progress['walkthrough_marked_count'], 1)
        self.assertEqual(progress['overview']['status_counts']['opened'], 0)
        noted = self.client.post('/api/learning/notes', json={
            'tool_id': 'ghidra', 'source': 'kali_curriculum', 'section_index': 2,
            'note': 'A decompiler line is a hypothesis.',
        })
        self.assertEqual(noted.status_code, 201, noted.text)
        ghidra = next(tool for tool in self.client.get('/api/learning/progress').json()['tools'] if tool['tool_id'] == 'ghidra')
        self.assertEqual(ghidra['study_status'], 'walkthrough_marked')
        self.assertEqual(ghidra['notes'], 1)
        self.assertEqual(self.client.get('/api/learning/overview').json()['next_lesson']['tool_id'], 'strings')
        self._visit('strings', 'opened')
        moved = self.client.get('/api/learning/overview').json()
        self._assert_study_history(moved)
        self.assertEqual(moved['next_lesson']['tool_id'], 'yara')
        self.assertEqual(moved['next_lesson']['study_status'], 'not_opened')
        self.assertEqual(moved['status_counts'], {'not_opened': 5, 'opened': 1, 'walkthrough_marked': 1})
        self.assertIsNone(self.model.received)

    def test_native_q1_stays_refused_on_this_host(self):
        from mycyberai.tutor.q1_native import Native
        from types import SimpleNamespace
        from unittest.mock import patch
        with patch('mycyberai.tutor.q1_native.os', SimpleNamespace(name='posix')):
            with self.assertRaises(PermissionError) as caught:
                Native()
        self.assertEqual(str(caught.exception), 'Windows Q1 unavailable')


if __name__ == '__main__':
    unittest.main()
