import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import MODES, TEACHER_COMMANDS
from mycyberai.storage import Store
try:
    from test_app import FakeModel
except ImportError:
    from tests.test_app import FakeModel

class TutorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.settings=Settings(database=str(Path(self.temp.name)/'tutor.sqlite3'))
        self.model=FakeModel()
        self.client=TestClient(create_app(self.settings,self.model))
        self.client.__enter__()
        # Model fallback contract only; unmocked authored routing remains in protected acceptance.
        self.enterContext(patch.object(self.client.app.state.teaching.adaptive_engine, "process_turn", return_value={"handled": False}))

    def tearDown(self):
        self.client.__exit__(None,None,None)
        self.temp.cleanup()
    def create(self, **values):
        response=self.client.post('/api/conversations',json=values)
        self.assertEqual(response.status_code,201)
        return response.json()
    def send(self, ident, message):
        response=self.client.post(f'/api/conversations/{ident}/messages',json={'message':message})
        self.assertEqual(response.status_code,200)
        self.assertEqual(json.loads(response.text.splitlines()[-1])['type'],'done')
    def test_default_and_selected_level_survive_restart(self):
        default=self.create()
        self.assertEqual(default['teaching_level'],'beginner')
        for level in ('beginner','intermediate','advanced'):
            with self.subTest(level=level):
                c=self.create(teaching_level=level)
                self.send(c['id'],'Explain a firewall')
                self.assertIn('Selected teaching level: '+level,self.model.received[0]['content'])
                with TestClient(create_app(self.settings,self.model)) as restarted:
                    self.assertEqual(restarted.get('/api/conversations/'+c['id']).json()['teaching_level'],level)
    def test_level_change_is_per_conversation_and_keeps_messages(self):
        a=self.create();b=self.create()
        self.send(a['id'],'TCP')
        before=self.client.get('/api/conversations/'+a['id']).json()
        changed=self.client.patch(f"/api/conversations/{a['id']}/level",json={'teaching_level':'advanced'}).json()
        self.assertEqual(changed['messages'],before['messages'])
        self.assertEqual(changed['title'],before['title'])
        self.assertEqual(changed['mode'],'teacher')
        self.assertEqual(changed['teaching_level'],'advanced')
        self.assertEqual(self.client.get('/api/conversations/'+b['id']).json()['teaching_level'],'beginner')
        self.send(a['id'],'Explain again')
        self.assertIn('Selected teaching level: advanced',self.model.received[0]['content'])
    def test_all_commands_are_guidance_and_original_text_is_saved(self):
        c=self.create()
        self.send(c['id'],'Explain a firewall')
        for command in TEACHER_COMMANDS:
            with self.subTest(command=command):
                self.send(c['id'],'  '+command.upper()+'  ')
                self.assertIn(TEACHER_COMMANDS[command],self.model.received[0]['content'])
                self.assertEqual(self.model.received[-1]['content'],command.upper())
                messages=self.client.get('/api/conversations/'+c['id']).json()['messages']
                self.assertEqual(messages[-2]['content'],command.upper())
                self.assertIn('Do not automatically append comprehension questions',self.model.received[0]['content'])
    def test_research_prompt_is_unchanged_at_every_level(self):
        for level in ('beginner','intermediate','advanced'):
            c=self.create(mode='research',teaching_level=level)
            self.send(c['id'],'x.x')
            self.assertTrue(self.model.received[0]['content'].startswith(MODES['research']))
            self.assertIn('Host-clock observation',self.model.received[0]['content'])
    def test_bad_levels_missing_conversation_and_legacy_command(self):
        c=self.create()
        for bad in ('expert','',None,1):
            self.assertEqual(self.client.post('/api/conversations',json={'teaching_level':bad}).status_code,422)
            self.assertEqual(self.client.patch(f"/api/conversations/{c['id']}/level",json={'teaching_level':bad}).status_code,422)
        self.assertEqual(self.client.patch('/api/conversations/missing/level',json={'teaching_level':'advanced'}).status_code,404)
        self.assertEqual(self.client.post('/chat',json={'message':'x.x'}).status_code,200)
        self.assertIn('Tutor command for this turn',self.model.received[0]['content'])
    def test_every_tool_has_offline_five_step_lesson(self):
        tools=self.client.get('/api/tools').json()['tools']
        for tool in tools:
            lesson=self.client.get('/api/tools/'+tool['id']+'/lesson').json()
            self.assertTrue(lesson['simulation'])
            self.assertFalse(lesson['execution_enabled'])
            self.assertEqual([s['title'] for s in lesson['sections']],['What it does','Why we use it','Command explained','Example output','Practice exercise'])
            self.assertTrue(all(s['question'] for s in lesson['sections']))
            self.assertEqual(lesson['sections'][3]['label'],'SIMULATED OUTPUT - not executed')
        self.assertEqual(self.client.get('/api/tools/unknown/lesson').status_code,404)
        self.assertIsNone(self.model.received,'Reading lessons must not call Ollama')

class MigrationTests(unittest.TestCase):
    def test_v02_database_is_upgraded_idempotently_without_data_loss(self):
        with tempfile.TemporaryDirectory() as folder:
            path=str(Path(folder)/'old.sqlite3')
            with sqlite3.connect(path) as db:
                db.executescript('''
                    CREATE TABLE conversations (id TEXT PRIMARY KEY, title TEXT NOT NULL, mode TEXT NOT NULL,
                      created_at TEXT, updated_at TEXT);
                    CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT,
                      role TEXT, content TEXT, status TEXT, created_at TEXT);
                    INSERT INTO conversations VALUES ('old','Existing lesson','teacher','before','before');
                    INSERT INTO messages VALUES (1,'old','user','Keep my message','complete','before');
                ''')
            store=Store(path)
            store.initialize();store.initialize()
            saved=store.get('old')
            self.assertEqual(saved['title'],'Existing lesson')
            self.assertEqual(saved['teaching_level'],'beginner')
            self.assertEqual(saved['messages'][0]['content'],'Keep my message')
            self.assertEqual(saved['messages'][0]['created_at'],'before')
            store.set_level('old','intermediate');store.initialize()
            self.assertEqual(store.get('old')['teaching_level'],'intermediate')
            # Explicit close for Windows temporary-file cleanup.
            db.close()
