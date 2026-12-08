import asyncio
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import httpx
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.execution import DisabledExecutor, LabRequest

class FakeModel:
    fail = False
    received = None
    async def status(self): return True
    async def stream(self, messages):
        self.received = messages
        yield 'Hello '
        if self.fail: raise httpx.ConnectError('secret upstream detail')
        yield '**world**'

class AppTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'chat.sqlite3')
        self.model = FakeModel()
        self.settings = Settings(database=self.path)
        self.app = create_app(self.settings, self.model)
        self.client = TestClient(self.app)
        self.client.__enter__()
        # Model fallback contract only; unmocked authored routing remains in protected acceptance.
        self.enterContext(patch.object(self.client.app.state.teaching.adaptive_engine, "process_turn", return_value={"handled": False}))

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()
    def create(self, mode='teacher'):
        r = self.client.post('/api/conversations', json={'mode': mode})
        self.assertEqual(r.status_code, 201)
        return r.json()['id']
    def send(self, ident, text='Explain TCP'):
        r = self.client.post(f'/api/conversations/{ident}/messages', json={'message': text})
        self.assertEqual(r.status_code, 200)
        return [json.loads(line) for line in r.text.splitlines()]
    def test_stream_history_title_and_restart(self):
        ident = self.create()
        events = self.send(ident)
        self.assertEqual([e['type'] for e in events], ['start','token','token','done'])
        saved = self.client.get('/api/conversations/'+ident).json()
        self.assertEqual(saved['title'], 'Explain TCP')
        self.assertEqual(saved['messages'][1]['content'], 'Hello **world**')
        self.send(ident, 'Quiz me')
        self.assertEqual([m['role'] for m in self.model.received], ['system','user','assistant','user'])
        with TestClient(create_app(self.settings, self.model)) as second:
            self.assertEqual(len(second.get('/api/conversations/'+ident).json()['messages']),4)
    def test_modes_rename_validation_and_missing(self):
        ident = self.create('research')
        self.send(ident)
        self.assertIn('technical research partner', self.model.received[0]['content'])
        self.assertEqual(self.client.patch('/api/conversations/'+ident,json={'title':'My lab'}).json()['title'],'My lab')
        self.assertEqual(self.client.post('/api/conversations',json={'mode':'root'}).status_code,422)
        self.assertEqual(self.client.post('/chat',json={'message':'   '}).status_code,422)
        self.assertEqual(self.client.post('/chat',json={'message':'x'*10001}).status_code,422)
        self.assertEqual(self.client.get('/api/conversations/missing').status_code,404)
    def test_failure_saves_partial_and_releases_busy(self):
        ident = self.create()
        self.model.fail = True
        events = self.send(ident, 'Explain BGP route reflectors')
        self.assertEqual(events[-1]['type'],'error')
        self.assertNotIn('secret',str(events))
        saved = self.client.get('/api/conversations/'+ident).json()['messages'][-1]
        self.assertEqual(saved['status'],'error')
        self.assertEqual(saved['content'],'Hello ')
        self.model.fail=False
        self.send(ident,'Try again')
        self.assertNotIn({'role':'assistant','content':'Hello '}, self.model.received)
    def test_legacy_status_catalog_and_boundaries(self):
        self.assertEqual(self.client.post('/chat',json={'message':'Hi'}).json()['answer'],'Hello **world**')
        self.assertEqual(self.client.get('/api/status').json()['status'],'ready')
        self.assertFalse(self.client.get('/api/tools').json()['execution_enabled'])
        self.assertGreater(len(self.client.get('/api/tools').json()['tools']),5)
        self.assertEqual(self.client.post('/api/conversations',json={},headers={'Origin':'https://evil.example'}).status_code,403)
        self.assertEqual(self.client.get('/',headers={'Host':'evil.example'}).status_code,403)
        self.assertEqual(self.client.post('/api/execute',json={}).status_code,404)
        home=self.client.get('/')
        self.assertIn('MyCyberAI',home.text)
        self.assertIn("script-src 'self'", home.headers['content-security-policy'])
    def test_model_failure_status_and_legacy(self):
        self.model.fail=True
        r=self.client.post('/chat',json={'message':'Hi'})
        self.assertEqual(r.status_code,503)
        self.assertNotIn('secret',r.text)
    def test_config_and_disabled_execution(self):
        with self.assertRaises(ValueError): Settings(ollama_url='http://external.example:11434')
        with self.assertRaises(NotImplementedError):
            asyncio.run(DisabledExecutor().execute(LabRequest(tool_id='nmap',operation='help',lab_id='test')))

if __name__ == '__main__': unittest.main()
