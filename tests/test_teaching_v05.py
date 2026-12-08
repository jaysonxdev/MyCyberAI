import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import httpx
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import system_prompt
from mycyberai.ollama import Ollama
from mycyberai.storage import Store
from mycyberai.teaching import history_context


class Model:
    def __init__(self): self.received=[]; self.long=False
    async def status(self): return True
    async def stream(self, messages):
        self.received.append(messages)
        yield ('Chapter 1: original-topic\n'+'x'*50000) if self.long else '## Chapter 1\nConceptual example; no tool executed.'


class TeachingV05(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.settings=Settings(database=str(Path(self.tmp.name)/'new.sqlite'),research_online=False,kali_ssh_enabled=False,lab_enabled=False)
        self.model=Model();self.client=TestClient(create_app(self.settings,self.model));self.client.__enter__()
        self.addCleanup(self.client.__exit__,None,None,None)
        # Model fallback contract only; unmocked authored routing remains in protected acceptance.
        self.enterContext(patch.object(self.client.app.state.teaching.adaptive_engine, "process_turn", return_value={"handled": False}))

    def create(self, **kw):
        r=self.client.post('/api/conversations',json=kw);self.assertEqual(r.status_code,201);return r.json()

    def send(self, ident, message='Explain TCP', action='ask'):
        return self.client.post(f'/api/conversations/{ident}/messages',json={'message':message,'action':action})

    def test_all_depths_independent_of_level_and_mode(self):
        for depth in ('quick','deep','mastery'):
            for level in ('beginner','intermediate','advanced'):
                c=self.create(explanation_depth=depth,teaching_level=level)
                self.assertEqual(self.send(c['id']).status_code,200)
                prompt=self.model.received[-1][0]['content']
                self.assertIn('Selected explanation depth: '+depth,prompt)
                self.assertIn('Selected teaching level: '+level,prompt)
        c=self.create(mode='serious',technical_depth='expert',explanation_depth='mastery')
        self.send(c['id']);self.assertIn('Selected technical depth: expert',self.model.received[-1][0]['content'])

    def test_default_update_validation_and_history_preserved(self):
        c=self.create();self.assertEqual(c['explanation_depth'],'deep');self.send(c['id'])
        before=self.client.get('/api/conversations/'+c['id']).json()['messages']
        r=self.client.patch('/api/conversations/'+c['id']+'/explanation-depth',json={'explanation_depth':'mastery'})
        self.assertEqual(r.status_code,200);self.assertEqual(r.json()['messages'],before)
        self.assertEqual(Store(self.settings.database).get(c['id'])['explanation_depth'],'mastery')
        self.assertEqual(self.client.patch('/api/conversations/'+c['id']+'/explanation-depth',json={'explanation_depth':'root'}).status_code,422)

    def test_long_response_limit_persists_and_continuation_retains_context(self):
        c=self.create(explanation_depth='quick');self.model.long=True
        r=self.send(c['id'],'original-topic');events=[json.loads(x) for x in r.text.splitlines()]
        self.assertEqual(events[-1]['finish_reason'],'length');self.assertTrue(events[-1]['continuation_available'])
        saved=Store(self.settings.database).get(c['id']);self.assertEqual(saved['messages'][-1]['finish_reason'],'length')
        self.assertLessEqual(len(saved['messages'][-1]['content']),8000)
        self.model.long=False;self.send(c['id'],action='continue')
        self.assertIn('original-topic',str(self.model.received[-1]))
        for _ in range(3):self.assertEqual(self.send(c['id'],action='continue').status_code,200)
        self.assertEqual(self.send(c['id'],action='continue').status_code,409)
        self.assertEqual(self.send(c['id'],action='next').status_code,200)
        self.assertEqual(self.send(c['id'],action='previous').status_code,200)

    def test_navigation_requires_completed_lesson(self):
        c=self.create();self.assertEqual(self.send(c['id'],action='continue').status_code,409)

    def test_simplification_and_security_evidence_rules(self):
        for depth in ('quick','deep','mastery'):
            prompt=system_prompt('teacher','beginner','x.x',explanation_depth=depth)
            self.assertIn('Reteach from the beginning',prompt);self.assertNotIn('at most three',prompt)
            self.assertIn('No actions were performed',prompt)
            self.assertIn('kill switch',prompt)
        self.assertFalse(self.client.get('/api/status').json()['execution_enabled'])

    def test_large_context_keeps_recent_tail(self):
        context=history_context({'messages':[{'role':'assistant','status':'complete','content':'CHAPTER'+('x'*30000)+'UNFINISHED'}]},4000,20)
        self.assertIn('CHAPTER',context[0]['content']);self.assertIn('UNFINISHED',context[0]['content'])
        self.assertLessEqual(len(context[0]['content']),4000)
        for budget in (0,1,10,50,100):
            result=history_context({'messages':[{'role':'assistant','status':'complete','content':'x'*1000}]},budget,20)
            self.assertLessEqual(sum(len(x['content']) for x in result),budget)

    def test_research_selected_depth_not_contradictory(self):
        for depth in ('quick','mastery'):
            p=system_prompt('research',explanation_depth=depth)
            self.assertNotIn('Deep: comprehensive',p)
            self.assertIn(depth.title()+':',p)


class GenerationBudget(unittest.TestCase):
    def test_ollama_payload_budget_and_length_reason(self):
        for depth,limit in [('quick',1024),('deep',4096),('mastery',6144)]:
            seen=[];real=httpx.AsyncClient
            def respond(request):
                seen.append(json.loads(request.content));return httpx.Response(200,text='{"message":{"content":"partial"},"done":true,"done_reason":"length"}\n')
            async def run():
                model=Ollama(Settings())
                with patch('mycyberai.ollama.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(respond),**kw)):
                    self.assertEqual([x async for x in model.stream([],explanation_depth=depth)],['partial'])
                self.assertEqual(model.last_finish_reason,'length')
            asyncio.run(run());self.assertEqual(seen[0]['options']['num_predict'],limit)

    def test_additive_v04_migration(self):
        with tempfile.TemporaryDirectory() as d:
            p=str(Path(d)/'old.db');s=Store(p);s.initialize();c=s.create('teacher');s.add(c['id'],'user','retained')
            # Use actual pre-v05 schema: remove only newly introduced columns.
            with s.connect() as db:
                db.execute('ALTER TABLE conversations DROP COLUMN explanation_depth')
                db.execute('ALTER TABLE messages DROP COLUMN finish_reason')
            s.initialize();s.initialize();v=s.get(c['id'])
            self.assertEqual(v['messages'][0]['content'],'retained');self.assertEqual(v['explanation_depth'],'deep')
            self.assertEqual(v['messages'][0]['finish_reason'],'stop')
