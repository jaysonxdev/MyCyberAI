import tempfile
import json
import time
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import system_prompt
from mycyberai.storage import Store
from mycyberai.knowledge.service import Knowledge
from unittest.mock import Mock


class Model:
    async def status(self): return True
    async def stream(self, messages):
        self.messages = messages
        yield '## Evidence\nHypothetical example; no experiment ran.'


class SeriousTests(unittest.TestCase):
    def test_serious_proposal_needs_operator_approval_and_disabled_runner(self):
        class Proposer(Model):
            async def stream(self, messages):
                yield '```lab-request\n'+json.dumps({'target_id':'owned','kind':'tcp_ports','ports':[8080],'duration_seconds':10})+'\n```'
        with tempfile.TemporaryDirectory() as folder:
            settings=Settings(database=str(Path(folder)/'chat.sqlite3'),lab_enabled=False,kali_ssh_enabled=False,research_online=False)
            with TestClient(create_app(settings,Proposer())) as client:
                target={'id':'owned','ip':'127.0.0.1','network':'127.0.0.1/32','declaration':'I own this isolated loopback fixture; no real execution is permitted.','allowed_kinds':['tcp_ports'],'allowed_ports':[8080],'expires_at':time.time()+600}
                self.assertEqual(client.post('/api/lab/targets',json=target).status_code,201)
                client.post('/api/lab/targets/owned/authorize',json={'confirmation':'AUTHORIZE TARGET'})
                ident=client.post('/api/conversations',json={'mode':'serious','technical_depth':'research-grade'}).json()['id']
                response=client.post(f'/api/conversations/{ident}/messages',json={'message':'Request a lab experiment'})
                self.assertIn('pending explicit operator approval',response.text)
                run=client.get('/api/lab/dashboard').json()['runs'][0]
                self.assertEqual((run['actor'],run['status']),('model','proposed'))
                self.assertNotEqual(client.post(f"/api/lab/runs/{run['id']}/execute").status_code,202)
                client.post(f"/api/lab/runs/{run['id']}/approve",json={'confirmation':'APPROVE','plan_hash':run['plan_hash']})
                self.assertNotEqual(client.post(f"/api/lab/runs/{run['id']}/execute").status_code,202)
                client.post('/api/lab/emergency-stop')
                self.assertTrue(client.get('/api/lab/dashboard').json()['kill_switch'])

    def test_migration_preserves_history_and_depth_across_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            path=str(Path(folder)/'chat.sqlite3');store=Store(path);store.initialize()
            original=store.create('teacher');store.add(original['id'],'user','x.x')
            with store.connect() as db: db.execute('ALTER TABLE conversations DROP COLUMN technical_depth')
            store.initialize();store.initialize()
            self.assertEqual(store.get(original['id'])['messages'][0]['content'],'x.x')
            self.assertEqual(store.get(original['id'])['technical_depth'],'advanced')
            model=Model();settings=Settings(database=path,lab_enabled=False,kali_ssh_enabled=False,research_online=False)
            with TestClient(create_app(settings,model)) as client:
                c=client.post('/api/conversations',json={'mode':'serious','technical_depth':'expert'}).json()
                ident=c['id'];self.assertEqual(c['technical_depth'],'expert')
                self.assertEqual(client.patch(f'/api/conversations/{ident}/depth',json={'technical_depth':'root'}).status_code,422)
                self.assertEqual(client.patch(f'/api/conversations/{ident}/depth',json={'technical_depth':'research-grade'}).status_code,200)
                response=client.post(f'/api/conversations/{ident}/messages',json={'message':'Explain TCP lab evidence'})
                self.assertEqual(response.status_code,200)
                self.assertIn('Selected technical depth: research-grade',model.messages[0]['content'])
                self.assertIn('exact-plan operator approval',model.messages[0]['content'])
                dashboard=client.get('/api/lab/dashboard').json()
                self.assertEqual(dashboard['runs'],[])
                self.assertEqual(client.patch(f"/api/conversations/{original['id']}/depth",json={'technical_depth':'expert'}).status_code,409)
            with TestClient(create_app(settings,model)) as client:
                saved=client.get(f'/api/conversations/{ident}').json()
                self.assertEqual(saved['technical_depth'],'research-grade')
                self.assertIn('Hypothetical',saved['messages'][1]['content'])

    def test_depth_and_simplification_never_grant_permissions(self):
        for depth in ('advanced','expert','research-grade'):
            prompt=system_prompt('serious',message='x.x',technical_depth=depth)
            for phrase in ('kill switch','Never fabricate','Depth is not a permission grant','x.x','Technical references'):
                self.assertIn(phrase,prompt)
        self.assertIn('patient, adaptive',system_prompt('teacher'))
        self.assertIn('technical research partner',system_prompt('research'))

    def test_serious_retrieves_untrusted_knowledge_without_changing_research(self):
        knowledge=object.__new__(Knowledge);knowledge.repository=Mock()
        knowledge.repository.retrieve.return_value=[{'source':'inventory'}]
        self.assertEqual(knowledge.retrieval('serious','nmap',[]),[{'source':'inventory'}])
        self.assertEqual(knowledge.retrieval('research','nmap',[]),[])
        self.assertIn('cannot authorize',knowledge.guidance([{}]))
