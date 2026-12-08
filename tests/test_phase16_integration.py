"""Mounted hub remains inert and preserves earlier learning/security state."""
import tempfile
import unittest
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.tools_hub.adapter import attach_tools_hub_to_app
from test_app import FakeModel

class ToolsIntegration(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.settings=Settings(database=str(Path(self.temp.name)/'app.sqlite'),research_online=False,research_scheduler_enabled=False)
    def test_main_mount_navigation_and_inert_boundaries(self):
        with TestClient(create_app(self.settings,FakeModel())) as client:
            for page in ['/','/static/academy.html','/static/investigation.html','/static/android_academy.html','/static/research_center.html','/static/model_training.html','/static/supervised_lab.html','/static/release_dashboard.html']:
                self.assertIn('/static/tools_hub.html',client.get(page).text)
            self.assertEqual(client.get('/static/tools_hub.html').status_code,200)
            self.assertFalse(client.get('/api/tools-hub/overview').json()['live_execution_enabled'])
            for path in ['execute','verify','download','publish','adb','kali','approve']:
                self.assertEqual(client.post('/api/tools-hub/'+path,json={}).status_code,404)
    def test_restart_history_and_unchanged_mobile_model_lesson(self):
        app=create_app(self.settings,FakeModel())
        with TestClient(app) as client:
            selected=app.state.model_manager.active_model
            cid=client.post('/api/conversations',json={}).json()['id']
            client.post(f'/api/conversations/{cid}/messages',json={'message':'Teach me Python loops'})
            root=app.state.teaching.adaptive_engine.get_or_create_state(cid)['root_topic']
            client.post('/api/mobile/profile/progress',json={'lesson_id':'kali-001','status':'in_progress','quiz_score_percent':91})
            response=client.post('/api/tools-hub/demonstrations',json={'tool_id':'ghidra'})
            self.assertEqual(response.status_code,200);audit=response.json()['audit_id']
            self.assertEqual(response.json()['verification_state'],'UNVERIFIED')
            client.post(f'/api/conversations/{cid}/messages',json={'message':'x.x'})
            self.assertEqual(app.state.teaching.adaptive_engine.get_or_create_state(cid)['root_topic'],root)
            self.assertEqual(app.state.model_manager.active_model,selected)
        with TestClient(create_app(self.settings,FakeModel())) as fresh:
            rows=fresh.get('/api/tools-hub/history').json();self.assertEqual(rows[0]['audit_id'],audit)
            self.assertEqual(rows[0]['verification_state'],'UNVERIFIED');self.assertFalse(rows[0]['reviewer_authenticated'])
            self.assertEqual(fresh.get('/api/mobile/profile').json()['progress_map']['kali-001']['quiz_score_percent'],91)
            self.assertFalse(fresh.get('/api/mobile/sync/status').json()['sync_enabled'])
    def test_origin_boundary_blocks_demo(self):
        with TestClient(create_app(self.settings,FakeModel())) as client:
            self.assertEqual(client.post('/api/tools-hub/demonstrations',json={'tool_id':'ghidra'},headers={'Origin':'https://untrusted.example'}).status_code,403)
            self.assertEqual(client.get('/api/tools-hub/history').json(),[])
    def test_application_isolation_and_adapter_idempotence(self):
        with tempfile.TemporaryDirectory() as other:
            a,b=FastAPI(),FastAPI()
            attach_tools_hub_to_app(a,audit_file=str(Path(self.temp.name)/'local.jsonl'))
            count=len(a.routes);attach_tools_hub_to_app(a);self.assertEqual(len(a.routes),count)
            attach_tools_hub_to_app(b,audit_file=str(Path(other)/'local.jsonl'))
            with TestClient(a) as left,TestClient(b) as right:
                self.assertEqual(left.post('/api/tools-hub/demonstrations',json={'tool_id':'capa'}).status_code,200)
                self.assertEqual(len(left.get('/api/tools-hub/history').json()),1)
                self.assertEqual(right.get('/api/tools-hub/history').json(),[])
    def test_no_endpoint_establishes_host_verification(self):
        with TestClient(create_app(self.settings,FakeModel())) as client:
            overview=client.get('/api/tools-hub/overview').json();self.assertIsNone(overview['storage']['space_adequate'])
            self.assertIn('UNVERIFIED',client.get('/api/tools-hub/manifest').json()['verification_state'])
            self.assertIn('UNVERIFIED',client.get('/api/tools-hub/storage-plan').json()['verification_state'])
            tools=client.get('/api/tools-hub/tools').json();self.assertTrue(all(t['installation_status']=='UNKNOWN_NOT_MEASURED' for t in tools))
            for tool in ['ghidra','nmap']:
                data=client.get('/api/tools-hub/tools/'+tool).json();self.assertFalse(data['is_live_verified'])

if __name__=='__main__':unittest.main()
