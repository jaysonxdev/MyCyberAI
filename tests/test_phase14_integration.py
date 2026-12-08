"""Offline in-process integration; no service, device, model or network."""
import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from test_app import FakeModel

class MobileIntegration(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.settings=Settings(database=str(Path(self.temp.name)/'app.sqlite'),research_online=False,research_scheduler_enabled=False)
    def test_main_navigation_adapter_curriculum_and_inert_labs(self):
        with TestClient(create_app(self.settings,FakeModel())) as client:
            for url in ['/','/static/academy.html','/static/android_academy.html','/static/investigation.html','/static/research_center.html','/static/supervised_lab.html','/static/model_training.html']:
                self.assertIn('/static/mobile/index.html',client.get(url).text)
            self.assertEqual(client.get('/static/mobile/index.html').status_code,200)
            self.assertEqual(len(client.get('/api/mobile/curriculum/lessons').json()),4)
            labs=client.get('/api/mobile/simulations').json();self.assertEqual(len(labs),3)
            self.assertTrue(all(lab['is_simulation_only'] for lab in labs))
            self.assertFalse(client.get('/api/mobile/sync/status').json()['sync_enabled'])
            for name in ['execute','scan','adb','download','publish']:
                self.assertEqual(client.post('/api/mobile/'+name,json={}).status_code,404)
    def test_progress_survives_fresh_app_without_model_or_teaching_reset(self):
        app=create_app(self.settings,FakeModel())
        with TestClient(app) as client:
            selected=app.state.model_manager.active_model
            cid=client.post('/api/conversations',json={}).json()['id']
            client.post(f'/api/conversations/{cid}/messages',json={'message':'Teach me Python loops'})
            root=app.state.teaching.adaptive_engine.get_or_create_state(cid)['root_topic']
            self.assertEqual(client.post('/api/mobile/profile/progress',json={'lesson_id':'kali-001','status':'in_progress','quiz_score_percent':91}).status_code,200)
            client.post('/api/mobile/profile/bookmark',json={'lesson_id':'kali-001'})
            client.post(f'/api/conversations/{cid}/messages',json={'message':'x.x'})
            self.assertEqual(app.state.teaching.adaptive_engine.get_or_create_state(cid)['root_topic'],root)
            self.assertEqual(app.state.model_manager.active_model,selected)
        with TestClient(create_app(self.settings,FakeModel())) as fresh:
            profile=fresh.get('/api/mobile/profile').json();self.assertEqual(profile['last_active_lesson_id'],'kali-001')
            self.assertEqual(profile['progress_map']['kali-001']['quiz_score_percent'],91);self.assertTrue(profile['progress_map']['kali-001']['is_bookmarked'])
            self.assertFalse(fresh.get('/api/mobile/sync/status').json()['sync_enabled'])
    def test_profile_storage_is_additive_and_does_not_authorize_models(self):
        with TestClient(create_app(self.settings,FakeModel())) as client:
            client.post('/api/mobile/profile/progress',json={'lesson_id':'android-001','status':'completed'})
            receipt=client.post('/api/training/benchmark/run',json={}).json()
            self.assertFalse(receipt['actual_inference']);self.assertEqual(receipt['evaluation_mode'],'MOCK_REFERENCE')
            self.assertEqual(client.get('/api/mobile/profile').json()['progress_map']['android-001']['status'],'completed')

    def test_mobile_mutations_preserve_existing_origin_boundary(self):
        with TestClient(create_app(self.settings,FakeModel())) as client:
            result=client.post('/api/mobile/sync/toggle',json={'enabled':True},headers={'Origin':'https://untrusted.example'})
            self.assertEqual(result.status_code,403)
            self.assertFalse(client.get('/api/mobile/sync/status').json()['sync_enabled'])
