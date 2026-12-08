"""Integrated Phase 13 API: in-process only, actual_inference=False."""
import json,tempfile,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from test_app import FakeModel

class TrainingIntegrationTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.settings=Settings(database=str(Path(self.tmp.name)/'app.sqlite'),research_online=False,research_scheduler_enabled=False);self.model=FakeModel();self.app=create_app(self.settings,self.model);self.c=self.enterContext(TestClient(self.app))
 def register(self):
  r=self.c.post('/api/training/models',json={'model_id':'Qwen/offline-fixture','base_model':'synthetic','version':'1','artifact_sha256':'a'*64});self.assertEqual(r.status_code,200,r.text);return r.json()
 def test_adapter_and_navigation_are_mounted_without_inline_actions(self):
  self.assertEqual(self.c.get('/api/training/benchmark/samples').status_code,200)
  for url in ['/','/static/academy.html','/static/android_academy.html','/static/investigation.html','/static/research_center.html','/static/supervised_lab.html']:
   with self.subTest(url=url):r=self.c.get(url);self.assertEqual(r.status_code,200);self.assertIn('/static/model_training.html',r.text)
  self.assertIn('MOCK',self.c.get('/static/model_training.html').text.upper())
 def test_default_app_has_no_trusted_evaluation_verifier(self):
  m=self.register();self.assertIsNone(self.app.state.model_registry.evaluation_verifier);r=self.c.post('/api/training/models/Qwen%2Foffline-fixture/approve',json={'reviewer':'local-label','notes':'Unsupported claim','expected_revision':m['revision'],'expected_evaluation_digest':'a'*64});self.assertEqual(r.status_code,409);self.assertEqual(self.c.get('/api/training/models/Qwen%2Foffline-fixture').json()['approval_status'],'DRAFT')
 def test_registry_persists_without_global_cross_app_state(self):
  m=self.register()
  with TestClient(create_app(self.settings,FakeModel())) as fresh:self.assertEqual(fresh.get('/api/training/models').json()[0]['model_id'],m['model_id'])
  other=Settings(database=str(Path(self.tmp.name)/'other.sqlite'),research_online=False,research_scheduler_enabled=False)
  with TestClient(create_app(other,FakeModel())) as fresh:self.assertEqual(fresh.get('/api/training/models').json(),[])
 def test_mock_receipts_and_comparison_are_explicitly_unmeasured(self):
  r=self.c.post('/api/training/benchmark/run',json={'model_id':'not-installed','model_variant':'candidate'}).json();self.assertIs(r['actual_inference'],False);self.assertEqual(r['evaluation_mode'],'MOCK_REFERENCE');self.assertIn('NOT_SEMANTIC_PROOF',r['scoring_method'])
  report=self.c.post('/api/training/comparison',json={'base_eval':r,'candidate_eval':r,'baseline_system_eval':r}).json();self.assertEqual(report['production_status'],'HOLD');self.assertFalse(report['actual_inference']);self.assertEqual(report['latency_measurement'],{});self.assertEqual(report['memory_footprint_measurement'],{})
 def test_registry_and_reference_eval_do_not_reset_lesson_or_select_model(self):
  active=self.app.state.model_manager.active_model;cid=self.c.post('/api/conversations',json={}).json()['id'];self.c.post(f'/api/conversations/{cid}/messages',json={'message':'Teach me Python loops'});before=self.app.state.teaching.adaptive_engine.get_or_create_state(cid)['root_topic'];self.register();self.c.post('/api/training/benchmark/run',json={});r=self.c.post(f'/api/conversations/{cid}/messages',json={'message':'x.x'});self.assertEqual(r.status_code,200);self.assertEqual(self.app.state.teaching.adaptive_engine.get_or_create_state(cid)['root_topic'],before);self.assertEqual(self.app.state.model_manager.active_model,active)
 def test_no_training_or_model_activation_endpoint_is_added(self):
  for path in ['/api/training/train','/api/training/execute','/api/training/deploy','/api/training/publish']:
   with self.subTest(path=path):self.assertEqual(self.c.post(path,json={}).status_code,404)
