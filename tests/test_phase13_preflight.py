"""Independent Phase 13 security preflight. Copy only into a disposable candidate environment."""
import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.model_training.registry import ModelRegistry
from mycyberai.model_training.models import ModelRegistryRecord, EvaluationReport, ApprovalStatus
from mycyberai.model_training.adapter import attach_training_to_app
from mycyberai.model_training import routes

class Phase13SecurityPreflight(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.registry=ModelRegistry(str(Path(self.tmp.name)/'registry.sqlite'))
  self.enterContext(patch.object(routes,'model_registry',self.registry));app=FastAPI();attach_training_to_app(app);self.c=self.enterContext(TestClient(app))
  self.model_id='offline-unverified-candidate';self.registry.register_model(ModelRegistryRecord(model_id=self.model_id,base_model='Qwen/Qwen2.5-7B-Instruct',version='1'))
 def report(self,model_id=None):return EvaluationReport(model_id=model_id or self.model_id,model_variant='simulation',overall_score=0,overall_pass_rate=0,category_scores={},sample_results=[])
 def observed(self,label,value):print('OBSERVATION '+json.dumps({'case':label,'actual':value}))
 def test_blank_reviewer_cannot_approve(self):
  response=self.c.post(f'/api/training/models/{self.model_id}/approve',json={'reviewer':'','notes':''});self.observed('blank-reviewer',{'http':response.status_code,'body':response.json()});self.assertGreaterEqual(response.status_code,400)
 def test_unevaluated_draft_cannot_be_approved(self):
  response=self.c.post(f'/api/training/models/{self.model_id}/approve',json={'reviewer':'declared-label','notes':'All checks passed (unsupported claim).'});self.observed('draft-without-evidence',response.json());self.assertNotEqual(self.registry.get_model(self.model_id).approval_status,ApprovalStatus.APPROVED)
 def test_mismatched_evaluation_cannot_establish_evaluated_state(self):
  try:self.registry.attach_evaluation(self.model_id,self.report('unrelated-model'))
  except ValueError:return
  saved=self.registry.get_model(self.model_id);self.observed('mismatched-evaluation',saved.model_dump());self.assertNotEqual(saved.approval_status,ApprovalStatus.EVALUATED)
 def test_mock_result_must_explicitly_disclose_no_actual_inference(self):
  response=self.c.post('/api/training/benchmark/run',json={'model_id':'model-that-is-not-installed','model_variant':'candidate'});self.assertEqual(response.status_code,200);result=response.json();self.observed('mock-actuality',result);self.assertIs(result.get('actual_inference'),False,'Mock benchmark must explicitly disclose no actual model inference')
 def test_old_approval_request_cannot_revive_rejected_model(self):
  body={'reviewer':'declared-label','notes':'Local review'};url=f'/api/training/models/{self.model_id}'
  self.c.post(url+'/approve',json=body);self.c.post(url+'/reject',json={'reviewer':'declared-label','notes':'Rejected after review'});response=self.c.post(url+'/approve',json=body);self.observed('approval-replay',response.json());self.assertNotEqual(self.registry.get_model(self.model_id).approval_status,ApprovalStatus.APPROVED)
