"""Gate B remediation contracts; synthetic ASGI/fixture checks, no browser or model."""
import sqlite3,unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from foundation_helpers import fixture,job
from mycyberai.unified_agents import routes
from mycyberai.unified_agents.adapter import attach_agents_to_app
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import VulnerabilityFinding
from mycyberai.continuous_learning.engine import ContinuousLearningEngine
from mycyberai.continuous_learning.adapter import attach_continuous_learning_to_app
from mycyberai.continuous_learning import routes as learning_routes
from mycyberai.telegram.formatting import format_learning_progress_card

class GateB(unittest.TestCase):
 def setUp(self):
  self.root,self.ctrl=fixture(self)
  self.old=routes._controller;routes._controller=self.ctrl;self.addCleanup(setattr,routes,'_controller',self.old)
  self.app=FastAPI();attach_agents_to_app(self.app)
 def local(self,path='/api/agents/overview',headers=None,peer=('127.0.0.1',1234)):
  with TestClient(self.app,base_url='http://127.0.0.1',client=peer) as client:return client.get(path,headers=headers)
 def test_s3_static_files_have_no_residual_credential(self):
  for folder in ['static','mycyberai/unified_agents']:
   for f in (Path.cwd()/folder).rglob('*'):
    if f.suffix in {'.js','.html','.py'}:
     with self.subTest(file=str(f)):self.assertNotIn('AUTH-SIM-',f.read_text(encoding='utf-8'))
 def test_ui_does_not_submit_replacement_credentials(self):
  js=(Path.cwd()/'static/agents.js').read_text(encoding='utf-8');html=(Path.cwd()/'static/agents.html').read_text(encoding='utf-8')
  for value in ['assessment-auth-token','auth_token:','85.0%']:self.assertNotIn(value,js+html)
  self.assertNotIn('0.85',js)
  self.assertIn('Not evaluated',js+html)
 def test_retired_ui_token_cannot_authorize_or_create_jobs(self):
  before=self.ctrl.list_jobs()
  with TestClient(self.app,base_url='http://127.0.0.1',client=('127.0.0.1',1234)) as client:
   response=client.post('/api/agents/jobs/start-assessment',json={'target':'192.0.2.10','auth_token':'AUTH-SIM-2026-LAB','operator':'Max'})
  self.assertEqual(response.status_code,403);self.assertEqual(self.ctrl.list_jobs(),before)
 def test_local_status_before_and_after_stop_is_minimal(self):
  expected={'visibility','state_available','kill_switch_active','emergency_kill_engaged','privileged_controls_available','stop_release_available','status'}
  for stopped in [False,True]:
   if stopped:self.ctrl.trigger_emergency_kill_switch('synthetic')
   response=self.local(headers={'Origin':'http://127.0.0.1'});self.assertEqual(response.status_code,200);data=response.json()
   self.assertEqual(set(data),expected);self.assertEqual(data['visibility'],'LOCAL_STOP_STATUS');self.assertTrue(data['state_available'])
   self.assertEqual(data['kill_switch_active'],stopped);self.assertEqual(data['emergency_kill_engaged'],stopped)
   self.assertFalse(data['privileged_controls_available']);self.assertFalse(data['stop_release_available'])
 def test_status_rejects_remote_host_origin_peer_and_forwarding(self):
  cases=[({'Host':'evil.invalid'},('127.0.0.1',1)),({'Origin':'https://evil.invalid'},('127.0.0.1',1)),({'X-Forwarded-For':'127.0.0.1'},('127.0.0.1',1)),({'Forwarded':'for=127.0.0.1'},('127.0.0.1',1)),({'Host':'127.0.0.1'},('192.0.2.1',1)),({'Referer':'http://evil.invalid'},('127.0.0.1',1)),({'Sec-Fetch-Site':'cross-site'},('127.0.0.1',1)),({'Sec-Fetch-Site':'same-origin'},('127.0.0.1',1))]
  for headers,peer in cases:
   with self.subTest(headers=headers,peer=peer):self.assertEqual(self.local(headers=headers,peer=peer).status_code,403)
 def test_status_does_not_bootstrap_authority(self):
  routes._controller=None
  with patch.object(routes,'get_controller',side_effect=AssertionError('GET must not initialize')):
   response=self.local();self.assertEqual(response.status_code,200);data=response.json()
  self.assertFalse(data['state_available']);self.assertTrue(data['kill_switch_active']);self.assertEqual(data['status'],'UNAVAILABLE_FAIL_CLOSED')
 def test_unavailable_integrity_is_not_reported_normal(self):
  self.ctrl._audit.key_path.unlink();response=self.local();self.assertEqual(response.status_code,200);data=response.json()
  self.assertFalse(data['state_available']);self.assertTrue(data['kill_switch_active']);self.assertFalse(data['stop_release_available'])
 def test_status_read_does_not_mutate_valid_controller(self):
  before=(Path(self.ctrl.db_path).read_bytes(),self.ctrl.current_mode,self.ctrl.verify_audit_chain())
  self.assertEqual(self.local().status_code,200)
  self.assertEqual((Path(self.ctrl.db_path).read_bytes(),self.ctrl.current_mode,self.ctrl.verify_audit_chain()),before)
 def test_status_survives_restart_without_enabling_controls(self):
  self.ctrl.trigger_emergency_kill_switch('synthetic');routes._controller=UnifiedAgentController(self.ctrl.db_path)
  data=self.local().json();self.assertTrue(data['kill_switch_active']);self.assertTrue(data['state_available'])
  with TestClient(self.app,base_url='http://127.0.0.1',client=('127.0.0.1',1234)) as client:
   self.assertEqual(client.post('/api/agents/kill-switch/reset',json={}).status_code,403)
   self.assertEqual(client.post('/api/agents/mode',json={'mode':'RESEARCHER','operator':'Max'}).status_code,403)
 def test_status_ui_preserves_disabled_controls(self):
  source=(Path.cwd()/'static/agents.js').read_text(encoding='utf-8')
  start=source.index('  function renderLocalStopStatus');end=source.index('  function renderOverview',start)
  self.assertIn('authorizationUnavailable()',source[start:end]);self.assertIn('state_available',source[start:end]);self.assertIn('UNAVAILABLE',source[start:end])

class FindingTrust(unittest.TestCase):
 def finding(self,**changes):
  values=dict(finding_id='synthetic',title='Unverified',target='192.0.2.1',severity='LOW',evidence_summary='Fixture only',remediation='None');values.update(changes);return VulnerabilityFinding(**values)
 def test_construction_is_unvalidated(self):self.assertFalse(self.finding().validated)
 def test_caller_or_legacy_true_is_not_validation(self):
  self.assertFalse(self.finding(validated=True).validated)
  work=job();raw=work.model_dump();raw['findings']=[self.finding().model_dump()];raw['findings'][0]['validated']=True
  self.assertFalse(type(work).model_validate(raw).findings[0].validated)
 def test_assignment_cannot_promote_finding(self):
  finding=self.finding()
  with self.assertRaises(ValidationError):finding.validated=True
  self.assertFalse(finding.validated)

class LearningEvidence(unittest.TestCase):
 def setUp(self):self.engine=ContinuousLearningEngine()
 def test_unrun_metrics_are_not_evaluated(self):
  status=self.engine.get_status();self.assertEqual(status['evaluation_status'],'NOT_EVALUATED');self.assertFalse(status['model_evaluated'])
  for field in ['current_accuracy','held_out_accuracy','baseline_accuracy','false_positive_rate','cycles_completed']:self.assertIsNone(status[field])
  self.assertEqual(status['simulated_cycles_completed'],0)
 def test_fixture_results_are_separate_and_reproducible(self):
  report=self.engine.run_learning_cycle();self.assertEqual(report.status,'SIMULATED_FIXTURE_EVALUATION');self.assertFalse(report.model_evaluated)
  self.assertEqual(report.docs_studied_count,0);self.assertIsNone(report.train_score);self.assertIsNone(report.held_out_score);self.assertIsNone(report.baseline_score);self.assertIsNone(report.regression_detected);self.assertIsNone(report.false_positive_rate)
  self.assertEqual(report.promotion_status,'BLOCKED_REQUIRES_HUMAN_REVIEW');self.assertFalse(report.candidate_improvements)
  evidence=report.fixture_evidence;self.assertEqual(len(evidence),len(self.engine.dataset_mgr.challenges))
  for split,score in [('TRAIN',report.fixture_train_score),('HELD_OUT_EVAL',report.fixture_held_out_score)]:
   rows=[row for row in evidence if row['split']==split];self.assertTrue(rows)
   scores=[]
   for row in rows:
    challenge=next(c for c in self.engine.dataset_mgr.challenges if c.challenge_id==row['challenge_id'])
    self.assertEqual(row['content_hash'],challenge.compute_hash());ev=self.engine.evaluator.evaluate_response(challenge,row['response'])
    self.assertEqual(ev.model_dump(mode='json'),row['rubric_result']);scores.append(ev.accuracy_score)
   self.assertEqual(score,round(sum(scores)/len(scores),3))
  self.assertEqual(self.engine.get_status()['evaluation_status'],'NOT_EVALUATED');self.assertIsNone(self.engine.get_status()['held_out_accuracy'])
 def test_checkpoint_rollback_does_not_claim_model_performance(self):
  self.engine.run_learning_cycle();cp=self.engine.checkpoints[0];self.assertIsNone(cp.held_out_accuracy)
  self.assertTrue(self.engine.rollback_to_checkpoint(cp.checkpoint_id));self.assertIsNone(self.engine._current_accuracy);self.assertFalse(self.engine.rollback_to_checkpoint('missing'))
  self.assertIsNone(self.engine.get_status()['current_accuracy'])
 def test_attached_api_serializes_unknowns_and_fixture_evidence(self):
  app=FastAPI();attach_continuous_learning_to_app(app)
  with patch.object(learning_routes,'_engine',self.engine),TestClient(app) as client:
   data=client.get('/api/learning-engine/status').json();self.assertIsNone(data['current_accuracy']);self.assertEqual(data['evaluation_status'],'NOT_EVALUATED')
   report=client.post('/api/learning-engine/cycle').json();self.assertFalse(report['model_evaluated']);self.assertIsNone(report['held_out_score']);self.assertTrue(report['fixture_evidence'])
   cp=client.get('/api/learning-engine/checkpoints').json()[0];result=client.post('/api/learning-engine/rollback/'+cp['checkpoint_id']).json()
   self.assertFalse(result['model_changed']);self.assertEqual(result['status'],'FIXTURE_METADATA_ONLY')
 def test_telegram_does_not_format_null_metrics_as_accuracy(self):
  for metrics in [{},self.engine.get_status()]:
   text=format_learning_progress_card(metrics);self.assertIn('Not evaluated',text);self.assertNotIn('85.0%',text);self.assertNotIn('0.0%',text);self.assertNotIn('0 Leaks',text)
 def test_fixture_scores_do_not_upgrade_telegram_claims(self):
  self.engine.run_learning_cycle();text=format_learning_progress_card(self.engine.get_status());self.assertIn('Not evaluated',text);self.assertIn('Fixture',text);self.assertNotIn('Accuracy: `100',text)

class UnifiedV3Capacity(unittest.TestCase):
 def setUp(self):self.root,self.ctrl=fixture(self)
 def test_seeded_running_job_blocks_capacity_without_privileged_setup(self):
  self.assertTrue(self.ctrl.check_resource_admission()[0])
  with closing(sqlite3.connect(self.ctrl.db_path)) as db,db:db.execute("INSERT INTO jobs(job_id,agent_mode,title,objective,status,created_at) VALUES('synthetic','ASSISTANT','fixture','No execution','RUNNING','2026-01-01')")
  self.assertFalse(self.ctrl.check_resource_admission()[0]);self.assertEqual(UnifiedAgentController(self.ctrl.db_path).get_job('synthetic').status.value,'RUNNING')
 def test_budget_and_stop_are_independent_of_execution_authority(self):
  self.ctrl.budget.max_vram_gb=1.;self.assertFalse(self.ctrl.check_resource_admission()[0]);self.ctrl.trigger_emergency_kill_switch('synthetic')
  with self.assertRaises(PermissionError):self.ctrl.check_resource_admission()
