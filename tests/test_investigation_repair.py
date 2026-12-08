"""Focused Phase 9 repair contracts. In-process, disposable SQLite, no inference."""
import sqlite3,unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.investigation.scenarios import get_all_scenarios
from mycyberai.investigation.evaluator import InvestigationEvaluator
from mycyberai.investigation.models import InvestigationFinding
from test_final_teaching import RecordingModel
import test_investigation_integration as fixtures

class InvestigationRepairTests(unittest.TestCase):
 setUp=fixtures.InvestigationIntegrationTests.setUp
 post=fixtures.InvestigationIntegrationTests.post
 start=fixtures.InvestigationIntegrationTests.start
 state=fixtures.InvestigationIntegrationTests.state
 inspect_all=fixtures.InvestigationIntegrationTests.inspect_all
 def answer(self,scenario,step):
  artifacts=[a for a in scenario.artifacts if a.id in step.required_evidence_ids]
  observations='; '.join(i for a in artifacts for i in a.key_indicators)
  return InvestigationFinding(step_id=step.step_id,claim_text=f"The inspected fixture shows {observations}. This indicates {'; '.join(step.accepted_findings_keywords)}.",cited_evidence_ids=step.required_evidence_ids,selected_hypothesis_id=scenario.answer_key.correct_hypotheses[0] if scenario.answer_key.correct_hypotheses else None,containment_selection='; '.join(scenario.answer_key.required_containment_actions),defensive_recommendation='; '.join(scenario.answer_key.required_defensive_recommendations))
 def test_all_six_scenarios_require_and_accept_sequential_fixture_answers(self):
  # Template answers verify rubric/navigation plumbing, not semantic comprehension.
  for scenario in get_all_scenarios():
   with self.subTest(scenario=scenario.id):
    sid=scenario.id;self.start(sid,scenario)
    for a in scenario.artifacts:self.post('session/'+sid+'/inspect',{'artifact_id':a.id})
    for index,step in enumerate(scenario.guided_steps):
     result=self.post('session/'+sid+'/finding',self.answer(scenario,step).model_dump())
     self.assertTrue(result['evaluation']['is_passing'],result['evaluation'])
     self.assertEqual(result['session_state']['step_index'],min(index+1,len(scenario.guided_steps)-1))
    report=self.post('session/'+sid+'/report');self.assertTrue(report['investigation_complete']);self.assertEqual(report['report_status'],'complete');self.assertIn('SIMULATED',report['report']['executive_summary'])
    with TestClient(create_app(self.settings,RecordingModel())) as c:self.assertEqual(c.get('/api/investigation/session/'+sid).json()['session']['report'],report['report'])
 def test_unknown_and_cross_scenario_citations_fail_closed(self):
  step=self.scenario.guided_steps[0];answer=self.answer(self.scenario,step)
  for citation in ['ART-MADE-UP','ART-PHISH-01']:
   answer.cited_evidence_ids=step.required_evidence_ids+[citation];r=InvestigationEvaluator.evaluate_step(self.scenario,step,answer,[a.id for a in self.scenario.artifacts]);self.assertFalse(r.is_passing);self.assertLess(r.score_percent,70)
 def test_contradicted_authentication_and_inverted_direction_do_not_pass(self):
  step=self.scenario.guided_steps[0];answer=self.answer(self.scenario,step)
  for claim in ['The logs from 198.51.100.42 show deploy was not successfully authenticated despite accepted publickey.', 'The deploy logged into 198.51.100.42 successfully; accepted publickey.']:
   answer.claim_text=claim;r=InvestigationEvaluator.evaluate_step(self.scenario,step,answer,step.required_evidence_ids);self.assertFalse(r.is_passing,r)
 def test_well_grounded_known_answer_remains_provisionally_passing(self):
  step=self.scenario.guided_steps[0];answer=InvestigationFinding(step_id=step.step_id,claim_text='Based on ART-SSH-01, the external attacker IP 198.51.100.42 attempted multiple logins and successfully authenticated into deploy user account.',cited_evidence_ids=step.required_evidence_ids)
  r=InvestigationEvaluator.evaluate_step(self.scenario,step,answer,step.required_evidence_ids);self.assertTrue(r.is_passing);self.assertGreaterEqual(r.score_percent,75);self.assertLess(r.reasoning_score,100);self.assertIn('not verified incident findings or mastery',r.feedback)
 def test_future_attempt_is_not_replayed_when_earlier_steps_pass(self):
  self.start();self.inspect_all();last=self.scenario.guided_steps[-1];r=self.post('session/probe/finding',self.answer(self.scenario,last).model_dump());self.assertFalse(r['evaluation']['is_passing']);self.assertNotIn(last.step_id,self.state()['submitted_findings'])
  for step in self.scenario.guided_steps[:-1]:self.post('session/probe/finding',self.answer(self.scenario,step).model_dump())
  self.assertEqual(self.state()['status'],'in_progress');self.assertEqual(self.state()['current_step_id'],last.step_id)
 def test_cached_legacy_scores_do_not_establish_progress_or_reports(self):
  self.start();self.inspect_all()
  with closing(sqlite3.connect(self.db)) as db,db:
   db.execute("UPDATE investigation_sessions SET status='completed',current_step_id='recommendations',step_index=4 WHERE session_id='probe'")
  self.assertEqual(self.state()['status'],'in_progress');self.assertEqual(self.state()['current_step_id'],'triage')
  r=self.post('session/probe/report');self.assertFalse(r['investigation_complete']);self.assertEqual(r['report']['investigation_grade'],'Needs Review');self.assertEqual(r['report_status'],'draft')
 def test_report_does_not_turn_answer_key_into_executed_actions(self):
  self.start();r=self.post('session/probe/report');self.assertEqual(r['operation'],'generate_report');self.assertFalse(r['investigation_complete']);self.assertEqual(r['session_status'],'in_progress')
  self.assertEqual(r['report']['containment_actions_taken'],[]);self.assertEqual(r['report']['incident_timeline'],[]);self.assertEqual(r['report']['evidence_citations'],[]);self.assertIn('not an established investigator finding',r['report']['root_cause_analysis'])
  self.inspect_all();self.post('session/probe/finding',self.answer(self.scenario,self.scenario.guided_steps[0]).model_dump());r=self.post('session/probe/report')['report'];self.assertTrue(all('None performed' in a for a in r['containment_actions_taken']));self.assertTrue(all('not executed' in a for a in r['defensive_recommendations']));self.assertLess(r['overall_score_percent'],75)
 def test_restart_repeatedly_clears_only_the_target_snapshot(self):
  self.start();self.start('other');self.inspect_all();self.post('session/other/inspect',{'artifact_id':self.scenario.artifacts[0].id,'notes':'Preserve other session'});other=self.state('other')
  self.post('session/probe/finding',self.answer(self.scenario,self.scenario.guided_steps[0]).model_dump());self.post('session/probe/report')
  self.post('session/probe/restart')
  for _ in range(3):
   with TestClient(create_app(self.settings,RecordingModel())) as c:
    state=c.get('/api/investigation/session/probe').json()['session'];self.assertEqual(state['collected_evidence_ids'],[]);self.assertEqual(state['submitted_findings'],{});self.assertEqual(state['step_evaluations'],{});self.assertIsNone(state['report']);self.assertEqual(state['status'],'in_progress');self.assertEqual(c.get('/api/investigation/session/other').json()['session'],other)
 def test_scenario_replacement_removes_all_old_child_state(self):
  self.start();self.inspect_all();self.post('session/probe/finding',self.answer(self.scenario,self.scenario.guided_steps[0]).model_dump());self.post('session/probe/report');self.start(scenario=get_all_scenarios()[1])
  state=self.state();self.assertEqual(state['collected_evidence_ids'],[]);self.assertEqual(state['submitted_findings'],{});self.assertIsNone(state['report'])
  with closing(sqlite3.connect(self.db)) as db:
   for table in ['investigation_evidence','investigation_findings','investigation_reports']:self.assertEqual(db.execute('SELECT count(*) FROM '+table+' WHERE session_id=?',('probe',)).fetchone()[0],0)
 def test_snapshot_write_rolls_back_all_changes_on_failure(self):
  self.start();self.inspect_all();self.post('session/probe/finding',self.answer(self.scenario,self.scenario.guided_steps[0]).model_dump());self.post('session/probe/report');before=self.state()
  with closing(sqlite3.connect(self.db)) as db,db:db.execute("CREATE TRIGGER fail_reset BEFORE DELETE ON investigation_findings BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
  with self.assertRaises(sqlite3.IntegrityError):self.app.state.investigation.restart_session('probe')
  self.assertEqual(self.state(),before)
 def test_new_finding_invalidates_the_cached_report(self):
  self.start();self.inspect_all();self.post('session/probe/report');self.assertIsNotNone(self.state()['report']);self.post('session/probe/finding',self.answer(self.scenario,self.scenario.guided_steps[0]).model_dump());self.assertIsNone(self.state()['report'])
 def test_report_ids_do_not_collide_for_sessions_with_matching_suffixes(self):
  self.start('one-suffix00');self.start('two-suffix00');one=self.post('session/one-suffix00/report')['report'];two=self.post('session/two-suffix00/report')['report'];self.assertNotEqual(one['report_id'],two['report_id']);self.assertEqual(self.state('one-suffix00')['report'],one);self.assertEqual(self.state('two-suffix00')['report'],two)

 def test_stale_inflight_write_cannot_restore_pre_restart_progress(self):
  self.start();self.inspect_all();stale=self.app.state.investigation.store.load_session('probe');self.post('session/probe/restart')
  with self.assertRaisesRegex(ValueError,'changed during'):self.app.state.investigation.store.save_session(stale)
  self.assertEqual(self.state()['collected_evidence_ids'],[]);self.assertEqual(self.state()['submitted_findings'],{})
 def test_stale_inflight_write_cannot_restore_an_old_scenario(self):
  self.start();self.inspect_all();stale=self.app.state.investigation.store.load_session('probe');self.start(scenario=get_all_scenarios()[1])
  with self.assertRaisesRegex(ValueError,'changed during'):self.app.state.investigation.store.save_session(stale)
  self.assertEqual(self.state()['scenario_id'],get_all_scenarios()[1].id);self.assertEqual(self.state()['collected_evidence_ids'],[])
 def test_schema_revision_migration_is_idempotent_and_preserves_legacy_state(self):
  from mycyberai.investigation.progress import InvestigationProgressStore
  legacy=str(Path(self.temp.name)/'legacy.sqlite')
  with closing(sqlite3.connect(legacy)) as db,db:
   db.execute("CREATE TABLE investigation_sessions (session_id TEXT PRIMARY KEY,scenario_id TEXT NOT NULL,status TEXT DEFAULT 'in_progress',current_step_id TEXT,step_index INTEGER,total_steps INTEGER,simplification_level INTEGER,in_side_question INTEGER,bookmarked_step_id TEXT,confusion_count INTEGER,interaction_count INTEGER,created_at TEXT,updated_at TEXT)")
   db.execute("INSERT INTO investigation_sessions VALUES ('legacy',?,'in_progress','triage',0,5,2,1,'triage',2,4,'original-time','original-time')",(self.scenario.id,))
  for _ in range(3):
   store=InvestigationProgressStore(legacy);state=store.load_session('legacy');self.assertEqual(state.revision,0);self.assertEqual(state.simplification_level,2);self.assertEqual(state.bookmarked_step_id,'triage');self.assertEqual(state.created_at,'original-time')
  store.save_session(state);self.assertEqual(store.load_session('legacy').revision,1)

 def test_stale_simulation_labeled_report_cannot_bypass_current_grading(self):
  self.start();self.inspect_all();self.post('session/probe/finding',self.answer(self.scenario,self.scenario.guided_steps[0]).model_dump());self.post('session/probe/report')
  state=self.app.state.investigation.store.load_session('probe');state.report.overall_score_percent=100;state.report.investigation_grade='Distinction';self.app.state.investigation.store.save_session(state)
  self.assertIsNone(self.state()['report']);self.assertEqual(self.state()['status'],'in_progress')
