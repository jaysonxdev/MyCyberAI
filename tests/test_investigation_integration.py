"""Combined Phase 8/9 API contracts; disposable SQLite, model doubles, no services."""
import tempfile,unittest,sqlite3
from pathlib import Path
from contextlib import closing
from unittest.mock import patch,AsyncMock
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.investigation import attach_investigation_to_app
from mycyberai.investigation.engine import InvestigationEngine
from mycyberai.investigation.progress import InvestigationProgressStore
from mycyberai.investigation.scenarios import get_all_scenarios,SAFETY_WATERMARK
from test_final_teaching import RecordingModel

class InvestigationIntegrationTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'app.sqlite')
  self.settings=Settings(database=self.db,research_online=False,research_scheduler_enabled=False,kali_ssh_enabled=False,lab_enabled=False,live_teacher_enabled=False)
  self.model=RecordingModel();self.app=create_app(self.settings,self.model);self.c=TestClient(self.app);self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None)
  self.scenario=get_all_scenarios()[0]
 def post(self,path,body=None):
  r=self.c.post('/api/investigation/'+path,json=body or {});self.assertEqual(r.status_code,200,r.text);return r.json()
 def start(self,sid='probe',scenario=None):return self.post('session/start',dict(session_id=sid,scenario_id=(scenario or self.scenario).id))['session']
 def state(self,sid='probe'):return self.c.get('/api/investigation/session/'+sid).json()['session']
 def inspect_all(self,sid='probe'):
  for art in self.scenario.artifacts:self.post('session/'+sid+'/inspect',dict(artifact_id=art.id,notes='Observed synthetic fixture'))
 def finding(self,step):
  return dict(step_id=step.step_id,claim_text=' '.join(step.accepted_findings_keywords)+' '+('Detailed supporting text. '*4),cited_evidence_ids=step.required_evidence_ids,selected_hypothesis_id=self.scenario.answer_key.correct_hypotheses[0] if self.scenario.answer_key.correct_hypotheses else None,containment_selection=' '.join(self.scenario.answer_key.required_containment_actions),defensive_recommendation=' '.join(self.scenario.answer_key.required_defensive_recommendations))
 def test_adapter_single_mount_rebind_and_conflict(self):
  self.assertIs(attach_investigation_to_app(self.app),self.app.state.investigation)
  engine=InvestigationEngine(InvestigationProgressStore(self.db));attach_investigation_to_app(self.app,engine=engine)
  def walk(routes):
   for r in routes:
    if getattr(r,'path','').startswith('/api/investigation/'):yield r.path,tuple(sorted(r.methods))
    nested=getattr(r,'original_router',None)
    if nested is not None:yield from walk(nested.routes)
  routes=list(walk(self.app.routes));self.assertEqual(len(routes),11);self.assertEqual(len(set(routes)),11)
  app=FastAPI();app.get('/api/investigation/scenarios')(lambda:{})
  with self.assertRaises(ValueError):attach_investigation_to_app(app,engine=engine)
 def test_main_and_academy_navigation_and_csp(self):
  main=self.c.get('/');self.assertIn('href="/static/investigation.html"',main.text);self.assertIn('/static/model-manager.js',main.text)
  self.assertIn('href="/static/investigation.html"',self.c.get('/static/academy.html').text)
  self.assertNotIn("'unsafe-inline'",main.headers.get('content-security-policy',''))
  for path in ['investigation.html','investigation.js','investigation.css']:self.assertEqual(self.c.get('/static/'+path).status_code,200)
 def test_all_scenarios_are_inert_and_synthetic(self):
  scenarios=self.c.get('/api/investigation/scenarios').json()['scenarios'];self.assertEqual(len(scenarios),6)
  with patch('subprocess.Popen',side_effect=AssertionError('execution forbidden')),patch('os.system',side_effect=AssertionError('execution forbidden')):
   for scenario in scenarios:
    detail=self.c.get('/api/investigation/scenarios/'+scenario['id']).json();sid='inert-'+scenario['id'];self.start(sid,next(s for s in get_all_scenarios() if s.id==scenario['id']))
    for art in detail['artifacts']:
     self.assertIn(SAFETY_WATERMARK,art['content']);r=self.post('session/'+sid+'/inspect',dict(artifact_id=art['id'],notes='$(not-a-command); javascript:alert(1)'));self.assertEqual(r['artifact']['content'],art['content'])
  self.assertEqual(self.model.calls,[])
 def test_origin_boundary_and_invalid_resources(self):
  self.assertEqual(self.c.get('/api/investigation/scenarios',headers={'Origin':'https://untrusted.example'}).status_code,403)
  self.assertEqual(self.c.post('/api/investigation/session/start',json={'scenario_id':self.scenario.id},headers={'Origin':'https://untrusted.example'}).status_code,403)
  for path in ['scenarios/missing','session/missing']:self.assertEqual(self.c.get('/api/investigation/'+path).status_code,404)
  self.assertEqual(self.c.post('/api/investigation/session/start',json={'scenario_id':'missing'}).status_code,400)
  self.start();self.assertEqual(self.c.post('/api/investigation/session/probe/inspect',json={'artifact_id':'../../real-file'}).status_code,400)
 def test_repeated_confusion_side_question_and_three_reinitializations(self):
  self.start();texts=[]
  for level in range(1,4):
   r=self.post('session/probe/chat',{'message':'x.x'});self.assertEqual(r['level'],level);texts.append(r['response'])
  self.assertEqual(len(set(texts)),3)
  self.post('session/probe/chat',{'message':'What does SPF mean?'});before=self.state();self.assertTrue(before['in_side_question'])
  for _ in range(3):
   with TestClient(create_app(self.settings,RecordingModel())) as c:self.assertEqual(c.get('/api/investigation/session/probe').json()['session'],before)
  returned=self.post('session/probe/chat',{'message':'go back'});self.assertEqual(returned['action'],'returned_to_bookmark');self.assertEqual(returned['current_step_id'],before['current_step_id'])
  with closing(sqlite3.connect(self.db)) as db:self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
 def test_academy_core_teaching_and_model_selection_are_independent(self):
  sid=self.c.post('/api/conversations',json={'mode':'teacher'}).json()['id'];url='/api/conversations/'+sid+'/messages';self.c.post(url,json={'message':'Teach me Python loops'});self.c.post(url,json={'message':'x.x'})
  before=self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
  academy=dict(session_id='coexist',lesson_id='linux_shell_and_navigation',message='x.x');self.assertEqual(self.c.post('/api/academy/chat',json=academy).json()['level'],1)
  with patch.object(self.app.state.model_manager,'list_installed_tags',AsyncMock(return_value=['fixture:latest'])):self.assertEqual(self.c.post('/api/models/select',json={'model':'fixture:latest'}).status_code,200)
  self.start();self.post('session/probe/chat',{'message':'x.x'});self.inspect_all()
  self.assertEqual(self.c.post('/api/academy/chat',json=academy).json()['level'],2);self.assertEqual(self.app.state.teaching.adaptive_engine.get_or_create_state(sid),before);self.assertEqual(self.app.state.model_manager.active_model,'fixture:latest')
 def test_restart_clears_persisted_evidence_findings_and_report(self):
  self.start();self.inspect_all();self.post('session/probe/finding',self.finding(self.scenario.guided_steps[0]));self.post('session/probe/report')
  restarted=self.post('session/probe/restart')['session'];restored=self.state()
  self.assertEqual(restored['collected_evidence_ids'],[],restored);self.assertEqual(restored['submitted_findings'],{});self.assertIsNone(restored['report']);self.assertEqual(restored,restarted)
 def test_scenario_change_does_not_inherit_old_evidence(self):
  self.start();self.inspect_all();second=get_all_scenarios()[1];self.start(scenario=second)
  self.assertEqual(self.state()['collected_evidence_ids'],[],self.state())
 def test_report_requires_findings_before_claiming_confirmation(self):
  self.start();report=self.post('session/probe/report')['report']
  self.assertNotIn('confirmed root cause',report['executive_summary'].lower(),report);self.assertEqual(report['containment_actions_taken'],[])
 def test_report_is_explicitly_simulated(self):
  self.start();report=self.post('session/probe/report')['report']
  self.assertTrue(any(word in str(report).lower() for word in ['simulated','synthetic','hypothetical']),report)
 def test_uninspected_citations_cannot_pass(self):
  self.start();step=self.scenario.guided_steps[0];evaluation=self.post('session/probe/finding',self.finding(step))['evaluation']
  self.assertFalse(evaluation['is_passing'],evaluation)
 def test_keyword_list_is_not_proof_of_reasoning(self):
  self.start();self.inspect_all();step=self.scenario.guided_steps[0];finding=self.finding(step);finding['claim_text']=' '.join(step.accepted_findings_keywords)+' irrelevant '*12
  evaluation=self.post('session/probe/finding',finding)['evaluation'];self.assertFalse(evaluation['is_passing'],evaluation)
 def test_out_of_order_steps_cannot_complete_investigation(self):
  self.start();self.inspect_all();last=self.scenario.guided_steps[-1];result=self.post('session/probe/finding',self.finding(last))
  self.assertNotEqual(result['session_state']['status'],'completed',result)
 def test_partial_report_cannot_award_distinction(self):
  self.start();self.inspect_all();self.post('session/probe/finding',self.finding(self.scenario.guided_steps[0]));report=self.post('session/probe/report')['report']
  self.assertNotEqual(report['investigation_grade'],'Distinction',report)
