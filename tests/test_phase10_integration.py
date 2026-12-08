"""Independent Phase 10 acceptance. In-process API, disposable DBs, no live tools."""
import sqlite3,unittest
from datetime import datetime as Clock, timedelta
from mycyberai.supervised_lab.exercises import SIMULATION_BANNER
from contextlib import closing
from unittest.mock import patch,AsyncMock
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.supervised_lab import attach_supervised_to_app
from mycyberai.supervised_lab.models import TargetScope
from test_final_teaching import RecordingModel
import test_academy_integration as fixtures

class Phase10IntegrationTests(unittest.TestCase):
 setUp=fixtures.AcademyIntegrationTests.setUp
 def request(self,path,body=None):return self.c.post('/api/supervised/'+path,json=body or {})
 def create(self,exercise='ex_linux_fs'):
  r=self.request('session/create',{'exercise_id':exercise,'user_id':'fixture-owner'});self.assertEqual(r.status_code,200,r.text);return r.json()['session']['session_id']
 def propose(self,sid,exercise='ex_linux_fs',change=None):
  detail=self.c.get('/api/supervised/exercises/'+exercise).json();body=detail['predefined_actions'][0].copy();body.update(change or {});return self.request('session/'+sid+'/propose',body)
 def approved(self,sid,exercise='ex_linux_fs'):
  r=self.propose(sid,exercise);self.assertEqual(r.status_code,200,r.text);pid=r.json()['proposal']['proposal_id'];r=self.request('session/'+sid+'/approve',{'proposal_id':pid,'approved':True,'user_id':'fixture-owner'});self.assertEqual(r.status_code,200,r.text);return pid,r.json()['proposal']['approval_token']
 def execute(self,sid,pid,token):return self.request('session/'+sid+'/execute',{'proposal_id':pid,'approval_token':token})
 def test_mount_is_unique_rebindable_and_preserves_legacy_routes(self):
  manager=self.app.state.supervised;self.assertIs(attach_supervised_to_app(self.app),manager);attach_supervised_to_app(self.app,manager=manager)
  def walk(routes):
   for r in routes:
    if getattr(r,'path','').startswith('/api/supervised/'):yield r.path,tuple(sorted(r.methods))
    nested=getattr(r,'original_router',None)
    if nested is not None:yield from walk(nested.routes)
  routes=list(walk(self.app.routes));self.assertEqual(len(routes),19);self.assertEqual(len(set(routes)),19)
  other=FastAPI();other.get('/api/supervised/exercises')(lambda:{})
  with self.assertRaises(ValueError):attach_supervised_to_app(other,manager=manager)
  self.assertEqual(self.c.post('/api/supervised/sessions/no-such-session/live').status_code,403)
 def test_database_schema_collision_is_isolated(self):
  self.create();self.assertEqual(self.app.state.supervised.store.db_path,self.db+'.phase10.sqlite3')
  with closing(sqlite3.connect(self.db)) as db:old={r[1] for r in db.execute('PRAGMA table_info(supervised_sessions)')}
  with closing(sqlite3.connect(self.db+'.phase10.sqlite3')) as db:new={r[1] for r in db.execute('PRAGMA table_info(supervised_sessions)')};self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
  self.assertIn('id',old);self.assertNotIn('session_id',old);self.assertIn('session_id',new)
 def test_native_navigation_assets_and_origin_boundary(self):
  main=self.c.get('/');self.assertIn('href="/static/supervised_lab.html"',main.text);self.assertNotIn("'unsafe-inline'",main.headers.get('content-security-policy',''))
  for file in ['supervised_lab.html','supervised_lab.js','supervised_lab.css']:self.assertEqual(self.c.get('/static/'+file).status_code,200)
  self.assertEqual(self.c.get('/api/supervised/exercises',headers={'Origin':'https://untrusted.example'}).status_code,403)
  self.assertEqual(self.c.post('/api/supervised/session/create',json={'exercise_id':'ex_linux_fs'},headers={'Origin':'https://untrusted.example'}).status_code,403)
 def test_all_exercises_remain_inert_and_labeled(self):
  exercises=self.c.get('/api/supervised/exercises').json()['exercises'];self.assertEqual(len(exercises),8)
  with patch('subprocess.Popen',side_effect=AssertionError('no host execution')),patch('os.system',side_effect=AssertionError('no host execution')):
   for exercise in exercises:
    sid=self.create(exercise['exercise_id']);pid,token=self.approved(sid,exercise['exercise_id']);r=self.execute(sid,pid,token);self.assertEqual(r.status_code,200,r.text);self.assertTrue(r.json()['result']['simulated_output'].lstrip().startswith(SIMULATION_BANNER.rstrip()))
  self.assertEqual(self.model.calls,[])
 def test_explicit_approval_wrong_token_cross_session_and_replay(self):
  sid=self.create();p=self.propose(sid).json()['proposal'];self.assertNotEqual(self.execute(sid,p['proposal_id'],'missing').status_code,200)
  pid,token=self.approved(sid);other=self.create();self.assertNotEqual(self.execute(other,pid,token).status_code,200);self.assertEqual(self.execute(sid,pid,token).status_code,200);self.assertEqual(self.execute(sid,pid,token).status_code,403)
 def test_expiry_revocation_and_pause_deny_simulation(self):
  sid=self.create();pid,token=self.approved(sid);self.request('session/'+sid+'/revoke',{'proposal_id':pid});self.assertEqual(self.execute(sid,pid,token).status_code,403)
  pid,token=self.approved(sid);proposal=self.app.state.supervised.store.get_proposal(pid)
  with patch('mycyberai.supervised_lab.approval.datetime') as clock:
   clock.now.return_value=Clock.fromisoformat(proposal.valid_until)+timedelta(seconds=1);clock.fromisoformat.side_effect=Clock.fromisoformat
   self.assertEqual(self.execute(sid,pid,token).status_code,403)
  pid,token=self.approved(sid);self.request('session/'+sid+'/pause');self.assertNotEqual(self.execute(sid,pid,token).status_code,200);self.request('session/'+sid+'/resume');self.assertEqual(self.execute(sid,pid,token).status_code,200)
  session=self.app.state.supervised.store.get_session(sid)
  with patch('mycyberai.supervised_lab.session.datetime') as clock:
   clock.now.return_value=Clock.fromisoformat(session.expires_at)+timedelta(seconds=1);clock.fromisoformat.side_effect=Clock.fromisoformat
   self.assertNotEqual(self.propose(sid).status_code,200)
 def test_restart_preserves_consumption_and_audit(self):
  sid=self.create();pid,token=self.approved(sid);self.assertEqual(self.execute(sid,pid,token).status_code,200);before=self.c.get('/api/supervised/session/'+sid).json()
  for _ in range(3):
   with TestClient(create_app(self.settings,RecordingModel())) as c:
    self.assertEqual(c.get('/api/supervised/session/'+sid).json(),before);self.assertEqual(c.post('/api/supervised/session/'+sid+'/execute',json={'proposal_id':pid,'approval_token':token}).status_code,403);self.assertTrue(c.get('/api/supervised/audit/verify').json()['is_valid'])
 def test_core_academy_investigation_and_model_state_remain_independent(self):
  sid=self.c.post('/api/conversations',json={'mode':'teacher'}).json()['id'];self.c.post('/api/conversations/'+sid+'/messages',json={'message':'Teach me Python loops'});before=self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
  academy={'session_id':'coexist','lesson_id':'linux_shell_and_navigation','message':'x.x'};self.assertEqual(self.c.post('/api/academy/chat',json=academy).json()['level'],1)
  self.c.post('/api/investigation/session/start',json={'scenario_id':'scenario_ssh_brute_force','session_id':'coexist'});inv=self.c.get('/api/investigation/session/coexist').json()['session']
  with patch.object(self.app.state.model_manager,'list_installed_tags',AsyncMock(return_value=['fixture:latest'])):self.assertEqual(self.c.post('/api/models/select',json={'model':'fixture:latest'}).status_code,200)
  lab=self.create();pid,token=self.approved(lab);self.assertEqual(self.execute(lab,pid,token).status_code,200)
  self.assertEqual(self.app.state.teaching.adaptive_engine.get_or_create_state(sid),before);self.assertEqual(self.c.post('/api/academy/chat',json=academy).json()['level'],2);self.assertEqual(self.c.get('/api/investigation/session/coexist').json()['session'],inv);self.assertEqual(self.app.state.model_manager.active_model,'fixture:latest')
 def test_canonical_path_scope_rejects_traversal(self):
  scope=TargetScope(allowed_hosts=['fixture.internal'],allowed_paths=['/opt/fixture/'])
  allowed,reason=self.app.state.supervised.approval_mgr.validate_target_scope('fixture.internal',scope,{'path':'/opt/fixture/../../outside-fixture'})
  self.assertFalse(allowed,reason)
 def test_scope_rejects_unapproved_ports(self):
  scope=TargetScope(allowed_hosts=['fixture.internal'],allowed_ports=[443])
  allowed,reason=self.app.state.supervised.approval_mgr.validate_target_scope('fixture.internal:22',scope,{'port':22});self.assertFalse(allowed,reason)
 def test_audit_actor_tampering_is_detected(self):
  self.create();path=self.app.state.supervised.audit.db_path
  with closing(sqlite3.connect(path)) as db,db:db.execute("UPDATE supervised_audit_journal SET user_id='forged-actor' WHERE sequence_number=1")
  result=self.c.get('/api/supervised/audit/verify').json();self.assertFalse(result['is_valid'],result)
 def test_command_preview_cannot_change_after_approval(self):
  sid=self.create();pid,token=self.approved(sid)
  with closing(sqlite3.connect(self.app.state.supervised.store.db_path)) as db,db:db.execute('UPDATE supervised_proposals SET command_preview=? WHERE proposal_id=?',('unapproved-command-preview',pid))
  r=self.execute(sid,pid,token);self.assertNotEqual(r.status_code,200,r.text)
 def test_stale_proposal_read_cannot_replay_consumed_approval(self):
  sid=self.create();pid,token=self.approved(sid);stale=self.app.state.supervised.store.get_proposal(pid);self.assertEqual(self.execute(sid,pid,token).status_code,200)
  # Deterministic interleaving: another request read APPROVED before first committed CONSUMED.
  with patch.object(self.app.state.supervised.store,'get_proposal',return_value=stale):r=self.execute(sid,pid,token)
  self.assertNotEqual(r.status_code,200,r.text)
 def test_preapproved_actions_cannot_bypass_execution_quota(self):
  sid=self.create();quota=self.app.state.supervised.store.get_session(sid).max_actions;proposals=[self.approved(sid) for _ in range(quota+1)]
  for proposal in proposals[:quota]:self.assertEqual(self.execute(sid,*proposal).status_code,200)
  r=self.execute(sid,*proposals[-1]);self.assertNotEqual(r.status_code,200,r.text)
