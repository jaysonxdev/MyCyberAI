"""v3 preserves legacy security intent with explicit fixtures and issued callbacks."""
import asyncio,copy,sqlite3,tempfile,unittest
from contextlib import closing
from pathlib import Path
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode
from test_phase15_repair import private_fixture
from test_phase17_replay_preflight_v2 import provision,open_fixture,issued_researcher_callback,domain_snapshot
FIXTURE_VERSION=3
REPLACEMENTS={
 'sentinel_replay':'test_phase17_replay_preflight_v2.ReplayPreflightV2.test_consumed_control_callback_rejected_after_recreation_without_domain_mutation',
 'consumed_context':'test_phase17_replay_repair.ReplayRepair.test_context_change_after_consumption_cannot_rebind_intent',
 'stale_mode':'test_phase17_replay_repair.ReplayRepair.test_stale_mode_context',
 'job_context':'test_phase17_replay_repair.ReplayRepair.test_job_context_change_rejects_old_control',
 'job_denial':'test_phase17_replay_repair.ReplayRepair.test_job_control_valid_and_replay',
 'stop_atomicity':'test_phase17_reset_repair.ResetSafety.test_stop_and_cancelled_jobs_commit_together'}
class LegacyV3(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=private_fixture(self.temp.name)
  self.clock=lambda:1000000000.;provision(self.root,self.clock);self.ctrl,self.bot=open_fixture(self.root,self.clock)
 def seed(self,status='QUEUED'):
  with closing(sqlite3.connect(self.ctrl.db_path)) as db,db:db.execute("INSERT INTO jobs(job_id,agent_mode,title,objective,status,created_at) VALUES('sentinel','ASSISTANT','synthetic','No execution',?,'2026-01-01')",(status,))
 def raw(self,action,update=31416):
  token=self.bot.issue_callback(action,message_id=99)
  return {'update_id':update,'callback_query':{'id':'fixture-'+str(update),'from':{'id':11111},'message':{'message_id':99,'chat':{'id':22222}},'data':token}}
 def test_sentinel_replay(self):
  self.seed();raw=issued_researcher_callback(self.bot);self.assertTrue(asyncio.run(self.bot.process_update(raw))[0])
  self.assertFalse(asyncio.run(self.bot.process_update(copy.deepcopy(raw)))[0]);ctrl,bot=open_fixture(self.root,self.clock);before=domain_snapshot(ctrl)
  self.assertFalse(asyncio.run(bot.process_update(raw))[0]);self.assertEqual(domain_snapshot(ctrl),before)
 def test_consumed_context(self):
  raw=issued_researcher_callback(self.bot);allowed,_,old=self.bot.auth_guard.validate_update(raw);self.assertTrue(allowed)
  self.assertTrue(asyncio.run(self.bot.process_update(self.raw('mode:pentester')))[0]);self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)
  self.assertEqual(asyncio.run(self.bot.handle_callback_query(old)),'UNAUTHORIZED_CALLBACK_DISPATCH');self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)
 def test_stale_mode(self):
  old=self.raw('mode:researcher',31418)
  self.assertTrue(asyncio.run(self.bot.process_update(self.raw('mode:pentester',31417)))[0])
  self.assertFalse(asyncio.run(self.bot.process_update(old))[0]);self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)
 def test_job_context(self):
  self.seed();old=self.raw('job_pause:sentinel')
  with closing(sqlite3.connect(self.ctrl.db_path)) as db,db:db.execute("UPDATE jobs SET status='CANCELLED' WHERE job_id='sentinel'")
  self.assertFalse(asyncio.run(self.bot.process_update(old))[0]);self.assertEqual(self.ctrl.get_job('sentinel').status.value,'CANCELLED')
 def test_job_denial(self):
  self.seed();raw=self.raw('job_pause:sentinel');self.assertEqual(asyncio.run(self.bot.process_update(raw)),(True,'AUTHORIZATION_DENIED'))
  self.assertFalse(asyncio.run(self.bot.process_update(raw))[0]);self.assertEqual(self.ctrl.get_job('sentinel').status.value,'QUEUED')
 def test_stop_atomicity(self):
  self.seed();self.ctrl.trigger_emergency_kill_switch('synthetic');fresh=UnifiedAgentController(self.ctrl.db_path)
  self.assertTrue(fresh._emergency_kill_engaged);self.assertEqual(fresh.get_job('sentinel').status.value,'CANCELLED')
