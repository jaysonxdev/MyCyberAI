"""Phase 10 security repair tests: threads/ASGI and disposable SQLite only."""
import json,sqlite3,unittest,hashlib
from pathlib import Path
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.supervised_lab.models import TargetScope,AuditAction
from mycyberai.supervised_lab.audit import AuditJournal,GENESIS_HASH
from mycyberai.supervised_lab.adapter import create_standalone_supervised_app
from test_final_teaching import RecordingModel
import test_phase10_integration as fixtures

class Phase10SecurityRepairTests(unittest.TestCase):
 setUp=fixtures.Phase10IntegrationTests.setUp
 request=fixtures.Phase10IntegrationTests.request
 create=fixtures.Phase10IntegrationTests.create
 propose=fixtures.Phase10IntegrationTests.propose
 approved=fixtures.Phase10IntegrationTests.approved
 execute=fixtures.Phase10IntegrationTests.execute
 def race(self,sid,proposals):
  barrier=Barrier(2)
  with TestClient(create_app(self.settings,RecordingModel())) as first,TestClient(create_app(self.settings,RecordingModel())) as second:
   def send(client,pair):
    barrier.wait(timeout=10);r=client.post('/api/supervised/session/'+sid+'/execute',json={'proposal_id':pair[0],'approval_token':pair[1]});return r.status_code,r.json()
   with ThreadPoolExecutor(max_workers=2) as pool:
    futures=[pool.submit(send,c,p) for c,p in zip([first,second],proposals)];return [f.result(timeout=30) for f in futures]
 def test_concurrent_requests_on_distinct_apps_consume_once(self):
  sid=self.create();pair=self.approved(sid);results=self.race(sid,[pair,pair]);self.assertEqual(sorted(code for code,_ in results),[200,403],results)
  manager=self.app.state.supervised;self.assertEqual(manager.store.get_session(sid).action_count,1);self.assertEqual(len(manager.store.get_session_simulations(sid)),1);self.assertTrue(manager.audit.verify_integrity().is_valid)
 def test_concurrent_different_approvals_cannot_exceed_quota(self):
  sid=self.create();pairs=[self.approved(sid),self.approved(sid)]
  with closing(sqlite3.connect(self.app.state.supervised.store.db_path)) as db,db:db.execute('UPDATE supervised_sessions SET max_actions=1 WHERE session_id=?',(sid,))
  results=self.race(sid,pairs);self.assertEqual(sorted(code for code,_ in results),[200,403],results);self.assertEqual(self.app.state.supervised.store.get_session(sid).action_count,1)
 def test_revocation_and_consumption_are_linearized(self):
  sid=self.create();pid,token=self.approved(sid);barrier=Barrier(2)
  with TestClient(create_app(self.settings,RecordingModel())) as first,TestClient(create_app(self.settings,RecordingModel())) as second:
   def execute():barrier.wait(timeout=10);return first.post('/api/supervised/session/'+sid+'/execute',json={'proposal_id':pid,'approval_token':token}).status_code
   def revoke():barrier.wait(timeout=10);return second.post('/api/supervised/session/'+sid+'/revoke',json={'proposal_id':pid,'user_id':'fixture-owner'}).status_code
   with ThreadPoolExecutor(max_workers=2) as pool:
    a=pool.submit(execute);b=pool.submit(revoke);codes=(a.result(timeout=30),b.result(timeout=30))
  self.assertIn(codes,[(200,400),(403,200)],codes);self.assertTrue(self.app.state.supervised.audit.verify_integrity().is_valid)
 def test_failed_persistence_rolls_back_consumption_quota_and_success_audit(self):
  sid=self.create();pid,token=self.approved(sid);manager=self.app.state.supervised
  with patch.object(manager.store,'save_simulation_result',side_effect=RuntimeError('injected failure')):
   self.assertNotEqual(self.execute(sid,pid,token).status_code,200)
  self.assertEqual(manager.store.get_proposal(pid).approval_status.value,'APPROVED');self.assertEqual(manager.store.get_session(sid).action_count,0);self.assertEqual(manager.store.get_session_simulations(sid),[])
  records=manager.audit.get_session_records(sid);self.assertNotIn(AuditAction.SIMULATION_EXECUTED,[r.action for r in records]);self.assertIn(AuditAction.ERROR,[r.action for r in records]);self.assertEqual(self.execute(sid,pid,token).status_code,200)
 def test_execution_audit_binds_approver_and_action_without_inventing_actor_identity(self):
  sid=self.create();pid,token=self.approved(sid);self.assertEqual(self.execute(sid,pid,token).status_code,200);records=self.app.state.supervised.audit.get_session_records(sid)
  grant=next(r for r in records if r.action==AuditAction.APPROVAL_GRANTED);result=next(r for r in records if r.action==AuditAction.SIMULATION_EXECUTED)
  self.assertEqual(grant.user_id,'fixture-owner');self.assertIsNone(result.user_id);self.assertEqual(result.details['actor_kind'],'LOCAL_SIMULATION_ENGINE');self.assertEqual(result.details['approval_actor_label'],grant.user_id);self.assertEqual(result.details['action_hash'],grant.details['action_hash']);self.assertTrue(self.app.state.supervised.audit.verify_integrity().is_valid)
 def test_audit_actor_identity_and_payload_corruption_are_detected(self):
  for column,value in [('user_id','fake-actor'),('audit_id','fake-id'),('details_json','{}'),('action','ERROR')]:
   with self.subTest(column=column):
    sid=self.create();audit=self.app.state.supervised.audit
    with closing(sqlite3.connect(audit.db_path)) as db,db:
     seq=db.execute('SELECT max(sequence_number) FROM supervised_audit_journal').fetchone()[0];old=db.execute('SELECT '+column+' FROM supervised_audit_journal WHERE sequence_number=?',(seq,)).fetchone()[0];db.execute('UPDATE supervised_audit_journal SET '+column+'=? WHERE sequence_number=?',(value,seq))
    self.assertFalse(audit.verify_integrity().is_valid)
    with closing(sqlite3.connect(audit.db_path)) as db,db:db.execute('UPDATE supervised_audit_journal SET '+column+'=? WHERE sequence_number=?',(old,seq))
    self.assertTrue(audit.verify_integrity().is_valid)
 def test_corrupt_audit_blocks_actions_without_consuming_authorization(self):
  sid=self.create();pid,token=self.approved(sid);manager=self.app.state.supervised
  with closing(sqlite3.connect(manager.audit.db_path)) as db,db:db.execute("UPDATE supervised_audit_journal SET user_id='forged' WHERE sequence_number=1")
  self.assertNotEqual(self.execute(sid,pid,token).status_code,200);self.assertEqual(manager.store.get_session(sid).action_count,0);self.assertEqual(manager.store.get_proposal(pid).approval_status.value,'APPROVED')
 def test_changed_immutable_proposal_fields_never_execute(self):
  for column,value in [('command_preview','changed'),('title','changed'),('target','other.internal'),('parameters_json','{"path":"/elsewhere"}'),('risk_level','CRITICAL'),('valid_until','2099-01-01T00:00:00+00:00'),('user_id','other'),('action_hash','fake')]:
   with self.subTest(column=column):
    sid=self.create();pid,token=self.approved(sid)
    with closing(sqlite3.connect(self.app.state.supervised.store.db_path)) as db,db:db.execute('UPDATE supervised_proposals SET '+column+'=? WHERE proposal_id=?',(value,pid))
    self.assertNotEqual(self.execute(sid,pid,token).status_code,200);self.assertEqual(self.app.state.supervised.store.get_session(sid).action_count,0)
 def test_recomputed_row_hash_cannot_replace_an_audited_grant(self):
  sid=self.create();pid,token=self.approved(sid);manager=self.app.state.supervised;proposal=manager.store.get_proposal(pid);proposal.command_preview='different preview';digest=manager.approval_mgr.proposal_hash(proposal)
  with closing(sqlite3.connect(manager.store.db_path)) as db,db:db.execute('UPDATE supervised_proposals SET command_preview=?,action_hash=? WHERE proposal_id=?',(proposal.command_preview,digest,pid))
  self.assertNotEqual(self.execute(sid,pid,token).status_code,200);self.assertEqual(manager.store.get_session(sid).action_count,0)
 def test_terminal_decisions_cannot_be_restored_by_stale_store_write(self):
  sid=self.create();pid,token=self.approved(sid);stale=self.app.state.supervised.store.get_proposal(pid);self.execute(sid,pid,token)
  with self.assertRaises(ValueError):self.app.state.supervised.store.save_proposal(stale)
  self.assertEqual(self.execute(sid,pid,token).status_code,403)
 def test_virtual_paths_and_explicit_ports_are_canonical_and_fail_closed(self):
  validator=self.app.state.supervised.approval_mgr;scope=TargetScope(allowed_hosts=['fixture.internal'],allowed_paths=['/opt/fixture'],allowed_ports=[443])
  for path in ['/opt/fixture/../escape','/opt/fixture-sibling','relative','/opt/fixture/%2e%2e/x','/opt/fixture\\..\\escape']:
   self.assertFalse(validator.validate_target_scope('fixture.internal:443',scope,{'path':path})[0],path)
  self.assertTrue(validator.validate_target_scope('fixture.internal:443',scope,{'path':'/opt/fixture/sub/../file','port':443})[0])
  for params in [{'path':'/opt/fixture','port':22},{'path':'/opt/fixture','ports':[443,22]},{'path':'/opt/fixture','log':'/outside'},{'path':'/opt/fixture','host':'external.invalid'},{'path':'/opt/fixture','port':True}]:self.assertFalse(validator.validate_target_scope('fixture.internal:443',scope,params)[0],params)
  self.assertFalse(validator.validate_target_scope('fixture.internal',TargetScope(),{})[0])
  self.assertFalse(validator.validate_target_scope('fixture.internal:22',TargetScope(allowed_hosts=['fixture.internal']),{})[0])
 def test_ipv6_and_malformed_ports_never_trigger_network_access(self):
  validator=self.app.state.supervised.approval_mgr;scope=TargetScope(allowed_cidrs=['2001:db8::/32'],allowed_ports=[443])
  self.assertTrue(validator.validate_target_scope('[2001:db8::10]:443',scope,{'port':443})[0]);self.assertFalse(validator.validate_target_scope('[2001:db8::10]:22',scope,{'port':22})[0])
  for target in ['fixture.internal:abc','fixture.internal:65536','fixture.internal:22:80','fixture.internal:','user@fixture.internal']:self.assertFalse(validator.validate_target_scope(target,TargetScope(allowed_hosts=['fixture.internal']),{})[0])
 def test_legacy_actor_unbound_journal_is_preserved_but_not_retrusted(self):
  dbpath=str(Path(self.temp.name)/'legacy.sqlite')
  with closing(sqlite3.connect(dbpath)) as db,db:
   db.execute('CREATE TABLE supervised_audit_journal (sequence_number INTEGER PRIMARY KEY,audit_id TEXT,timestamp TEXT,session_id TEXT,user_id TEXT,action TEXT,correlation_id TEXT,reason_code TEXT,details_json TEXT,previous_hash TEXT,entry_hash TEXT)')
   db.execute('INSERT INTO supervised_audit_journal VALUES (1,?,?,?,?,?,?,?,?,?,?)',('old-id','old-time','old-session','old-actor','SESSION_CREATED','old-correlation','old-reason','{}',GENESIS_HASH,'old-unbound-hash'))
  for _ in range(3):
   audit=AuditJournal(dbpath);result=audit.verify_integrity();self.assertFalse(result.is_valid);self.assertFalse(result.tampered);self.assertIn('Legacy',result.mismatch_details)
   with self.assertRaises(ValueError):audit.record_event(AuditAction.SESSION_CREATED,'new-event')
  with closing(sqlite3.connect(dbpath)) as db:self.assertEqual(db.execute('SELECT user_id,entry_hash,hash_version FROM supervised_audit_journal').fetchall(),[('old-actor','old-unbound-hash',1)])
  manager=create_standalone_supervised_app(dbpath).state.supervised
  with self.assertRaises(ValueError):manager.create_session('ex_linux_fs')
  self.assertEqual(manager.store.get_session_simulations('old-session'),[])

 def test_direct_simulator_rolls_back_if_execution_audit_fails(self):
  sid=self.create();pid,token=self.approved(sid);manager=self.app.state.supervised;proposal=manager.store.get_proposal(pid);record=manager.audit.record_event
  def fail_execution(*args,**kwargs):
   if kwargs.get('action')==AuditAction.SIMULATION_EXECUTED:raise RuntimeError('injected audit failure')
   return record(*args,**kwargs)
  with patch.object(manager.audit,'record_event',side_effect=fail_execution):
   with self.assertRaises(RuntimeError):manager.simulator.execute_simulation(sid,proposal,token,proposal.action_type,proposal.target,proposal.parameters)
  self.assertEqual(manager.store.get_session(sid).action_count,0);self.assertEqual(manager.store.get_proposal(pid).approval_status.value,'APPROVED');self.assertTrue(manager.audit.verify_integrity().is_valid)

 def test_deadline_is_rechecked_at_durable_consumption(self):
  from datetime import datetime,timedelta
  sid=self.create();pid,token=self.approved(sid);deadline=datetime.fromisoformat(self.app.state.supervised.store.get_proposal(pid).valid_until)
  with patch('mycyberai.supervised_lab.approval.datetime') as clock:
   clock.now.side_effect=[deadline-timedelta(seconds=1),deadline+timedelta(seconds=1)];clock.fromisoformat.side_effect=datetime.fromisoformat
   self.assertEqual(self.execute(sid,pid,token).status_code,403)
  self.assertEqual(self.app.state.supervised.store.get_session(sid).action_count,0)
 def test_stale_view_cannot_hide_changed_bound_metadata(self):
  sid=self.create();pid,token=self.approved(sid);manager=self.app.state.supervised;stale=manager.store.get_proposal(pid)
  with closing(sqlite3.connect(manager.store.db_path)) as db,db:db.execute("UPDATE supervised_proposals SET risk_level='CRITICAL' WHERE proposal_id=?",(pid,))
  with patch.object(manager.store,'get_proposal',return_value=stale):self.assertEqual(self.execute(sid,pid,token).status_code,403)
  self.assertEqual(manager.store.get_session(sid).action_count,0)
