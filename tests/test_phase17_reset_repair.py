"""Offline remote reset is unavailable, not a simulated authenticated authority."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.unified_agents import routes
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode

class ResetSafety(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'controller.sqlite3';self.controller=UnifiedAgentController(str(self.path))
        self.old=routes._controller;routes._controller=self.controller;self.addCleanup(setattr,routes,'_controller',self.old)
        self.app=FastAPI();self.app.include_router(routes.router)
        self.controller.trigger_emergency_kill_switch('synthetic stop')
    def denied(self,payload=None,headers=None):
        with TestClient(self.app) as client:r=client.post('/api/agents/kill-switch/reset',json=payload,headers=headers or {})
        self.assertEqual(r.status_code,403);self.assertTrue(self.controller._emergency_kill_engaged)
        return r
    def test_missing_authentication_and_body(self):self.denied()
    def test_invalid_authentication(self):self.denied({'admin_passphrase':'invalid'}, {'Authorization':'Bearer fake-fixture'})
    def test_expired_credentials(self):self.denied({'approval_id':'expired-fixture','expires_at':0},{'Authorization':'Bearer expired-fixture'})
    def test_forged_admin_roles_headers_and_labels(self):
        self.denied({'operator':'Max','user_id':1,'role':'admin'},{'X-User-ID':'1','X-Role':'admin','X-Authenticated':'true'})
        self.assertTrue(all(r.operator=='UNAUTHENTICATED' for r in self.controller.get_recent_audit_receipts() if r.action=='KILL_SWITCH_RESET_REJECTED'))
    def test_retired_public_credentials(self):
        for value in ['MYCYBERAI_AUTHORIZED_ADMIN_RELEASE','MYCYBERAI_UNIFIED_RESET']:
            self.denied({'admin_passphrase':value})
            self.assertFalse(self.controller.reset_kill_switch(value,operator='claimed-admin'))
    def test_telegram_labels_do_not_grant_release(self):
        self.denied({'operator':'telegram:authorized-user','telegram_user_id':123,'chat_id':456,'mode':'RESEARCHER'})
        self.assertFalse(self.controller.reset_kill_switch('telegram-token',operator='telegram_admin'))
    def test_cross_session_approval_rejected(self):
        self.denied({'session_id':'another-session','action':'emergency_stop.release','approval':'fixture'})
    def test_unrelated_action_approval_rejected(self):self.denied({'approval':'fixture','action':'switch_mode'})
    def test_replayed_requests_remain_denied(self):
        for _ in range(3):self.denied({'nonce':'same-fixture','approval_id':'same-fixture'})
        self.assertTrue(self.controller._emergency_kill_engaged)
    def test_concurrent_resets_never_release_or_fork_audit(self):
        controllers=[UnifiedAgentController(str(self.path)) for _ in range(3)]
        def request(i):return controllers[i%3].reset_kill_switch('fixture',operator='admin')
        with ThreadPoolExecutor(4) as pool:self.assertEqual(list(pool.map(request,range(12))),[False]*12)
        self.assertTrue(all(c._emergency_kill_engaged for c in controllers))
        self.assertTrue(self.controller.verify_audit_chain()[0])
    def test_restart_and_existing_controller_observe_stop(self):
        fresh=UnifiedAgentController(str(self.path));self.assertTrue(fresh._emergency_kill_engaged)
        with self.assertRaises(PermissionError):fresh.switch_mode(AgentMode.RESEARCHER)
        with self.assertRaises(PermissionError):fresh.authorize_tool_call('strings')
    def test_preexisting_instance_sees_other_instance_stop(self):
        path=Path(self.temp.name)/'second.sqlite3';first=UnifiedAgentController(str(path));second=UnifiedAgentController(str(path))
        self.assertFalse(second._emergency_kill_engaged);first.trigger_emergency_kill_switch('fixture')
        self.assertTrue(second._emergency_kill_engaged)
    def test_legacy_stop_is_not_undone_by_legacy_public_reset(self):
        path=Path(self.temp.name)/'legacy.sqlite3';ctrl=UnifiedAgentController(str(path));ctrl.trigger_emergency_kill_switch('fixture')
        with sqlite3.connect(path) as conn:
            conn.execute('DROP TABLE controller_safety')
            conn.execute("UPDATE audit_receipts SET action='EMERGENCY_KILL_SWITCH_ACTIVATED' WHERE action='EMERGENCY_KILL_SWITCH_ACTIVATED'")
        conn.close();self.assertTrue(UnifiedAgentController(str(path))._emergency_kill_engaged)
    def test_audit_contains_no_submitted_secrets_or_trusted_actor(self):
        secret='CANARY_SYNTHETIC_NEVER_REAL'
        self.denied({'admin_passphrase':secret,'operator':secret},{'Authorization':'Bearer '+secret})
        self.assertFalse(self.controller.reset_kill_switch(secret,operator=secret))
        self.assertNotIn(secret.encode(),self.path.read_bytes())
        records=[r for r in self.controller.get_recent_audit_receipts() if r.action=='KILL_SWITCH_RESET_REJECTED']
        self.assertTrue(records)
        for r in records:
            self.assertEqual(r.operator,'UNAUTHENTICATED');self.assertEqual(r.details['outcome'],'DENIED')
            self.assertFalse(r.details['actor_authenticated']);self.assertEqual(r.details['action'],'emergency_stop.release')
    def test_authority_unavailable_is_not_fake_success(self):
        # There is intentionally no valid remote authority or authorized-success case.
        self.denied({'authority_available':False,'authenticated':True,'approved':True})
    def test_audit_storage_failure_cannot_release(self):
        with patch.object(self.controller,'log_audit_event',side_effect=sqlite3.OperationalError('fixture fault')):
            self.denied({'admin_passphrase':'fixture'})
    def test_safety_storage_unavailable_is_engaged(self):
        fresh=UnifiedAgentController(str(self.path))
        with patch.object(fresh,'_connection',side_effect=sqlite3.OperationalError('fixture fault')):
            self.assertTrue(fresh._emergency_kill_engaged)
            with self.assertRaises(PermissionError):fresh._check_kill_switch()
    def test_invalid_safety_metadata_fails_closed(self):
        with sqlite3.connect(self.path) as conn:conn.execute('DELETE FROM controller_safety')
        conn.close();self.assertTrue(self.controller._emergency_kill_engaged)
    def test_no_sqlite_handles_retained_after_shutdown(self):
        self.controller.get_recent_audit_receipts();self.controller.verify_audit_chain()
        moved=self.path.with_suffix('.released');self.path.rename(moved);moved.unlink()
    def test_stop_and_cancelled_jobs_commit_together(self):
        path=Path(self.temp.name)/'job.sqlite3';ctrl=UnifiedAgentController(str(path))
        job=ctrl.submit_job(AgentMode.ASSISTANT,'fixture','fixture');ctrl.trigger_emergency_kill_switch('fixture')
        fresh=UnifiedAgentController(str(path));self.assertTrue(fresh._emergency_kill_engaged)
        self.assertEqual(fresh.get_job(job.job_id).status.value,'CANCELLED')

if __name__=='__main__':unittest.main()
