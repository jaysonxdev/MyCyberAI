"""S2 engage-only local HTTP and versioned UI source contract. No socket/browser."""
from pathlib import Path
import unittest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.unified_agents import routes
from mycyberai.unified_agents.adapter import attach_agents_to_app
from mycyberai.unified_agents.controller import UnifiedAgentController
from foundation_helpers import fixture
class LocalEngagement(unittest.TestCase):
 def setUp(self):
  self.root,self.ctrl=fixture(self);old=routes._controller;routes._controller=self.ctrl;self.addCleanup(setattr,routes,'_controller',old)
  self.app=FastAPI();attach_agents_to_app(self.app)
 def request(self,headers=None,client=('127.0.0.1',12345),path='/api/agents/kill-switch'):
  with TestClient(self.app,base_url='http://127.0.0.1',client=client) as session:return session.post(path,json={'reason':'synthetic only','operator':'Max'},headers=headers)
 def test_valid_local_engagement_and_idempotency(self):
  response=self.request({'Origin':'http://127.0.0.1'});self.assertEqual(response.status_code,200);self.assertTrue(self.ctrl._emergency_kill_engaged)
  count=self.ctrl.verify_audit_chain()[1];again=self.request({'Origin':'http://127.0.0.1'});self.assertEqual(again.status_code,200);self.assertTrue(again.json()['already_engaged']);self.assertEqual(self.ctrl.verify_audit_chain()[1],count)
  self.assertTrue(UnifiedAgentController(self.ctrl.db_path)._emergency_kill_engaged)
 def test_host_origin_forwarding_and_peer_forgery_denied(self):
  cases=[({'Host':'evil.invalid'},('127.0.0.1',1)),({'Origin':'https://evil.invalid'},('127.0.0.1',1)),({'X-Forwarded-For':'127.0.0.1'},('127.0.0.1',1)),({'Forwarded':'for=127.0.0.1'},('127.0.0.1',1)),({'Sec-Fetch-Site':'same-site'},('127.0.0.1',1)),({'Host':'127.0.0.1'},('192.0.2.10',1)),({'Referer':'http://evil.invalid'},('127.0.0.1',1))]
  for headers,peer in cases:
   with self.subTest(headers=headers,peer=peer):self.assertEqual(self.request(headers,peer).status_code,403);self.assertFalse(self.ctrl._emergency_kill_engaged)
 def test_missing_origin_for_browser_metadata_denied(self):
  self.assertEqual(self.request({'Sec-Fetch-Site':'same-origin','Sec-Fetch-Mode':'cors'}).status_code,403);self.assertFalse(self.ctrl._emergency_kill_engaged)
 def test_missing_key_and_quarantine_do_not_disable_local_engagement(self):
  self.ctrl._audit.key_path.unlink();self.assertEqual(self.request().status_code,200);self.assertTrue(self.ctrl._audit.stop_path.exists());self.assertTrue(UnifiedAgentController(self.ctrl.db_path)._emergency_kill_engaged)
  self.assertEqual(self.request(path='/api/agents/kill-switch/reset').status_code,403)
 def test_release_stays_denied_after_local_engagement(self):
  self.request();self.assertEqual(self.request(path='/api/agents/kill-switch/reset').status_code,403);self.assertTrue(self.ctrl._emergency_kill_engaged)
 def test_versioned_ui_contract_engage_remains_available_without_release(self):
  source=(Path.cwd()/'static/agents.js').read_text(encoding='utf-8');start=source.index('  function authorizationUnavailable()');end=source.index('  async function agentFetch',start)
  self.assertIn('btnKillSwitch.disabled = false',source[start:end]);self.assertNotIn('/api/agents/kill-switch/reset',source);self.assertIn('Local emergency engagement only',source);self.assertNotIn('All active jobs cancelled',source)
