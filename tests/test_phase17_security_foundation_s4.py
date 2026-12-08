"""S4: public labels cannot produce trusted identity/authorization events."""
import sqlite3,tempfile,unittest
from contextlib import closing
from pathlib import Path
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode
from test_phase15_repair import private_fixture
class AuditWriterBoundary(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=private_fixture(self.temp.name);self.ctrl=UnifiedAgentController(str(self.root/'ledger.sqlite3'))
 def test_security_event_and_operator_forgery_rejected(self):
  for action,status in [('MODE_SWITCH','SUCCESS'),('AUDIT_VERIFIED','EXPERIMENTALLY_VERIFIED'),('JOB_COMPLETED','COMPLETED')]:
   with self.assertRaises(PermissionError):self.ctrl.log_audit_event(action,status,operator='Max')
  self.assertEqual(self.ctrl.verify_audit_chain(),(True,0,None))
 def test_nested_identity_or_execution_claim_rejected(self):
  for key in ['actor','operator','role','actor_authenticated','execution_authorized','human_identity_authenticated','experimental_verification']:
   with self.assertRaises(PermissionError):self.ctrl.log_audit_event('NOTE','UNVERIFIED_CLAIM',details={'nested':[{key:True}]})
  self.assertEqual(self.ctrl.verify_audit_chain(),(True,0,None))
 def test_unverified_observation_cannot_authenticate_label(self):
  receipt=self.ctrl.log_audit_event('NOTE','UNVERIFIED_CLAIM',operator='Max')
  self.assertFalse(receipt.details['actor_authenticated']);self.assertFalse(receipt.details['execution_authorized']);self.assertFalse(receipt.details['operator_is_identity'])
  self.assertEqual(receipt.details['event_origin'],'PUBLIC_UNVERIFIED_OBSERVATION');self.assertEqual(receipt.details['actor'],'UNAUTHENTICATED');self.assertEqual(receipt.details['trusted_operator'],'UNAUTHENTICATED')
 def test_fake_internal_writer_rejected(self):
  with self.assertRaises(PermissionError):self.ctrl.log_audit_event('MODE_SWITCH','SUCCESS',_writer={'role':'admin'})
  self.assertEqual(self.ctrl.verify_audit_chain(),(True,0,None))
 def test_real_denial_uses_fixed_internal_actor(self):
  with self.assertRaises(PermissionError):self.ctrl.switch_mode(AgentMode.RESEARCHER,operator='spoofed')
  receipt=self.ctrl.get_recent_audit_receipts(1)[0];self.assertEqual(receipt.operator,'UNAUTHENTICATED');self.assertEqual(receipt.action,'AUTHORIZATION_REJECTED');self.assertFalse(receipt.details['actor_authenticated'])
  self.assertTrue(self.ctrl.verify_audit_chain()[0])
