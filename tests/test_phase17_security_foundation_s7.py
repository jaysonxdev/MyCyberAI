"""S7 controlled denial/startup/adapter errors; no credentials or live services."""
import ast,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from fastapi import FastAPI
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.adapter import attach_phase17_components,AgentAttachmentUnavailable
from mycyberai.telegram.auth import TelegramAuthGuard
from foundation_helpers import fixture
class ControlledErrors(unittest.TestCase):
 def setUp(self):self.root,self.ctrl=fixture(self)
 def test_corrupt_database_startup_is_controlled_and_fail_closed(self):
  path=self.root/'corrupt.sqlite3';path.write_bytes(b'CORRUPT_SYNTHETIC_DATABASE');before=path.read_bytes();ctrl=UnifiedAgentController(str(path))
  self.assertEqual(ctrl.startup_status['status'],'UNAVAILABLE');self.assertTrue(ctrl._emergency_kill_engaged);self.assertFalse(ctrl.verify_audit_chain()[0]);self.assertEqual(path.read_bytes(),before)
 def test_provisioning_protection_failure_is_explicit(self):
  with patch('mycyberai.unified_agents.audit_integrity.AuthenticatedAudit.provision',side_effect=PermissionError('unsafe ancestor')):
   ctrl=UnifiedAgentController(str(self.root/'untrusted.sqlite3'))
  self.assertEqual(ctrl.provisioning_status,{'status':'UNAVAILABLE','reason':'AUDIT_AUTHORITY_PROTECTION_UNAVAILABLE'});self.assertTrue(ctrl._emergency_kill_engaged)
 def test_replay_permission_denial_is_not_storage_unavailability(self):
  path=self.root/'telegram.sqlite3';clock=lambda:1000000000.;TelegramAuthGuard.provision(str(path),111,222,clock);guard=TelegramAuthGuard(111,222,db_path=str(path),clock=clock)
  raw={'update_id':1,'message':{'message_id':1,'from':{'id':111},'chat':{'id':222},'date':clock(),'text':'/modes'}}
  with patch.object(guard.store,'consume',side_effect=PermissionError('synthetic scope denial')):result=guard.validate_update(raw)
  self.assertEqual(result,(False,'REPLAY_PERMISSION_DENIED',None))
 def test_agent_adapter_failure_is_controlled(self):
  with patch('mycyberai.unified_agents.adapter.attach_agents_to_app',side_effect=RuntimeError('SYNTHETIC_SECRET')):
   with self.assertRaises(AgentAttachmentUnavailable) as error:attach_phase17_components(FastAPI())
  self.assertNotIn('SYNTHETIC_SECRET',str(error.exception))
 def test_candidate_api_delegates_without_swallowed_agent_failure(self):
  source=(Path.cwd()/'docs/phase17-security-foundation/candidate-api.py').read_text(encoding='utf-8');tree=ast.parse(source)
  calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='attach_phase17_components'];self.assertEqual(len(calls),1)
  self.assertNotIn('except Exception as _agent_err',source)
