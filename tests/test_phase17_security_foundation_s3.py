"""S3: metadata and nonempty tokens are never server-issued authority."""
import datetime,unittest
from pathlib import Path
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode
from mycyberai.unified_agents.routes import StartAssessmentRequest
from foundation_helpers import fixture,scope
class ExplicitScope(unittest.TestCase):
 def setUp(self):self.root,self.ctrl=fixture(self)
 def test_no_implicit_loopback_or_test_networks(self):
  item=scope(target_hosts=[])
  for target in ['127.0.0.1','localhost','::1','192.0.2.10','198.51.100.4']:self.assertFalse(item.is_target_allowed(target))
 def test_inventory_membership_never_grants_authority(self):
  item=scope(target_hosts=['127.0.0.1']);self.assertTrue(item.is_target_allowed('127.0.0.1'))
  self.assertEqual(self.ctrl.authorize_engine_call(AgentMode.PENTESTER,'execute_assessment_phase',scope=item,target='127.0.0.1',authorization={'role':'admin'})['status'],'DENIED')
 def test_expired_and_forged_credentials_denied(self):
  expired=scope(valid_until=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=1)).isoformat())
  self.assertEqual(self.ctrl.authorize_engine_call(AgentMode.PENTESTER,'execute_assessment_phase',scope=expired,target='192.0.2.10')['reason'],'EXPIRED_OR_INVALID_SCOPE')
  self.assertEqual(self.ctrl.authorize_engine_call(AgentMode.PENTESTER,'execute_assessment_phase',scope=scope(),target='192.0.2.10',authorization={'authenticated':True})['reason'],'NO_TRUSTED_SCOPE_ISSUER')
 def test_restrictive_revocation_persists_in_authenticated_history(self):
  self.ctrl.revoke_scope('synthetic-scope');fresh=UnifiedAgentController(self.ctrl.db_path);self.assertTrue(fresh.scope_revoked('synthetic-scope'))
  self.assertEqual(fresh.authorize_engine_call(AgentMode.RESEARCHER,'run_full_research_cycle',scope=scope())['reason'],'REVOKED_SCOPE')
 def test_no_default_target_token_or_expiry(self):
  request=StartAssessmentRequest();self.assertIsNone(request.target);self.assertIsNone(request.scope_id)
  source='\n'.join(p.read_text(encoding='utf-8') for p in (Path.cwd()/'mycyberai/unified_agents').glob('*.py'))
  self.assertNotIn('AUTH-SIM-',source);self.assertNotIn('2026-12-31T23:59:59Z',source)
 def test_out_of_scope_target_denied_even_with_metadata(self):
  self.assertEqual(self.ctrl.authorize_engine_call(AgentMode.PENTESTER,'execute_assessment_phase',scope=scope(),target='127.0.0.1')['reason'],'TARGET_OUT_OF_EXPLICIT_SCOPE')
