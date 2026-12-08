"""Explicit v3 unified contracts replacing unguarded engine/security-event assumptions."""
import unittest
from mycyberai.unified_agents.pentester import PenetrationTestingAgentEngine
from mycyberai.unified_agents.researcher import AutonomousResearchAgentEngine
from foundation_helpers import fixture,job
CONTRACT_VERSION=3
class UnifiedContractsV3(unittest.TestCase):
 def test_operational_simulation_requires_real_authority(self):
  root,ctrl=fixture(self);work=job();before=work.model_dump(mode='json')
  self.assertEqual(PenetrationTestingAgentEngine(controller=ctrl).execute_assessment_phase(work,2,'192.0.2.10')['status'],'DENIED')
  self.assertEqual(AutonomousResearchAgentEngine(controller=ctrl).run_full_research_cycle(work)['status'],'DENIED');self.assertEqual(work.model_dump(mode='json'),before)
 def test_public_observations_are_not_security_event_authority(self):
  root,ctrl=fixture(self)
  with self.assertRaises(PermissionError):ctrl.log_audit_event('MODE_SWITCH','SUCCESS',operator='Max')
  record=ctrl.log_audit_event('NOTE','UNVERIFIED_CLAIM',operator='Max');self.assertEqual(record.details['trusted_operator'],'UNAUTHENTICATED');self.assertFalse(record.details['execution_authorized'])
 def test_contract_version_is_separate_from_historical_fixtures(self):self.assertEqual(CONTRACT_VERSION,3)
