"""S8 protocol preserved; a local HMAC/label never grants privileged authority."""
import hashlib,hmac,unittest
from pathlib import Path
from mycyberai.unified_agents.audit_integrity import mac,canonical
from mycyberai.unified_agents.models import AgentMode
from foundation_helpers import fixture,scope
class AcceptedThreatModel(unittest.TestCase):
 def test_versioned_hmac_protocol_is_unchanged(self):
  key=bytes(range(32));data={'synthetic':'only'}
  expected=hmac.new(key,b'MyCyberAI.audit.v1\0receipt\0'+canonical(data),hashlib.sha256).hexdigest();self.assertEqual(mac(key,'receipt',data),expected);self.assertNotEqual(mac(key,'checkpoint',data),expected)
 def test_same_user_limitation_and_pilot_only_acceptance_are_explicit(self):
  text=(Path.cwd()/'docs/phase17-security-foundation/THREAT_MODEL.md').read_text(encoding='utf-8')
  for term in ['AL1','same Windows account','nonprivileged Teacher Mode pilot','NOT accepted for privileged execution','production']:self.assertIn(term,text)
 def test_verified_local_audit_is_not_privileged_execution_authority(self):
  root,ctrl=fixture(self);self.assertTrue(ctrl.verify_audit_chain()[0])
  result=ctrl.authorize_engine_call(AgentMode.RESEARCHER,'run_full_research_cycle',scope=scope(),authorization={'audit_verified':True,'actor':'Max','role':'admin'})
  self.assertEqual(result['status'],'DENIED');self.assertFalse(result['execution_authorized'])
  self.assertFalse(ctrl.audit_integrity_status()['experimental_verification'])
