"""S1 all operational engine entry points deny before findings/hypothesis mutation."""
import copy,inspect,unittest
from mycyberai.unified_agents.pentester import PenetrationTestingAgentEngine
from mycyberai.unified_agents.researcher import AutonomousResearchAgentEngine
from mycyberai.unified_agents.models import ResearchHypothesis,ResearchExperiment
from mycyberai.unified_agents.controller import UnifiedAgentController
from foundation_helpers import fixture,scope,job
class EngineIsolation(unittest.TestCase):
 def setUp(self):self.root,self.ctrl=fixture(self)
 def calls(self,controller):
  work=job();hyp=ResearchHypothesis(hypothesis_id='fixture-hyp',statement='Synthetic',rationale='No evidence');experiment=ResearchExperiment(experiment_id='fixture-exp',hypothesis_id='fixture-hyp',tool_id='inert',command_preview='NOT_EXECUTED',expected_outcome='none')
  a=PenetrationTestingAgentEngine(controller=controller);b=AutonomousResearchAgentEngine(controller=controller)
  options={'authorization':{'role':'admin','authenticated':True}}
  calls=[('validate_scope',lambda:a.validate_scope(work.scope,'192.0.2.10',**options)),('create_assessment_plan',lambda:a.create_assessment_plan('fixture','192.0.2.10',work.scope,**options)),('execute_assessment_phase',lambda:a.execute_assessment_phase(work,2,'192.0.2.10',**options)),('generate_assessment_report',lambda:a.generate_assessment_report(work,**options)),('run_research_cycle',lambda:b.run_research_cycle(work.job_id,work.objective,scope=work.scope,**options)),('formulate_initial_hypothesis',lambda:b.formulate_initial_hypothesis(work.objective,scope=work.scope,**options)),('plan_experiment',lambda:b.plan_experiment(hyp,scope=work.scope,**options)),('run_simulated_experiment',lambda:b.run_simulated_experiment(work,experiment,**options)),('revise_hypothesis',lambda:b.revise_hypothesis(hyp,scope=work.scope,**options)),('run_full_research_cycle',lambda:b.run_full_research_cycle(work,**options))]
  return work,hyp,experiment,calls
 def verify_denials(self,controller):
  work,hyp,experiment,calls=self.calls(controller);before=(work.model_dump(mode='json'),hyp.model_dump(mode='json'),experiment.model_dump(mode='json'))
  for name,call in calls:
   with self.subTest(entry=name):
    result=call()
    if name=='validate_scope':self.assertFalse(result[0]);self.assertIn('DENIED',result[1])
    else:self.assertEqual(result['status'],'DENIED');self.assertFalse(result['execution_authorized']);self.assertFalse(result['simulation_executed'])
    self.assertEqual((work.model_dump(mode='json'),hyp.model_dump(mode='json'),experiment.model_dump(mode='json')),before)
 def test_no_authority_denies_all_operational_entries(self):self.verify_denials(self.ctrl)
 def test_engaged_stop_and_restart_deny_without_mutation(self):
  self.ctrl.trigger_emergency_kill_switch('synthetic');self.verify_denials(self.ctrl);fresh=UnifiedAgentController(self.ctrl.db_path);self.assertTrue(fresh._emergency_kill_engaged);self.verify_denials(fresh)
 def test_fake_controller_cannot_bypass_engine_guard(self):
  class Fake:
   def authorize_engine_call(self,*a,**k):raise AssertionError('Unverified controller must not be invoked')
  self.verify_denials(Fake());self.verify_denials(None)
 def test_denials_have_internal_audit_receipts(self):
  self.verify_denials(self.ctrl);receipts=[r for r in self.ctrl.get_recent_audit_receipts(50) if r.action=='ENGINE_ACTION_REJECTED']
  self.assertEqual(len(receipts),10);self.assertTrue(all(r.operator=='UNAUTHENTICATED' and not r.details['execution_authorized'] for r in receipts));self.assertTrue(self.ctrl.verify_audit_chain()[0])
 def test_every_public_operational_method_is_covered(self):
  expected={name for cls in [PenetrationTestingAgentEngine,AutonomousResearchAgentEngine] for name,method in inspect.getmembers(cls,inspect.isfunction) if not name.startswith('_')}
  self.assertEqual(expected,{name for name,_ in self.calls(self.ctrl)[3]})
 def test_standard_model_is_configuration_only(self):
  self.assertEqual(AutonomousResearchAgentEngine().model_tag,'qwen2.5:7b')
