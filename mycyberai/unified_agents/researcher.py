"""Research entry points remain disabled without independently verified scoped authority."""
from .models import AgentMode
from .engine_policy import denied,job_scope

class AutonomousResearchAgentEngine:
    def __init__(self,model_tag='qwen2.5:7b',controller=None):
        self.model_tag=model_tag;self.controller=controller
    def run_research_cycle(self,job_id,objective,*,authorization=None,scope=None,target=None):
        return denied(self.controller,AgentMode.RESEARCHER,'run_research_cycle',authorization,scope,target)
    def formulate_initial_hypothesis(self,objective,*,authorization=None,scope=None,target=None):
        return denied(self.controller,AgentMode.RESEARCHER,'formulate_initial_hypothesis',authorization,scope,target)
    def plan_experiment(self,hypothesis,tool_id='ghidra',*,authorization=None,scope=None,target=None):
        return denied(self.controller,AgentMode.RESEARCHER,'plan_experiment',authorization,scope,target)
    def run_simulated_experiment(self,job,experiment,trial_round=1,*,authorization=None,target=None):
        return denied(self.controller,AgentMode.RESEARCHER,'run_simulated_experiment',authorization,job_scope(job),target)
    def revise_hypothesis(self,refuted_hypothesis,*,authorization=None,scope=None,target=None):
        return denied(self.controller,AgentMode.RESEARCHER,'revise_hypothesis',authorization,scope,target)
    def run_full_research_cycle(self,job,*,authorization=None,target=None):
        return denied(self.controller,AgentMode.RESEARCHER,'run_full_research_cycle',authorization,job_scope(job),target)
