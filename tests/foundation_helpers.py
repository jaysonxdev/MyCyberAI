"""Synthetic fixtures only; no production authority, service or credential access."""
import datetime,tempfile
from pathlib import Path
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AssessmentScope,JobRecord,AgentMode,JobStatus
from test_phase15_repair import private_fixture

def fixture(case):
 temp=tempfile.TemporaryDirectory();case.addCleanup(temp.cleanup);root=private_fixture(temp.name)
 return root,UnifiedAgentController(str(root/'controller.sqlite3'))

def scope(**changes):
 values=dict(scope_id='synthetic-scope',target_hosts=['192.0.2.10'],authorization_token='UNVERIFIED_FIXTURE_IDENTIFIER',issuer='UNVERIFIED_FIXTURE_LABEL',valid_until=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat())
 values.update(changes);return AssessmentScope(**values)

def job():
 return JobRecord(job_id='synthetic-job',agent_mode=AgentMode.RESEARCHER,title='Synthetic only',objective='No execution',status=JobStatus.QUEUED,created_at='2026-01-01T00:00:00Z',scope=scope())
