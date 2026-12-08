"""Versioned approved-tag fixtures only; original method names retained for traceability. All model/HTTP responses are synthetic, not capability or inference verification."""
"""Combined Phase 8/9 API contracts; disposable SQLite, model doubles, no services."""
import tempfile, unittest, sqlite3
from pathlib import Path
from contextlib import closing
from unittest.mock import patch, AsyncMock
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.investigation import attach_investigation_to_app
from mycyberai.investigation.engine import InvestigationEngine
from mycyberai.investigation.progress import InvestigationProgressStore
from mycyberai.investigation.scenarios import get_all_scenarios, SAFETY_WATERMARK
from test_final_teaching import RecordingModel

class InvestigationIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / 'app.sqlite')
        self.settings = Settings(database=self.db, research_online=False, research_scheduler_enabled=False, kali_ssh_enabled=False, lab_enabled=False, live_teacher_enabled=False)
        self.model = RecordingModel()
        self.app = create_app(self.settings, self.model)
        self.c = TestClient(self.app)
        self.c.__enter__()
        self.addCleanup(self.c.__exit__, None, None, None)
        self.scenario = get_all_scenarios()[0]

    def post(self, path, body=None):
        r = self.c.post('/api/investigation/' + path, json=body or {})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def start(self, sid='probe', scenario=None):
        return self.post('session/start', dict(session_id=sid, scenario_id=(scenario or self.scenario).id))['session']

    def state(self, sid='probe'):
        return self.c.get('/api/investigation/session/' + sid).json()['session']

    def inspect_all(self, sid='probe'):
        for art in self.scenario.artifacts:
            self.post('session/' + sid + '/inspect', dict(artifact_id=art.id, notes='Observed synthetic fixture'))

    def finding(self, step):
        return dict(step_id=step.step_id, claim_text=' '.join(step.accepted_findings_keywords) + ' ' + 'Detailed supporting text. ' * 4, cited_evidence_ids=step.required_evidence_ids, selected_hypothesis_id=self.scenario.answer_key.correct_hypotheses[0] if self.scenario.answer_key.correct_hypotheses else None, containment_selection=' '.join(self.scenario.answer_key.required_containment_actions), defensive_recommendation=' '.join(self.scenario.answer_key.required_defensive_recommendations))

    def test_academy_core_teaching_and_model_selection_are_independent(self):
        sid = self.c.post('/api/conversations', json={'mode': 'teacher'}).json()['id']
        url = '/api/conversations/' + sid + '/messages'
        self.c.post(url, json={'message': 'Teach me Python loops'})
        self.c.post(url, json={'message': 'x.x'})
        before = self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
        academy = dict(session_id='coexist', lesson_id='linux_shell_and_navigation', message='x.x')
        self.assertEqual(self.c.post('/api/academy/chat', json=academy).json()['level'], 1)
        with patch.object(self.app.state.model_manager, 'list_installed_tags', AsyncMock(return_value=['qwen2.5:7b'])):
            self.assertEqual(self.c.post('/api/models/select', json={'model': 'qwen2.5:7b'}).status_code, 200)
        self.start()
        self.post('session/probe/chat', {'message': 'x.x'})
        self.inspect_all()
        self.assertEqual(self.c.post('/api/academy/chat', json=academy).json()['level'], 2)
        self.assertEqual(self.app.state.teaching.adaptive_engine.get_or_create_state(sid), before)
        self.assertEqual(self.app.state.model_manager.active_model, 'qwen2.5:7b')
