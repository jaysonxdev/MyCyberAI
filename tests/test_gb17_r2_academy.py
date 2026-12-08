"""Versioned approved-tag fixtures only; original method names retained for traceability. All model/HTTP responses are synthetic, not capability or inference verification."""
"""Combined-app Academy contracts. TestClient/model doubles only; no services or tools."""
import json, sqlite3, tempfile, unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.academy import attach_academy_to_app, AcademyProgressStore, AcademyService
from mycyberai.academy.curriculum import list_all_lessons
from mycyberai.academy.labs import LAB_FIXTURES
from test_final_teaching import RecordingModel

class AcademyIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / 'db.sqlite')
        self.settings = Settings(database=self.db, research_online=False, research_scheduler_enabled=False, kali_ssh_enabled=False, lab_enabled=False, live_teacher_enabled=False)
        self.model = RecordingModel()
        self.app = create_app(self.settings, self.model)
        self.c = TestClient(self.app)
        self.c.__enter__()
        self.addCleanup(self.c.__exit__, None, None, None)

    def chat(self, lesson, message, session='academy-test'):
        r = self.c.post('/api/academy/chat', json=dict(lesson_id=lesson, message=message, session_id=session))
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_academy_does_not_reset_core_lesson_or_model_preference(self):
        sid = self.c.post('/api/conversations', json={'mode': 'teacher'}).json()['id']
        url = '/api/conversations/' + sid + '/messages'
        self.c.post(url, json={'message': 'Teach me Python loops'})
        self.c.post(url, json={'message': 'x.x'})
        before = self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
        with patch.object(self.app.state.model_manager, 'list_installed_tags', AsyncMock(return_value=['qwen2.5:7b'])):
            self.assertEqual(self.c.post('/api/models/select', json={'model': 'qwen2.5:7b'}).status_code, 200)
        self.chat('linux_shell_and_navigation', 'x.x')
        after = self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
        self.assertEqual(after, before)
        self.assertEqual(self.app.state.model_manager.active_model, 'qwen2.5:7b')
        with TestClient(create_app(self.settings, RecordingModel())) as restarted:
            self.assertEqual(restarted.app.state.model_manager.active_model, 'qwen2.5:7b')
            self.assertEqual(restarted.app.state.teaching.adaptive_engine.get_or_create_state(sid)['root_topic'], before['root_topic'])
