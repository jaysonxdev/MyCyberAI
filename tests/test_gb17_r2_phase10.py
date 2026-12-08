"""Versioned approved-tag fixtures only; original method names retained for traceability. All model/HTTP responses are synthetic, not capability or inference verification."""
"""Independent Phase 10 acceptance. In-process API, disposable DBs, no live tools."""
import sqlite3, unittest
from datetime import datetime as Clock, timedelta
from mycyberai.supervised_lab.exercises import SIMULATION_BANNER
from contextlib import closing
from unittest.mock import patch, AsyncMock
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.supervised_lab import attach_supervised_to_app
from mycyberai.supervised_lab.models import TargetScope
from test_final_teaching import RecordingModel
import test_academy_integration as fixtures

class Phase10IntegrationTests(unittest.TestCase):
    setUp = fixtures.AcademyIntegrationTests.setUp

    def request(self, path, body=None):
        return self.c.post('/api/supervised/' + path, json=body or {})

    def create(self, exercise='ex_linux_fs'):
        r = self.request('session/create', {'exercise_id': exercise, 'user_id': 'fixture-owner'})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()['session']['session_id']

    def propose(self, sid, exercise='ex_linux_fs', change=None):
        detail = self.c.get('/api/supervised/exercises/' + exercise).json()
        body = detail['predefined_actions'][0].copy()
        body.update(change or {})
        return self.request('session/' + sid + '/propose', body)

    def approved(self, sid, exercise='ex_linux_fs'):
        r = self.propose(sid, exercise)
        self.assertEqual(r.status_code, 200, r.text)
        pid = r.json()['proposal']['proposal_id']
        r = self.request('session/' + sid + '/approve', {'proposal_id': pid, 'approved': True, 'user_id': 'fixture-owner'})
        self.assertEqual(r.status_code, 200, r.text)
        return (pid, r.json()['proposal']['approval_token'])

    def execute(self, sid, pid, token):
        return self.request('session/' + sid + '/execute', {'proposal_id': pid, 'approval_token': token})

    def test_core_academy_investigation_and_model_state_remain_independent(self):
        sid = self.c.post('/api/conversations', json={'mode': 'teacher'}).json()['id']
        self.c.post('/api/conversations/' + sid + '/messages', json={'message': 'Teach me Python loops'})
        before = self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
        academy = {'session_id': 'coexist', 'lesson_id': 'linux_shell_and_navigation', 'message': 'x.x'}
        self.assertEqual(self.c.post('/api/academy/chat', json=academy).json()['level'], 1)
        self.c.post('/api/investigation/session/start', json={'scenario_id': 'scenario_ssh_brute_force', 'session_id': 'coexist'})
        inv = self.c.get('/api/investigation/session/coexist').json()['session']
        with patch.object(self.app.state.model_manager, 'list_installed_tags', AsyncMock(return_value=['qwen2.5:7b'])):
            self.assertEqual(self.c.post('/api/models/select', json={'model': 'qwen2.5:7b'}).status_code, 200)
        lab = self.create()
        pid, token = self.approved(lab)
        self.assertEqual(self.execute(lab, pid, token).status_code, 200)
        self.assertEqual(self.app.state.teaching.adaptive_engine.get_or_create_state(sid), before)
        self.assertEqual(self.c.post('/api/academy/chat', json=academy).json()['level'], 2)
        self.assertEqual(self.c.get('/api/investigation/session/coexist').json()['session'], inv)
        self.assertEqual(self.app.state.model_manager.active_model, 'qwen2.5:7b')
