"""Offline integration: no server or real model is needed."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.learning_workflow import PIN_ORDER, PINS, _finish_answer, verified_lessons
from mycyberai.level_structure import compliant_answer
from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
from mycyberai.workflow_teacher_response import WorkflowTeacherResult
from test_learning_workflow import FakeModel, _settings


class StreamDouble:
    last_finish_reason = 'stop'

    def __init__(self, text=None):
        self.text = text if text is not None else json.dumps({'text': 'This fixed simulated lesson does not run a tool.'})
        self.calls = []

    async def stream(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        midpoint = len(self.text) // 2
        yield self.text[:midpoint]
        yield self.text[midpoint:]


class LocalWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.guard = patch('mycyberai.ollama.httpx.AsyncClient', side_effect=AssertionError('network forbidden'))
        self.guard.start()
        self.addCleanup(self.guard.stop)
        self.lessons = verified_lessons()

    def finish(self, teacher, tool='strings', message='Explain the example', level='beginner'):
        lesson = self.lessons[tool]
        return _finish_answer(teacher, message, level, lesson['card'], lesson['teaching'])

    def test_constructor_does_not_contact_ollama(self):
        with patch('mycyberai.ollama.httpx.AsyncClient', side_effect=AssertionError('contact')):
            LocalQwenWorkflowTeacher(_settings(':memory:'))

    def test_all_seven_tools_and_levels_with_streamed_model_double(self):
        for tool in PIN_ORDER:
            for level in ('beginner', 'intermediate', 'advanced'):
                with self.subTest(tool=tool, level=level):
                    lesson = self.lessons[tool]
                    client = StreamDouble(json.dumps({'text': compliant_answer(level, lesson['card'], lesson['teaching'])}))
                    body = self.finish(LocalQwenWorkflowTeacher(client=client, client_provenance='mock'), tool, level=level)
                    self.assertEqual(body['teacher'], 'mock')
                    self.assertEqual(body['local_qwen'], 'mocked')
                    self.assertEqual(body['teacher_status'], 'answered')
                    self.assertFalse(body['executed'])
                    self.assertFalse(body['kali_contacted'])
                    self.assertEqual(body['q1'], 'BLOCKED')
                    self.assertIn(self.lessons[tool]['card']['command_preview']['text'], client.calls[0][0][0]['content'])
                    self.assertIn('schema', client.calls[0][1])

    def test_sync_adapter_inside_running_event_loop(self):
        async def call():
            return self.finish(LocalQwenWorkflowTeacher(client=StreamDouble()))
        self.assertEqual(asyncio.run(call())['teacher_status'], 'answered')

    def test_all_restart_aliases_bypass_teacher_and_preserve_full_lesson(self):
        teacher = Mock()
        for tool in PIN_ORDER:
            for message in (' X.X ', 'simplify', 'explain again'):
                lesson = self.lessons[tool]
                body = self.finish(teacher, tool, message)
                points = [section for section in body['sections'] if section['id'] == 'study_point']
                self.assertEqual(len(points), 14)
                self.assertEqual([p['point_id'] for p in points], [p['id'] for p in lesson['teaching']['study_points']])
                for expected, section in zip(lesson['teaching']['study_points'], points):
                    self.assertIn(expected['text'], section['text'])
                    self.assertIn(expected['still_missing'], section['text'])
                self.assertTrue(body['from_beginning'])
                self.assertGreater(body['sentence_count'], 3)
                for part in lesson['card']['command_preview']['tokens']:
                    self.assertIn(part['token'], body['text'])
                for line in lesson['card']['simulated_output']['lines']:
                    self.assertIn(line['line'], body['text'])
                self.assertIn('practice', [section['id'] for section in body['sections']])
                self.assertEqual(body['sections'][-1]['id'], 'stop')
        teacher.answer.assert_not_called()

    def test_invalid_and_unsafe_responses_fall_back(self):
        for raw in (None, '', [], {}, {'text': ''}, {'text': '  '}, {'text': 1},
                    {'text': 'I ran nmap on Kali'}, {'text': 'LIVE output'},
                    {'text': 'safe', 'executed': True}, {'text': 'safe', 'label': 'LIVE'},
                    {'text': 'safe', 'q1': 'APPROVED'}, {'text': 'safe', 'simulation': False}):
            with self.subTest(raw=raw):
                teacher = Mock(name='double')
                teacher.name = 'mock'
                teacher.answer.return_value = raw
                body = self.finish(teacher)
                self.assertEqual(body['teacher'], 'stub')
                self.assertEqual(body['teacher_status'], 'fallback_invalid')
                self.assertEqual(body['local_qwen'], 'unknown')
                self.assertIn('SIMULATED EXAMPLE', body['text'])

    def test_stream_failures_are_truthfully_reported(self):
        for text in ('', 'not json', '{"text":""}', '[]'):
            body = self.finish(LocalQwenWorkflowTeacher(client=StreamDouble(text)))
            self.assertEqual(body['teacher'], 'stub')
            self.assertIn(body['teacher_status'], ('fallback_error', 'fallback_invalid'))
            self.assertEqual(body['local_qwen'], 'unknown')
        client = StreamDouble()
        client.last_finish_reason = 'length'
        self.assertEqual(self.finish(LocalQwenWorkflowTeacher(client=client, client_provenance='mock'))['teacher_status'], 'fallback_error')
        teacher = Mock()
        teacher.name = 'mock'
        teacher.answer.side_effect = RuntimeError('private details')
        body = self.finish(teacher)
        self.assertEqual(body['teacher_status'], 'fallback_error')
        self.assertNotIn('private details', json.dumps(body))

    def test_mock_metadata_and_mutation_isolation(self):
        teacher = Mock()
        teacher.name = 'mock'
        def answer(**kwargs):
            kwargs['card']['id'] = 'changed'
            return WorkflowTeacherResult({'text': 'Simulated explanation only.'}, 'mock')
        teacher.answer.side_effect = answer
        body = self.finish(teacher)
        self.assertEqual(body['teacher'], 'mock')
        self.assertEqual(body['local_qwen'], 'mocked')
        self.assertEqual(self.lessons['strings']['card']['id'], 'strings')

    def test_api_binding_drift_precedes_teacher_for_all_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            stream = StreamDouble()
            teacher = LocalQwenWorkflowTeacher(client=stream, client_provenance='mock')
            with TestClient(create_app(_settings(str(Path(temp) / 'test.sqlite3')), FakeModel(), workflow_teacher=teacher)) as client:
                for tool in PIN_ORDER:
                    session = client.post('/api/learning/workflow/sessions', json={'tool_id': tool}).json()
                    url = '/api/learning/workflow/sessions/' + session['id'] + '/teacher'
                    response = client.post(url, json={'message': 'Explain this example'})
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json()['teacher'], 'mock')
                    before = len(stream.calls)
                    with patch.dict(PINS[tool], command_preview='drifted'):
                        response = client.post(url, json={'message': 'Explain this example'})
                    self.assertEqual(response.status_code, 409)
                    self.assertEqual(len(stream.calls), before)
