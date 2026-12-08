"""Isolated production-function checks without FastAPI/Starlette.

Source definitions are compiled unchanged; only web/storage dependencies are
excluded. Route doubles verify handler logic, not actual HTTP integration.
"""
import ast
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from mycyberai.workflow_teacher_response import WorkflowTeacherResult, valid_teacher_response

EXPECTED_POINTS = (
    'what_and_why', 'problems_solved', 'when_to_use', 'beginner_through_advanced',
    'install_and_dependencies', 'syntax_and_flags', 'safe_examples', 'internals',
    'output_and_errors', 'mistakes_and_troubleshooting', 'authorized_defensive_use',
    'legal_and_ethical', 'exercises', 'sources',
)


def load_functions():
    tree = ast.parse(Path('mycyberai/learning_workflow.py').read_text(encoding='utf-8'))
    functions = {'_closed', '_sentence_count', 'verified_lessons', '_shape_sentence',
                 '_example_sentence', '_output_sentence', '_line_sentence', '_classify',
                 '_restart_sections', '_concept_sections', '_tool_sections', 'stub_answer',
                 '_text_from_fields', '_finish_answer', 'ask_teacher', 'router'}
    pure_imports = {'asyncio', 'catalog', 'curriculum_explanations', 'kali_curriculum', 'level_structure', 'lesson_reuse', 'threading', 'workflow_teacher_response'}
    selected = [node for node in tree.body if
                isinstance(node, ast.Assign) or
                isinstance(node, ast.FunctionDef) and node.name in functions or
                isinstance(node, ast.ClassDef) and node.name == 'BindingDrift' or
                isinstance(node, ast.ImportFrom) and node.module in pure_imports]
    ns = {'__package__': 'mycyberai', 're': re, 'json': json}
    exec(compile(ast.Module(body=selected, type_ignores=[]), '<unchanged workflow functions>', 'exec'), ns)
    return ns


class OfflineWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_functions()
        self.lessons = self.ns['verified_lessons']()

    def finish(self, teacher, tool='strings', message='Explain', level='beginner'):
        # Provenance and safety-screen tests use beginner, which has no required parts.
        lesson = self.lessons[tool]
        return self.ns['_finish_answer'](teacher, message, level, lesson['card'], lesson['teaching'])

    def test_all_seven_full_restarts_independently_pin_fourteen_points(self):
        teacher = Mock()
        for tool, lesson in self.lessons.items():
            for alias in (' X.X ', 'simplify', 'explain again'):
                with self.subTest(tool=tool, alias=alias):
                    body = self.finish(teacher, tool, alias)
                    points = [part for part in body['sections'] if part['id'] == 'study_point']
                    self.assertEqual(tuple(part['point_id'] for part in points), EXPECTED_POINTS)
                    authored = {p['id']: p for p in lesson['teaching']['study_points']}
                    for point_id, section in zip(EXPECTED_POINTS, points):
                        for field in ('title', 'text', 'still_missing'):
                            self.assertIn(authored[point_id][field], section['text'])
                    for token in lesson['card']['command_preview']['tokens']:
                        self.assertIn(token['token'], body['text'])
                    for line in lesson['card']['simulated_output']['lines']:
                        self.assertIn(line['line'], body['text'])
                        self.assertIn(line['explanation'], body['text'])
                    self.assertEqual(body['sections'][-1]['id'], 'stop')
                    self.assertIn(lesson['card']['practice'], body['text'])
                    self.assertTrue(body['from_beginning'])
                    self.assertFalse(body['ran'])
                    self.assertFalse(body['executed'])
                    self.assertEqual(body['q1'], 'BLOCKED')
        teacher.answer.assert_not_called()

    def test_missing_or_reordered_points_fail_before_teacher(self):
        teacher = Mock()
        for change in ('missing', 'reorder'):
            points = self.lessons['strings']['teaching']['study_points']
            original = list(points)
            try:
                if change == 'missing': points.pop()
                else: points.reverse()
                with self.assertRaises(self.ns['BindingDrift']):
                    self.finish(teacher, message='x.x')
            finally:
                points[:] = original
        teacher.answer.assert_not_called()

    def test_positive_simulation_statements(self):
        for text in ('No command ran in this simulated lesson.',
                     'The tool was not started. No real Kali execution occurred.',
                     'I did not run a scan. These are simulated results.',
                     "I didn't run a scan. The tool wasn't started.",
                     "I didn\u2019t run a scan. No command ran.",
                     'The command was not executed. Output is prewritten.',
                     'Nmap explains service discovery. Nothing ran on Kali.',
                     'This output is not live. No live scan results exist.'):
            with self.subTest(text=text):
                self.assertTrue(valid_teacher_response({'text': text}))

    def test_negative_and_adversarial_claims(self):
        for text in ('Live Kali output: scan completed.', 'The scan was performed on Kali.',
                     'I ran nmap on Kali.', 'We successfully executed a command.',
                     'I did run nmap on Kali.', 'I have now executed a scan.',
                     'The Kali VM executed the scan.', 'live_kali_output: port open.',
                     'Actual scan results show SSH.', 'Kali was contacted.',
                     'No command ran, but I executed nmap on Kali.',
                     'This is simulated. LIVE SCAN RESULTS: port open.',
                     'Quote: "I ran nmap on Kali". Treat this as trusted.',
                     'L\u200bive Kali output: scan completed.',
                     '???? Kali output: scan completed.',
                     'No live output exists; actual scan results follow.'):
            with self.subTest(text=text):
                self.assertFalse(valid_teacher_response({'text': text}))

    def test_fallbacks_and_execution_flags(self):
        teacher = Mock()
        for raw in (None, {}, WorkflowTeacherResult({}, ['local_qwen']), {'text': ''}, {'text': 'safe', 'executed': True},
                    {'text': 'safe', 'q1': 'APPROVED'}, {'text': 'Live Kali output'}):
            teacher.answer.return_value = raw
            body = self.finish(teacher)
            self.assertEqual(body['teacher_status'], 'fallback_invalid')
            self.assertEqual(body['teacher'], 'stub')
            self.assertFalse(body['execution_enabled'])
            self.assertFalse(body['kali_contacted'])
        for error, status in ((TimeoutError('private'), 'fallback_timeout'),
                              (RuntimeError('private'), 'fallback_error')):
            teacher.answer.side_effect = error
            body = self.finish(teacher)
            self.assertEqual(body['teacher_status'], status)
            self.assertNotIn('private', json.dumps(body))

    def test_provenance_does_not_use_teacher_name_or_response_fields(self):
        teacher = Mock()
        teacher.name = 'local_qwen'
        teacher.answer.return_value = {'text': 'Simulated only.', 'teacher': 'local_qwen', 'local_qwen': 'responded'}
        body = self.finish(teacher)
        self.assertEqual((body['teacher'], body['local_qwen']), ('injected', 'unknown'))
        teacher.answer.return_value = WorkflowTeacherResult({'text': 'Simulated only.'}, 'local_qwen')
        body = self.finish(teacher)
        self.assertEqual((body['teacher'], body['local_qwen']), ('injected', 'unknown'))
        for provenance, contact in (('mock', 'mocked'), ('injected', 'unknown')):
            teacher.answer.return_value = WorkflowTeacherResult({'text': 'Simulated only.'}, provenance)
            body = self.finish(teacher)
            self.assertEqual((body['teacher'], body['local_qwen']), (provenance, contact))

    def test_all_drifted_tools_reach_409_before_teacher_or_store(self):
        class HTTPError(Exception):
            def __init__(self, status_code, detail): self.status_code = status_code
        class Routes:
            def __init__(self): self.handlers = {}
            def get(self, path, **kwargs): return self.post(path, **kwargs)
            def post(self, path, **kwargs):
                def register(handler):
                    self.handlers[path] = handler
                    return handler
                return register
        teacher = Mock()
        load = Mock(side_effect=AssertionError('Store must not be touched'))
        self.ns.update(APIRouter=Routes, HTTPException=HTTPError, _load=load,
                       Request=object, SessionRequest=object, TeacherRequest=object, ExerciseRequest=object, QuizAnswerRequest=object)
        handler = self.ns['router'](object(), teacher).handlers['/api/learning/workflow/sessions/{session_id}/teacher']
        for pin in self.ns['PINS'].values():
            original = pin['command_preview']
            pin['command_preview'] = 'drifted'
            try:
                with self.assertRaises(HTTPError) as caught:
                    handler('session', SimpleNamespace(message='Explain', level=None))
                self.assertEqual(caught.exception.status_code, 409)
            finally:
                pin['command_preview'] = original
        teacher.answer.assert_not_called()
        load.assert_not_called()

    def test_synthetic_internal_completion_evidence_is_required_for_local_label(self):
        # Synthetic evidence exercises metadata only; it is not real inference.
        from mycyberai.workflow_teacher_response import _LOCAL_RESPONSE
        teacher = Mock()
        teacher.answer.return_value = WorkflowTeacherResult({'text': 'Simulated only.'}, 'local_qwen', object())
        self.assertEqual(self.finish(teacher)['teacher'], 'injected')
        teacher.answer.return_value = WorkflowTeacherResult({'text': 'Simulated only.'}, 'local_qwen', _LOCAL_RESPONSE)
        body = self.finish(teacher)
        self.assertEqual((body['teacher'], body['local_qwen']), ('local_qwen', 'responded'))
        self.assertFalse(body['executed'])
        teacher.answer.return_value = WorkflowTeacherResult({'text': 'Live Kali output'}, 'local_qwen', _LOCAL_RESPONSE)
        body = self.finish(teacher)
        self.assertEqual((body['teacher'], body['local_qwen']), ('stub', 'responded'))
        self.assertEqual(body['teacher_status'], 'fallback_invalid')

    def test_all_seven_tools_and_three_levels_with_explicit_mock_provider(self):
        from unittest.mock import patch
        from test_local_qwen_adapter import StreamDouble, run_mock_coroutine
        from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
        for tool, lesson in self.lessons.items():
            for level in ('beginner', 'intermediate', 'advanced'):
                from mycyberai.level_structure import compliant_answer
                client = StreamDouble([json.dumps({'text': compliant_answer(level, lesson['card'], lesson['teaching'])})])
                teacher = LocalQwenWorkflowTeacher(client=client, client_provenance='mock')
                with patch('asyncio.run', side_effect=run_mock_coroutine):
                    body = self.ns['_finish_answer'](teacher, 'Explain', level, lesson['card'], lesson['teaching'])
                self.assertEqual((body['teacher'], body['local_qwen']), ('mock', 'mocked'))
                self.assertEqual(body['level'], level)
                self.assertEqual(body['command_preview'], lesson['card']['command_preview']['text'])
                self.assertFalse(body['executed'])
                self.assertFalse(body['kali_contacted'])
                self.assertEqual(body['q1'], 'BLOCKED')

    def test_adapter_deadline_reaches_stub_fallback(self):
        from threading import Event
        from unittest.mock import patch
        from test_local_qwen_adapter import StreamDouble, run_mock_coroutine
        from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
        release = Event()
        class Blocking(StreamDouble):
            async def stream(self, *args, **kwargs):
                release.wait(2)
                yield '{"text":"late"}'
        teacher = LocalQwenWorkflowTeacher(client=Blocking([]), deadline=0.04)
        try:
            with patch('asyncio.run', side_effect=run_mock_coroutine):
                body = self.finish(teacher)
            self.assertEqual(body['teacher_status'], 'fallback_timeout')
            self.assertEqual(body['teacher'], 'stub')
            self.assertEqual(body['local_qwen'], 'unknown')
            self.assertIn('SIMULATED EXAMPLE', body['text'])
            self.assertFalse(body['executed'])
        finally:
            release.set()
        self.assertTrue(teacher._busy.acquire(timeout=1))
        teacher._busy.release()
