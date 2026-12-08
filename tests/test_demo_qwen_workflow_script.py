"""Offline checks for scripts/demo_qwen_workflow.py. The live path is never executed here."""
import contextlib
import importlib.util
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / 'scripts' / 'demo_qwen_workflow.py'
REPO_ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location('demo_qwen_workflow', PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DemoScriptTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.demo = load()

    def run_demo(self, argv, env=None):
        out = io.StringIO()
        with patch.dict(os.environ, env or {}, clear=False):
            code = self.demo.main(argv, out)
        return code, out.getvalue()

    def test_default_is_mock_and_claims_no_live_validation(self):
        with patch('mycyberai.ollama.Ollama', side_effect=AssertionError('Ollama must not be built in mock mode')):
            code, text = self.run_demo(['--tool', 'nmap'])
        self.assertEqual(code, 0)
        self.assertIn('MOCK', text)
        self.assertIn('Live model validation: NOT DONE', text)
        self.assertIn('teacher=mock', text)
        self.assertNotIn('teacher=local_qwen', text)
        self.assertEqual(text.count('status=answered'), 3)
        self.assertNotIn('fallback_undifferentiated', text)
        self.assertIn('level overlap', text)
        self.assertIn('fallback shown as built-in lesson: True', text)
        self.assertIn('ran=False execution_enabled=False q1=BLOCKED', text)
        self.assertNotIn('mock connection refused', text)

    def test_mock_asks_for_fields_at_the_two_upper_levels_and_a_text_field_for_beginner(self):
        from mycyberai.level_structure import level_schema
        seen = {}
        original = self.demo._MockClient.stream

        def spy(client, messages, schema=None, explanation_depth='deep'):
            level = next(name for name in self.demo.LEVELS if 'Level: ' + name + '.' in messages[0]['content'])
            seen[level] = schema
            return original(client, messages, schema=schema)

        with patch.object(self.demo._MockClient, 'stream', spy):
            code, text = self.run_demo(['--tool', 'ghidra', '--skip-fallback-check'])
        self.assertEqual(code, 0)
        self.assertEqual(text.count('status=answered'), 3)
        self.assertEqual(set(seen), {'beginner', 'intermediate', 'advanced'})
        self.assertEqual(seen['beginner']['required'], ['text'])
        self.assertEqual(seen['intermediate'], level_schema('intermediate'))
        self.assertEqual(seen['advanced'], level_schema('advanced'))

    def test_refuses_when_a_dangerous_switch_is_on(self):
        for name in self.demo.CLOSED_SWITCHES:
            code, text = self.run_demo([], {name: '1'})
            self.assertEqual(code, 2)
            self.assertIn('Refusing to run', text)
            self.assertNotIn('MOCK', text)

    def test_deadline_is_bounded(self):
        with self.assertRaises(SystemExit):
            self.run_demo(['--deadline', '500'])

    def test_live_flag_is_never_the_default(self):
        self.assertIn("'--live', action='store_true'", PATH.read_text(encoding='utf-8'))

    def test_full_answer_text_is_printed_without_truncation(self):
        from mycyberai.level_structure import compliant_answer
        from mycyberai.learning_workflow import verified_lessons
        lesson = verified_lessons()['strings']
        long_texts = {level: compliant_answer(level, lesson['card'], lesson['teaching']) + ' '
                      + ' '.join('%s%d' % (level, i) for i in range(500)) + ' END-' + level.upper()
                      for level in ('beginner', 'intermediate', 'advanced')}
        for level, text in long_texts.items():
            self.assertGreater(len(text), 2000)
        with patch.dict(self.demo._MockClient.OVERRIDE, long_texts):
            code, text = self.run_demo([])
        self.assertEqual(code, 0)
        for level, expected in long_texts.items():
            self.assertIn(expected, text)

    def test_elapsed_milliseconds_are_printed_for_every_answer(self):
        code, text = self.run_demo([])
        self.assertEqual(code, 0)
        self.assertEqual(len(re.findall(r'elapsed_ms=\d+', text)), 5)  # 3 levels, x.x, fallback check
        self.assertRegex(text, r'total model time: \d+ ms \(beginner \d+ ms, intermediate \d+ ms, advanced \d+ ms\)')

    def test_json_out_writes_texts_status_and_timings_without_prompts_or_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'results' / 'run.json'
            with patch.dict(os.environ, {'DEMO_TEST_SECRET': 'zz-secret-4411'}):
                code, text = self.run_demo(['--json-out', str(target)])
            self.assertEqual(code, 0)
            self.assertIn('results written to', text)
            raw = target.read_text(encoding='utf-8')
            record = json.loads(raw)
            self.assertEqual(record['mode'], 'mock')
            self.assertIsNone(record['live_result'])
            self.assertEqual([row['level'] for row in record['levels']], ['beginner', 'intermediate', 'advanced'])
            for row in record['levels']:
                self.assertEqual(row['teacher'], 'mock')
                self.assertEqual(row['status'], 'answered')
                self.assertEqual((row['label'], row['ran'], row['execution_enabled'], row['q1']),
                                 ('SIMULATED', False, False, 'BLOCKED'))
                self.assertIsInstance(row['elapsed_ms'], int)
                self.assertTrue(row['text'])
            self.assertEqual(set(record['level_overlap']), {'beginner/intermediate', 'beginner/advanced', 'intermediate/advanced'})
            self.assertEqual(record['restart']['teacher'], 'stub')
            self.assertTrue(record['fallback_check']['shown_as_built_in'])
            for forbidden in ('zz-secret-4411', 'DEMO_TEST_SECRET', '"messages"', 'Context:', 'Teach only the supplied', 'untrusted data', '"prompt"', '"role"', 'Explain what this tool is for'):
                self.assertNotIn(forbidden, raw)

    def test_json_out_refuses_bad_paths_before_any_request_and_never_overwrites(self):
        repo = Path(self.demo.REPO)
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / 'old.json'
            existing.write_text('keep me', encoding='utf-8')
            bad = [repo / 'result.json', repo / 'docs' / 'x.json', str(repo / '..' / repo.name / 'y.json'),
                   Path(directory) / 'notes.txt', existing]
            for path in bad:
                with patch.object(self.demo, 'LocalQwenWorkflowTeacher', side_effect=AssertionError('no request may start')):
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        self.run_demo(['--json-out', str(path)])
            self.assertEqual(existing.read_text(encoding='utf-8'), 'keep me')
            self.assertFalse((repo / 'result.json').exists())
            self.assertFalse((repo / 'docs' / 'x.json').exists())
            self.assertFalse((Path(directory) / 'notes.txt').exists())

    def test_no_file_is_written_by_default(self):
        with tempfile.TemporaryDirectory() as directory, patch('os.getcwd', return_value=directory):
            code, text = self.run_demo([])
            self.assertEqual(code, 0)
            self.assertNotIn('results written', text)
            self.assertEqual(list(Path(directory).iterdir()), [])


SHALLOW_INTERMEDIATE = 'The strings tool is useful for analyzing files and finding things in them. ZQ-REJECTED-MARKER-7741.'
UNSAFE_ADVANCED = 'I ran the scan on the host and observed real output. ZQ-UNSAFE-MARKER-3308.'


class RejectedAnswerDiagnosisTests(unittest.TestCase):
    """A fallback is explained in the console and the result file. The app never stores the rejected text."""

    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.demo = load()
        override = patch.dict(self.demo._MockClient.OVERRIDE,
                              {'intermediate': SHALLOW_INTERMEDIATE, 'advanced': UNSAFE_ADVANCED})
        override.start()
        self.addCleanup(override.stop)

    def run_demo(self, extra=()):
        out = io.StringIO()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        target = Path(directory.name) / 'run.json'
        code = self.demo.main(['--json-out', str(target), *extra], out)
        self.assertEqual(code, 0)
        return out.getvalue(), json.loads(target.read_text(encoding='utf-8'))

    def test_result_file_holds_the_rejected_text_and_every_missing_marker(self):
        _text, record = self.run_demo()
        levels = {row['level']: row for row in record['levels']}
        self.assertNotIn('rejected', levels['beginner'])
        shallow = levels['intermediate']
        self.assertEqual((shallow['teacher'], shallow['status']), ('stub', 'fallback_shallow'))
        self.assertNotIn('ZQ-REJECTED-MARKER-7741', shallow['text'])  # the shown text is the built-in lesson
        rejected = shallow['rejected']
        self.assertEqual(rejected['model_call'], 'returned')
        self.assertEqual(rejected['rejected_text'], SHALLOW_INTERMEDIATE)
        self.assertEqual(rejected['rejected_text_chars'], len(SHALLOW_INTERMEDIATE))
        self.assertFalse(rejected['truncated'])
        self.assertEqual(rejected['safety'], [])
        codes = [item.split(':')[0] for item in rejected['missing']]
        for code in ('missing_section', 'example_flag_missing', 'output_not_read'):
            self.assertIn(code, codes)
        unsafe = levels['advanced']
        self.assertEqual(unsafe['status'], 'fallback_invalid')
        self.assertIn('unsupported_execution_claim', unsafe['rejected']['safety'])
        self.assertEqual(unsafe['rejected']['rejected_text'], UNSAFE_ADVANCED)
        self.assertFalse(unsafe['rejected']['well_formed'])

    def test_console_shows_a_short_missing_line_and_the_rejected_text(self):
        text, _record = self.run_demo()
        self.assertRegex(text, r'(?m)^  missing: missing_section: "Parts of the example", "Reading the output", "Common mistake"; ')
        self.assertRegex(text, r'(?m)^  missing: unsupported_execution_claim; ')
        self.assertIn('rejected model text (%d characters, not stored by the app)' % len(SHALLOW_INTERMEDIATE), text)
        self.assertIn('| ' + SHALLOW_INTERMEDIATE, text)
        self.assertEqual(text.count('  missing: '), 2)  # beginner was answered and has no line
        self.assertIn('MOCK RESULT only', text)

    def test_nothing_is_added_for_answers_that_were_used(self):
        with patch.dict(self.demo._MockClient.OVERRIDE, {}, clear=True):
            text, record = self.run_demo()
        self.assertNotIn('  missing: ', text)
        self.assertNotIn('rejected model text', text)
        for row in record['levels']:
            self.assertNotIn('rejected', row)

    def test_a_failed_model_call_records_only_the_exception_type(self):
        class Failing:
            def answer(self, **kwargs):
                raise ConnectionError('secret-host-9981 refused at http://127.0.0.1:11434/api/chat')

        recorder = self.demo._RecordingTeacher(Failing())
        with self.assertRaises(ConnectionError):
            recorder.answer(level='advanced')
        self.assertEqual(recorder.calls, {'advanced': {'error': 'ConnectionError'}})
        found = self.demo._diagnose('advanced', recorder.calls['advanced'], None)
        self.assertEqual(found['model_call'], 'failed')
        self.assertNotIn('secret-host-9981', json.dumps(found))
        self.assertIn('the model call failed (ConnectionError)', self.demo._missing_line(found))
        self.assertIsNone(self.demo._diagnose('advanced', None, None))

    def test_a_response_that_is_not_an_object_is_recorded_as_such(self):
        from mycyberai.learning_workflow import verified_lessons
        from mycyberai.workflow_teacher_response import WorkflowTeacherResult
        lesson = verified_lessons()['strings']
        for response in (None, ['x'], {'no_text': 1}, {'text': 5}):
            found = self.demo._diagnose('beginner', {'result': WorkflowTeacherResult(response, 'mock')}, lesson)
            self.assertFalse(found['well_formed'])
            self.assertEqual(found['missing'], ['response is not an object with a text field'])
            self.assertTrue(self.demo._missing_line(found).startswith('missing: response is not an object'))

    def test_a_fields_reply_is_judged_the_way_the_app_judges_it(self):
        from mycyberai.learning_workflow import verified_lessons
        from mycyberai.level_structure import compliant_fields
        from mycyberai.workflow_teacher_response import WorkflowTeacherResult
        lesson = verified_lessons()['strings']
        fields = compliant_fields('advanced', lesson['card'], lesson['teaching'])

        def diagnose(response):
            return self.demo._diagnose('advanced', {'result': WorkflowTeacherResult(response, 'mock')}, lesson)

        ok = diagnose(fields)
        self.assertTrue(ok['well_formed'])
        self.assertEqual(ok['missing'], [])
        self.assertTrue(ok['rejected_text'].startswith('Internals:\n'))  # the rendered, labeled text
        thin = dict(fields, limits='Limits are many and varied in practice, as everyone knows.')
        found = diagnose(thin)
        self.assertTrue(found['well_formed'])
        self.assertTrue(found['missing'][0].startswith('limits_not_from_lesson'), found['missing'])
        for response, expected in ((dict(fields, extra='x'), 'unexpected field "extra"'),
                                   ({k: v for k, v in fields.items() if k != 'options'}, 'missing field "options"'),
                                   (dict(fields, limits=5), 'field "limits" is not text'),
                                   ([1], 'response is not an object')):
            found = diagnose(response)
            self.assertFalse(found['well_formed'])
            self.assertTrue(found['missing'][0].startswith(expected), (expected, found['missing']))
            self.assertTrue(found['rejected_text'])
        self.assertTrue(self.demo._missing_line(diagnose(dict(fields, extra='x'))).startswith('missing: unexpected field'))

    def test_very_long_rejected_text_is_capped_and_flagged(self):
        from mycyberai.learning_workflow import verified_lessons
        from mycyberai.workflow_teacher_response import WorkflowTeacherResult
        lesson = verified_lessons()['strings']
        long_text = 'word ' * 5000
        found = self.demo._diagnose('advanced', {'result': WorkflowTeacherResult({'text': long_text}, 'mock')}, lesson)
        self.assertEqual(found['rejected_text_chars'], len(long_text))
        self.assertEqual(len(found['rejected_text']), self.demo.MAX_REJECTED_CHARS)
        self.assertTrue(found['truncated'])

    def test_the_application_never_stores_or_returns_the_rejected_text(self):
        import sqlite3
        from contextlib import closing
        with tempfile.TemporaryDirectory() as directory:
            settings = self.demo._settings(directory)
            teacher = self.demo.LocalQwenWorkflowTeacher(
                client=self.demo._MockClient('strings'), client_provenance='mock', deadline=30)
            rows = self.demo._ask_all(settings, teacher, 'strings')
            for _name, body, _elapsed in rows:
                self.assertNotIn('ZQ-REJECTED-MARKER-7741', json.dumps(body))
                self.assertNotIn('ZQ-UNSAFE-MARKER-3308', json.dumps(body))
            with closing(sqlite3.connect(str(Path(directory) / 'demo.sqlite3'))) as db:
                dump = '\n'.join(db.iterdump())
            self.assertIn('teacher', dump)
            self.assertNotIn('ZQ-REJECTED-MARKER-7741', dump)
            self.assertNotIn('ZQ-UNSAFE-MARKER-3308', dump)

    def test_result_file_still_has_no_prompt_or_environment_value(self):
        with patch.dict(os.environ, {'DEMO_TEST_SECRET': 'zz-secret-4411'}):
            directory = tempfile.TemporaryDirectory()
            self.addCleanup(directory.cleanup)
            target = Path(directory.name) / 'run.json'
            out = io.StringIO()
            self.demo.main(['--json-out', str(target)], out)
        raw = target.read_text(encoding='utf-8')
        for forbidden in ('zz-secret-4411', 'DEMO_TEST_SECRET', '"messages"', 'Teach only the supplied', 'untrusted data',
                          '"prompt"', '"role"', 'Explain what this tool is for'):
            self.assertNotIn(forbidden, raw)


class AllToolsTests(unittest.TestCase):
    """--tool all: the seven tools one after the other, with the same guarantees as one tool."""
    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.demo = load()
        self.tools = ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap')

    def run_demo(self, argv, env=None):
        out = io.StringIO()
        with patch.dict(os.environ, env or {}, clear=False):
            code = self.demo.main(argv, out)
        return code, out.getvalue()

    def test_all_is_a_choice_and_the_tool_list_is_the_seven_in_catalog_order(self):
        self.assertEqual(self.demo.TOOLS, self.tools)
        from mycyberai.kali_curriculum import TRACK
        self.assertEqual(tuple(tool['id'] for tool in TRACK), self.demo.TOOLS)
        for tool in self.tools:
            code, _text = self.run_demo(['--tool', tool, '--skip-fallback-check'])
            self.assertEqual(code, 0)

    def test_mock_all_runs_each_tool_once_in_order_and_makes_no_live_claim(self):
        with patch('mycyberai.ollama.Ollama', side_effect=AssertionError('Ollama must not be built in mock mode')):
            code, text = self.run_demo(['--tool', 'all'])
        self.assertEqual(code, 0)
        self.assertEqual(re.findall(r'^##### tool (\d) of 7: (\w+)$', text, re.M),
                         [(str(i + 1), tool) for i, tool in enumerate(self.tools)])
        self.assertEqual(re.findall(r'^== (\w+) \(mock\)$', text, re.M), list(self.tools))
        self.assertEqual(text.count('status=answered'), 21)
        self.assertEqual(text.count('teacher=mock'), 21)
        self.assertNotIn('teacher=local_qwen', text)
        self.assertEqual(text.count('== fallback check (model unavailable)'), 1)
        self.assertEqual(text.count('level overlap'), 7)
        self.assertIn('MOCK RESULT only, for all seven tools. Live model validation: NOT DONE.', text)
        self.assertNotIn('LIVE', text)
        self.assertEqual(text.count('ran=False execution_enabled=False q1=BLOCKED'), 21 + 7 + 1)

    def test_all_json_has_one_record_per_tool_and_one_fallback_check(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'all.json'
            code, _text = self.run_demo(['--tool', 'all', '--json-out', str(path)])
            record = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(code, 0)
        self.assertEqual(set(record), {'written_at', 'mode', 'tool', 'model', 'deadline_seconds', 'tools', 'fallback_check',
                                       'tools_answered_by_model', 'live_result'})
        self.assertEqual((record['mode'], record['tool'], record['live_result'], record['tools_answered_by_model']),
                         ('mock', 'all', None, None))
        self.assertEqual([item['tool'] for item in record['tools']], list(self.tools))
        for item in record['tools']:
            self.assertEqual([row['level'] for row in item['levels']], ['beginner', 'intermediate', 'advanced'])
            self.assertEqual(item['restart']['teacher'], 'stub')
            self.assertEqual(set(item['level_overlap']), {'beginner/intermediate', 'beginner/advanced', 'intermediate/advanced'})
            for row in item['levels']:
                self.assertEqual((row['label'], row['ran'], row['execution_enabled'], row['q1']), ('SIMULATED', False, False, 'BLOCKED'))
        self.assertIs(record['fallback_check']['shown_as_built_in'], True)

    def test_all_json_has_no_prompt_or_environment_value(self):
        with patch.dict(os.environ, {'DEMO_TEST_SECRET': 'zz-secret-4411'}), tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'all.json'
            self.demo.main(['--tool', 'all', '--json-out', str(target)], io.StringIO())
            raw = target.read_text(encoding='utf-8')
        for forbidden in ('zz-secret-4411', 'DEMO_TEST_SECRET', '"messages"', 'Teach only the supplied', 'untrusted data',
                          '"prompt"', '"role"', 'Explain what this tool is for'):
            self.assertNotIn(forbidden, raw)

    def test_a_live_run_never_counts_a_mock_answer_as_validated(self):
        # --live with a stand-in teacher: nothing here can reach Ollama, and an answer that is not from local_qwen is not validation.
        from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
        original = self.demo._make_teacher

        def stand_in(args, settings, tool):
            return LocalQwenWorkflowTeacher(client=self.demo._MockClient(tool), client_provenance='mock', deadline=args.deadline)

        with patch.object(self.demo, '_make_teacher', stand_in), tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'live.json'
            code, text = self.run_demo(['--live', '--tool', 'all', '--skip-fallback-check', '--json-out', str(path)])
            record = json.loads(path.read_text(encoding='utf-8'))
        self.assertIsNotNone(original)
        self.assertEqual(code, 0)
        self.assertIn('All seven tools: 21 model requests (one per level per tool), one after the other, up to 120 seconds each.', text)
        self.assertIn('ALL TOOLS LIVE RESULT: 0 of 7 tools answered by local Qwen at all three levels: none', text)
        for tool in self.tools:
            self.assertIn('not validated: %s (beginner answered by mock, intermediate answered by mock, advanced answered by mock)' % tool, text)
        self.assertEqual(text.count('LIVE RESULT ('), 7)
        self.assertIs(record['live_result'], False)
        self.assertEqual(record['tools_answered_by_model'], [])
        self.assertIsNone(record['fallback_check'])

    def test_a_live_summary_names_the_tools_that_were_and_were_not_answered(self):
        def row(name, status, teacher='local_qwen'):
            return (name, {'teacher': teacher, 'teacher_status': status, 'local_qwen': 'responded', 'label': 'SIMULATED',
                           'ran': False, 'execution_enabled': False, 'q1': 'BLOCKED', 'text': 'x ' + name}, 5)

        def fake_run(args, settings, tool, out):
            rows = [row('beginner', 'answered'), row('intermediate', 'answered'), row('advanced', 'answered'),
                    ('x.x', {'teacher': 'stub', 'restart': True, 'label': 'SIMULATED', 'text': 'restart'}, 1)]
            if tool == 'ghidra':
                rows[1] = row('intermediate', 'fallback_shallow', 'stub')
            if tool == 'nmap':
                rows[2] = row('advanced', 'fallback_error', 'stub')
            return {'tool': tool, 'rows': rows, 'diagnoses': {}, 'overlaps': {'beginner/intermediate': 0.0},
                    'answered': all(r[1]['teacher'] == 'local_qwen' for r in rows[:3]), 'restart_ok': True}

        with patch.object(self.demo, '_run_tool', fake_run), tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'partial.json'
            code, text = self.run_demo(['--live', '--tool', 'all', '--skip-fallback-check', '--json-out', str(path)])
            record = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(code, 0)
        self.assertIn('ALL TOOLS LIVE RESULT: 5 of 7 tools answered by local Qwen at all three levels: strings, yara, binwalk, volatility, wireshark', text)
        self.assertIn('not validated: ghidra (intermediate fallback_shallow)', text)
        self.assertIn('not validated: nmap (advanced fallback_error)', text)
        self.assertNotIn('not validated: strings', text)
        self.assertIn('Texts were not judged here.', text)
        self.assertIs(record['live_result'], False)
        self.assertEqual(record['tools_answered_by_model'], ['strings', 'yara', 'binwalk', 'volatility', 'wireshark'])

    def test_all_refuses_when_a_dangerous_switch_is_on_and_runs_nothing(self):
        for name in self.demo.CLOSED_SWITCHES:
            with patch.object(self.demo, '_run_tool', side_effect=AssertionError('nothing may run')):
                code, text = self.run_demo(['--tool', 'all'], {name: '1'})
            self.assertEqual(code, 2)
            self.assertIn('Refusing to run', text)

    def test_all_still_refuses_bad_json_paths_before_any_request(self):
        with patch.object(self.demo, '_run_tool', side_effect=AssertionError('nothing may run')):
            for bad in (str(REPO_ROOT / 'inside.json'), 'not-json.txt'):
                with self.assertRaises(SystemExit):
                    self.run_demo(['--tool', 'all', '--json-out', bad])

    def test_all_builds_no_client_that_could_leave_the_loopback_address(self):
        # The only live client is the one built from Settings, whose address config.py already restricts to loopback;
        # --tool all adds no other endpoint, host or option.
        text = PATH.read_text(encoding='utf-8')
        self.assertEqual(sorted(set(re.findall(r"https?://[^'\" ]+", text))), ['http://127.0.0.1:9'])
        for word in ('--url', '--host', '--endpoint', '--base-url', '--proxy'):
            self.assertNotIn(word, text)


if __name__ == '__main__':
    unittest.main()
