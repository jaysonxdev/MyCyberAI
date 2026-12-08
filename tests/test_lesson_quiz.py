"""Offline checks for the beginner and intermediate practice questions in mycyberai.lesson_quiz.

No model, server, file or network is used. Sockets are patched to fail during the lookups.
"""
import ast
import copy
import json
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from mycyberai import lesson_quiz
from mycyberai.curriculum_explanations import STUDY_POINT_ORDER, explanation
from mycyberai.kali_curriculum import BY_ID, TRACK

TOOLS = ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap')
MODULE = Path(lesson_quiz.__file__)
ALLOWED_IMPORTS = {'curriculum_explanations', 'kali_curriculum'}
FORBIDDEN_NAMES = {'subprocess', 'socket', 'httpx', 'requests', 'urllib', 'http', 'asyncio', 'threading',
                   'os', 'sys', 'shutil', 'ctypes', 'sqlite3', 'paramiko', 'ollama', 'pathlib', 'importlib'}
FORBIDDEN_CALLS = {'open', 'eval', 'exec', 'compile', '__import__', 'system', 'popen', 'Popen', 'run'}
FLAGS = {
    'label': 'SIMULATED', 'simulation': True, 'execution_enabled': False, 'native_execution': False,
    'ran': False, 'executed': False, 'model': False, 'q1': 'BLOCKED', 'graded': False,
    'mastery': False, 'recorded': False, 'status': 'QUIZ_PRACTICE_ONLY',
}


def no_network(*_args, **_kwargs):
    raise AssertionError('the quiz must not touch the network')


class CoverageTests(unittest.TestCase):
    def test_all_seven_tools_and_two_questions_at_each_of_two_levels(self):
        self.assertEqual(tuple(lesson_quiz.QUESTIONS), TOOLS)
        self.assertEqual(lesson_quiz.tool_ids(), TOOLS)
        self.assertEqual(tuple(tool['id'] for tool in TRACK), TOOLS)
        for tool_id in TOOLS:
            self.assertEqual(len(lesson_quiz.QUESTIONS[tool_id]), 4, tool_id)
            for level in ('beginner', 'intermediate'):
                self.assertEqual(sum(q['level'] == level for q in lesson_quiz.QUESTIONS[tool_id]), 2, (tool_id, level))
        self.assertEqual(lesson_quiz.QUIZ_LEVELS, ('beginner', 'intermediate'))

    def test_question_ids_are_unique_and_start_with_the_tool(self):
        ids = [q['id'] for tool_id in TOOLS for q in lesson_quiz.QUESTIONS[tool_id]]
        self.assertEqual(len(ids), 28)
        self.assertEqual(len(set(ids)), 28)
        for tool_id in TOOLS:
            for q in lesson_quiz.QUESTIONS[tool_id]:
                self.assertTrue(q['id'].startswith(tool_id + '-'), q['id'])

    def test_every_study_point_link_resolves_in_the_fourteen_point_structure(self):
        order = [point_id for point_id, _title in STUDY_POINT_ORDER]
        self.assertEqual(len(order), 14)
        for tool_id in TOOLS:
            points = {point['id']: point for point in explanation(tool_id)['study_points']}
            self.assertEqual(list(points), order, tool_id)
            for q in lesson_quiz.QUESTIONS[tool_id]:
                self.assertIn(q['study_point'], points, q['id'])
                result = lesson_quiz.check_answer(tool_id, q['id'], q['correct'])
                self.assertEqual(result['study_point']['id'], q['study_point'])
                self.assertEqual(result['study_point']['title'], points[q['study_point']]['title'])
                shown = lesson_quiz.quiz_for(tool_id, q['level'])['questions']
                self.assertIn(q['study_point'], [item['study_point']['id'] for item in shown])

    def test_every_question_has_three_choices_one_right_and_why_wrong_for_the_others(self):
        for tool_id in TOOLS:
            for q in lesson_quiz.QUESTIONS[tool_id]:
                self.assertEqual(tuple(q['choices']), ('a', 'b', 'c'), q['id'])
                self.assertIn(q['correct'], q['choices'])
                self.assertEqual(set(q['why_wrong']), set('abc') - {q['correct']}, q['id'])
                for text in (q['prompt'], q['why_right'], *q['choices'].values(), *q['why_wrong'].values()):
                    self.assertTrue(text.strip(), q['id'])
                self.assertEqual(len(set(q['choices'].values())), 3, q['id'])

    def test_the_right_answer_is_not_always_in_the_same_position(self):
        for level in ('beginner', 'intermediate'):
            keys = {q['correct'] for tool_id in TOOLS for q in lesson_quiz.QUESTIONS[tool_id] if q['level'] == level}
            self.assertEqual(keys, {'a', 'b', 'c'}, level)

    def test_flag_questions_quote_the_fixed_example_of_their_tool(self):
        seen = 0
        for tool_id in TOOLS:
            for q in lesson_quiz.QUESTIONS[tool_id]:
                if q['study_point'] == 'syntax_and_flags':
                    seen += 1
                    self.assertIn(BY_ID[tool_id]['command_preview'].rstrip('.'), q['prompt'], q['id'])
        self.assertGreaterEqual(seen, 3)

    def test_import_fails_closed_when_a_link_or_answer_drifts(self):
        for edit, label in (
            (lambda q: q.update(study_point='no_such_point'), 'missing study point'),
            (lambda q: q.update(correct='d'), 'correct choice not offered'),
            (lambda q: q['why_wrong'].pop(next(iter(q['why_wrong']))), 'why-wrong missing'),
            (lambda q: q.update(id='nmap-' + q['id']), 'id does not start with the tool'),
            (lambda q: q.update(level='advanced'), 'a level with no practice set'),
            (lambda q: q.update(level='intermediate'), 'three questions at one level'),
        ):
            data = copy.deepcopy(lesson_quiz.QUESTIONS)
            edit(data['strings'][0])
            with patch.object(lesson_quiz, 'QUESTIONS', data):
                with self.assertRaises(RuntimeError, msg=label):
                    lesson_quiz._check_data()
        data = copy.deepcopy(lesson_quiz.QUESTIONS)
        data['strings'] = data['strings'][:1]
        with patch.object(lesson_quiz, 'QUESTIONS', data):
            with self.assertRaises(RuntimeError):
                lesson_quiz._check_data()
        for drop in (3, 2):
            data = copy.deepcopy(lesson_quiz.QUESTIONS)
            data['yara'] = tuple(q for index, q in enumerate(data['yara']) if index != drop)
            with patch.object(lesson_quiz, 'QUESTIONS', data):
                with self.assertRaises(RuntimeError, msg='an intermediate question is missing'):
                    lesson_quiz._check_data()
        data = copy.deepcopy(lesson_quiz.QUESTIONS)
        data['yara'] = data['yara'][:2]
        with patch.object(lesson_quiz, 'QUESTIONS', data):
            with self.assertRaises(RuntimeError, msg='no intermediate questions'):
                lesson_quiz._check_data()
        data = copy.deepcopy(lesson_quiz.QUESTIONS)
        del data['nmap']
        with patch.object(lesson_quiz, 'QUESTIONS', data):
            with self.assertRaises(RuntimeError):
                lesson_quiz._check_data()


class CheckerTests(unittest.TestCase):
    def setUp(self):
        for name in ('connect', 'connect_ex'):
            patcher = patch.object(socket.socket, name, no_network)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(socket, 'getaddrinfo', no_network)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_right_answer_for_every_question(self):
        for tool_id in TOOLS:
            for q in lesson_quiz.QUESTIONS[tool_id]:
                result = lesson_quiz.check_answer(tool_id, q['id'], q['correct'])
                self.assertEqual(result['outcome'], 'correct', q['id'])
                self.assertIs(result['correct'], True)
                self.assertEqual(result['correct_choice'], q['correct'])
                self.assertEqual(result['explanation'], q['why_right'])
                self.assertEqual(result['tool_id'], tool_id)
                self.assertEqual(result['question_id'], q['id'])

    def test_every_wrong_choice_gets_its_own_explanation(self):
        for tool_id in TOOLS:
            for q in lesson_quiz.QUESTIONS[tool_id]:
                explanations = set()
                for key in set('abc') - {q['correct']}:
                    result = lesson_quiz.check_answer(tool_id, q['id'], key)
                    self.assertEqual(result['outcome'], 'incorrect', (q['id'], key))
                    self.assertIs(result['correct'], False)
                    self.assertEqual(result['explanation'], q['why_wrong'][key])
                    self.assertEqual(result['correct_choice'], q['correct'])
                    self.assertEqual(result['answer'], q['why_right'])
                    explanations.add(result['explanation'])
                self.assertEqual(len(explanations), 2, q['id'])

    def test_choice_is_trimmed_and_case_insensitive(self):
        q = lesson_quiz.QUESTIONS['yara'][0]
        result = lesson_quiz.check_answer('yara', q['id'], '  ' + q['correct'].upper() + ' ')
        self.assertEqual(result['outcome'], 'correct')

    def test_unknown_inputs_are_unknown_and_never_echoed(self):
        marker = 'zz-marker-7431'
        good_q = lesson_quiz.QUESTIONS['strings'][0]['id']
        other_tools_q = lesson_quiz.QUESTIONS['nmap'][0]['id']
        cases = [
            (marker, good_q, 'a'),
            ('strings', marker, 'a'),
            ('strings', good_q, marker),
            ('strings', other_tools_q, 'a'),
            ('STRINGS', good_q, 'a'),
            ('strings', good_q, 'd'),
            ('strings', good_q, ''),
            ('strings', good_q, 'ab'),
            ('strings', good_q, None),
            ('strings', good_q, 1),
            ('strings', good_q, True),
            ('strings', good_q, ['a']),
            ('strings', good_q, {'a': 1}),
            ('strings', good_q, b'a'),
            (None, good_q, 'a'),
            ('strings', None, 'a'),
            (['strings'], good_q, 'a'),
            ('strings', {'id': good_q}, 'a'),
            ('nmap -sV 192.0.2.10', good_q, 'a'),
            ('strings', good_q, 'strings -a sample.bin'),
        ]
        for tool_id, question_id, choice in cases:
            result = lesson_quiz.check_answer(tool_id, question_id, choice)
            self.assertEqual(result['outcome'], 'unknown', (tool_id, question_id, choice))
            self.assertIsNone(result['correct'])
            for field in ('correct_choice', 'explanation', 'answer', 'study_point', 'tool_id', 'question_id'):
                self.assertNotIn(field, result)
            text = json.dumps(result)
            self.assertNotIn(marker, text)
            self.assertNotIn('192.0.2.10', text)
            self.assertNotIn('sample.bin', text)

    def test_every_result_keeps_the_closed_flags(self):
        results = [lesson_quiz.check_answer('nmap', 'nmap-open-port', key) for key in 'abc']
        results.append(lesson_quiz.check_answer('nmap', 'nope', 'a'))
        results.append(lesson_quiz.check_answer(None, None, None))
        results += [lesson_quiz.quiz_for(tool_id) for tool_id in TOOLS]
        for result in results:
            for key, value in FLAGS.items():
                self.assertEqual(result[key], value, key)
                self.assertIs(type(result[key]), type(value), key)
            self.assertNotIn('score', result)
            self.assertNotIn('points', result)

    def test_results_are_plain_json(self):
        json.dumps(lesson_quiz.check_answer('wireshark', 'wireshark-reply-sender', 'b'))
        json.dumps(lesson_quiz.quiz_for('wireshark'))

    def test_quiz_for_hides_answers_and_explanations(self):
        for tool_id in TOOLS:
            for level in ('beginner', 'intermediate'):
                quiz = lesson_quiz.quiz_for(tool_id, level)
                self.assertEqual(quiz['tool_id'], tool_id)
                self.assertEqual(quiz['level'], level)
                self.assertEqual(len(quiz['questions']), 2)
                text = json.dumps(quiz)
                for q in lesson_quiz.QUESTIONS[tool_id]:
                    self.assertNotIn(q['why_right'], text)
                    for why in q['why_wrong'].values():
                        self.assertNotIn(why, text)
                for item in quiz['questions']:
                    self.assertEqual(set(item), {'id', 'prompt', 'choices', 'study_point'})
                    self.assertEqual(tuple(item['choices']), ('a', 'b', 'c'))
                shown = {item['id'] for item in quiz['questions']}
                self.assertEqual(shown, {q['id'] for q in lesson_quiz.QUESTIONS[tool_id] if q['level'] == level})
            self.assertEqual(lesson_quiz.quiz_for(tool_id)['level'], 'beginner')

    def test_quiz_for_a_level_without_questions_is_none(self):
        for level in ('advanced', 'expert', 'x.x', '', None, 1, ['beginner'], 'BEGINNER'):
            self.assertIsNone(lesson_quiz.quiz_for('strings', level), level)

    def test_quiz_for_unknown_tool_is_none(self):
        for value in ('', 'nope', 'STRINGS', None, 1, ['strings']):
            self.assertIsNone(lesson_quiz.quiz_for(value))

    def test_quiz_for_returns_copies(self):
        quiz = lesson_quiz.quiz_for('strings')
        quiz['questions'][0]['choices']['a'] = 'changed'
        quiz['questions'][0]['study_point']['id'] = 'changed'
        fresh = lesson_quiz.quiz_for('strings')
        self.assertNotEqual(fresh['questions'][0]['choices']['a'], 'changed')
        self.assertNotEqual(fresh['questions'][0]['study_point']['id'], 'changed')

    def test_results_do_not_change_the_question_data(self):
        before = copy.deepcopy(lesson_quiz.QUESTIONS)
        result = lesson_quiz.check_answer('strings', 'strings-flag-a', 'b')
        result['study_point']['id'] = 'changed'
        result['explanation'] = 'changed'
        self.assertEqual(lesson_quiz.QUESTIONS, before)


class SourceSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse(MODULE.read_text(encoding='utf-8'))

    def test_only_the_two_lesson_modules_are_imported(self):
        imported = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imported += [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 1, 'only same-package imports are allowed')
                imported.append(node.module)
        self.assertEqual(set(imported), ALLOWED_IMPORTS)

    def test_no_forbidden_module_names_or_calls(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, FORBIDDEN_NAMES)
                self.assertNotIn(node.id, FORBIDDEN_CALLS)
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, FORBIDDEN_CALLS)

    def test_the_module_has_no_model_or_execution_entry_point(self):
        public = {name for name in dir(lesson_quiz) if not name.startswith('_')}
        for name in public:
            self.assertFalse(any(word in name.lower() for word in ('run', 'exec', 'ask', 'teach', 'model', 'shell')), name)


if __name__ == '__main__':
    unittest.main()
