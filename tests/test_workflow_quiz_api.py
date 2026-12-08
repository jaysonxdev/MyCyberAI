"""Offline tests for the quiz routes in the simulated lesson workflow.

The practice questions come from mycyberai/lesson_quiz.py. These tests start no model, open no
socket and run no command. An answer is saved as an append-only practice note, not a grade.
"""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.lesson_quiz import QUESTIONS, tool_ids

CLOSED = {
    'label': 'SIMULATED', 'simulation': True, 'execution_enabled': False, 'native_execution': False,
    'ran': False, 'executed': False, 'model': False, 'q1': 'BLOCKED', 'graded': False, 'mastery': False,
}


class FakeModel:
    async def status(self):
        return True

    async def stream(self, messages):
        raise AssertionError('the quiz must not call a model')
        yield ''


def _settings(path):
    return Settings(database=path, research_online=False, research_scheduler_enabled=False,
                    kali_ssh_enabled=False, lab_enabled=False, live_teacher_enabled=False)


class QuizApiTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / 'quiz.sqlite3')
        self.client = self.open_app()

    def open_app(self):
        client = TestClient(create_app(_settings(self.path), FakeModel()))
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        return client

    def session(self, client=None, tool='strings'):
        reply = (client or self.client).post('/api/learning/workflow/sessions',
                                             json={'tool_id': tool, 'record_open': False})
        self.assertEqual(reply.status_code, 201, reply.text)
        return reply.json()['id']

    def question(self, tool='strings', index=0):
        return QUESTIONS[tool][index]

    def attempts_in_db(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute('SELECT session_id, tool_id, question_id, choice, outcome '
                              'FROM learning_workflow_quiz_attempts ORDER BY id').fetchall()

    # reading the questions
    def test_quiz_lists_questions_without_answers(self):
        sid = self.session()
        body = self.client.get(f'/api/learning/workflow/sessions/{sid}/quiz').json()
        for key, value in CLOSED.items():
            self.assertEqual(body[key], value, key)
        self.assertEqual(body['tool_id'], 'strings')
        self.assertEqual(body['session_id'], sid)
        self.assertEqual(body['level'], 'beginner')
        self.assertEqual(len(body['questions']), 2)
        self.assertEqual(body['attempts'], [])
        text = str(body)
        for q in QUESTIONS['strings']:
            self.assertNotIn(q['why_right'], text)
            self.assertNotIn('correct_choice', text)
            self.assertEqual(set(body['questions'][0]), {'id', 'prompt', 'choices', 'study_point'})

    def test_every_tool_has_a_quiz_through_its_session(self):
        for tool in tool_ids():
            sid = self.session(tool=tool)
            body = self.client.get(f'/api/learning/workflow/sessions/{sid}/quiz').json()
            self.assertEqual(body['tool_id'], tool)
            self.assertEqual(len(body['questions']), 2)

    def quiz(self, sid, level=None):
        suffix = '' if level is None else '?level=' + level
        return self.client.get(f'/api/learning/workflow/sessions/{sid}/quiz{suffix}')

    # the intermediate set
    def test_every_tool_has_two_intermediate_questions_without_answers(self):
        for tool in tool_ids():
            sid = self.session(tool=tool)
            reply = self.quiz(sid, 'intermediate')
            self.assertEqual(reply.status_code, 200, tool)
            body = reply.json()
            for key, value in CLOSED.items():
                self.assertEqual(body[key], value, key)
            self.assertEqual((body['tool_id'], body['level']), (tool, 'intermediate'))
            self.assertEqual([q['id'] for q in body['questions']],
                             [q['id'] for q in QUESTIONS[tool] if q['level'] == 'intermediate'])
            text = str(body)
            for q in QUESTIONS[tool]:
                self.assertNotIn(q['why_right'], text)
            self.assertNotIn('correct_choice', text)
            self.assertEqual(self.quiz(sid, 'beginner').json()['level'], 'beginner')

    def test_the_default_level_is_beginner_and_levels_do_not_mix(self):
        sid = self.session()
        beginner = {q['id'] for q in self.quiz(sid).json()['questions']}
        intermediate = {q['id'] for q in self.quiz(sid, 'intermediate').json()['questions']}
        self.assertEqual(len(beginner), 2)
        self.assertEqual(len(intermediate), 2)
        self.assertFalse(beginner & intermediate)

    def test_a_level_without_practice_questions_is_refused_and_not_echoed(self):
        sid = self.session()
        marker = 'zz-level-marker-5521'
        for level in ('advanced', 'expert', marker, 'BEGINNER', ''):
            reply = self.quiz(sid, level)
            self.assertEqual(reply.status_code, 422, level)
            self.assertNotIn(marker, reply.text)
        self.assertEqual(self.attempts_in_db(), [])

    def test_the_session_level_does_not_choose_the_questions(self):
        sid = self.session()
        before = self.quiz(sid, 'intermediate').json()['questions']
        with patch('mycyberai.learning_workflow._set_level', side_effect=AssertionError('reading a quiz must not change the level')):
            self.assertEqual(self.quiz(sid, 'intermediate').json()['questions'], before)

    def test_an_intermediate_answer_is_labeled_saved_and_reports_its_level(self):
        sid = self.session()
        q = next(item for item in QUESTIONS['strings'] if item['level'] == 'intermediate')
        wrong = next(k for k in 'abc' if k != q['correct'])
        bad = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer', json={'question_id': q['id'], 'choice': wrong}).json()
        good = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer', json={'question_id': q['id'], 'choice': q['correct']}).json()
        self.assertEqual((bad['outcome'], good['outcome']), ('incorrect', 'correct'))
        for body in (bad, good):
            self.assertEqual(body['level'], 'intermediate')
            self.assertIs(body['recorded'], True)
            for key, value in CLOSED.items():
                self.assertEqual(body[key], value, key)
        self.assertEqual(bad['explanation'], q['why_wrong'][wrong])
        self.assertEqual(self.attempts_in_db(), [(sid, 'strings', q['id'], wrong, 'incorrect'),
                                                 (sid, 'strings', q['id'], q['correct'], 'correct')])
        saved = self.quiz(sid, 'intermediate').json()['attempts']
        self.assertEqual([item['question_id'] for item in saved], [q['id'], q['id']])

    def test_an_intermediate_question_of_another_tool_is_unknown_in_this_session(self):
        sid = self.session(tool='strings')
        other = next(item for item in QUESTIONS['nmap'] if item['level'] == 'intermediate')
        reply = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                                 json={'question_id': other['id'], 'choice': other['correct']})
        self.assertEqual(reply.status_code, 422)
        self.assertEqual(self.attempts_in_db(), [])

    def test_unknown_session_is_not_found_for_both_routes(self):
        self.assertEqual(self.client.get('/api/learning/workflow/sessions/nope/quiz').status_code, 404)
        reply = self.client.post('/api/learning/workflow/sessions/nope/quiz/answer',
                                 json={'question_id': 'x', 'choice': 'a'})
        self.assertEqual(reply.status_code, 404)

    # answering
    def test_correct_and_incorrect_answers_are_labeled_and_saved(self):
        sid = self.session()
        q = self.question()
        wrong = next(k for k in 'abc' if k != q['correct'])
        bad = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                               json={'question_id': q['id'], 'choice': wrong})
        good = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                                json={'question_id': q['id'], 'choice': q['correct'].upper()})
        self.assertEqual((bad.status_code, good.status_code), (200, 200))
        bad, good = bad.json(), good.json()
        self.assertEqual((bad['outcome'], bad['correct']), ('incorrect', False))
        self.assertEqual((good['outcome'], good['correct']), ('correct', True))
        for body in (bad, good):
            for key, value in CLOSED.items():
                self.assertEqual(body[key], value, key)
            self.assertIs(body['recorded'], True)
            self.assertIn('Nothing is graded or run', body['message'])
            self.assertTrue(body['explanation'])
            self.assertTrue(body['study_point']['id'] and body['study_point']['title'])
        self.assertEqual(bad['explanation'], q['why_wrong'][wrong])
        self.assertEqual(self.attempts_in_db(), [
            (sid, 'strings', q['id'], wrong, 'incorrect'),
            (sid, 'strings', q['id'], q['correct'], 'correct'),
        ])

    def test_answer_makes_no_progress_or_grade_change(self):
        sid = self.session()
        before = self.client.get('/api/learning/overview').json()
        q = self.question()
        self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                         json={'question_id': q['id'], 'choice': q['correct']})
        after = self.client.get('/api/learning/overview').json()
        self.assertEqual(before, after)

    # unknown and forbidden input
    def test_unknown_question_or_choice_is_refused_saved_nowhere_and_not_echoed(self):
        sid = self.session()
        q = self.question()
        marker = 'ZZ-unlikely-value-77'
        for payload in ({'question_id': marker, 'choice': 'a'},
                        {'question_id': q['id'], 'choice': 'd'},
                        {'question_id': q['id'], 'choice': marker[:8]}):
            reply = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer', json=payload)
            self.assertEqual(reply.status_code, 422, payload)
            self.assertNotIn(marker, reply.text)
            self.assertNotIn(marker[:8], reply.text)
        self.assertEqual(self.attempts_in_db(), [])

    def test_a_question_of_another_tool_is_unknown_in_this_session(self):
        sid = self.session(tool='strings')
        other = self.question(tool='nmap')
        reply = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                                 json={'question_id': other['id'], 'choice': other['correct']})
        self.assertEqual(reply.status_code, 422)
        self.assertEqual(self.attempts_in_db(), [])

    def test_extra_command_and_target_fields_are_rejected(self):
        sid = self.session()
        q = self.question()
        for extra in ({'command': 'strings x'}, {'target': '192.0.2.10'}, {'tool_id': 'nmap'},
                      {'digest': 'a' * 64}, {'level': 'advanced'}, {'executed': True}):
            reply = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                                     json={'question_id': q['id'], 'choice': 'a', **extra})
            self.assertEqual(reply.status_code, 422, extra)
        self.assertEqual(self.attempts_in_db(), [])

    def test_malformed_values_are_rejected(self):
        sid = self.session()
        q = self.question()
        bad = ({}, {'question_id': q['id']}, {'choice': 'a'}, {'question_id': '', 'choice': 'a'},
               {'question_id': q['id'], 'choice': ''}, {'question_id': q['id'], 'choice': '   '},
               {'question_id': q['id'], 'choice': 1}, {'question_id': q['id'], 'choice': ['a']},
               {'question_id': q['id'], 'choice': 'a\x00'}, {'question_id': 'q' * 65, 'choice': 'a'},
               {'question_id': q['id'], 'choice': 'a' * 9}, {'question_id': None, 'choice': 'a'})
        for payload in bad:
            reply = self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer', json=payload)
            self.assertEqual(reply.status_code, 422, payload)
        self.assertEqual(self.attempts_in_db(), [])

    # persistence
    def test_answers_resume_in_a_fresh_app_on_the_same_database(self):
        sid = self.session()
        q0, q1 = self.question(index=0), self.question(index=1)
        wrong = next(k for k in 'abc' if k != q0['correct'])
        self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                         json={'question_id': q0['id'], 'choice': wrong})
        self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                         json={'question_id': q1['id'], 'choice': q1['correct']})
        fresh = self.open_app()
        body = fresh.get(f'/api/learning/workflow/sessions/{sid}/quiz').json()
        self.assertEqual([(a['question_id'], a['choice'], a['outcome']) for a in body['attempts']],
                         [(q0['id'], wrong, 'incorrect'), (q1['id'], q1['correct'], 'correct')])
        for attempt in body['attempts']:
            self.assertEqual(set(attempt), {'id', 'question_id', 'choice', 'outcome', 'created_at'})
        # a new session of the same lesson starts with an empty history
        other = self.session(client=fresh)
        self.assertEqual(fresh.get(f'/api/learning/workflow/sessions/{other}/quiz').json()['attempts'], [])

    def test_attempts_list_is_capped_to_the_last_fifty(self):
        sid = self.session()
        q = self.question()
        for _ in range(53):
            self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                             json={'question_id': q['id'], 'choice': q['correct']})
        attempts = self.client.get(f'/api/learning/workflow/sessions/{sid}/quiz').json()['attempts']
        self.assertEqual(len(attempts), 50)
        self.assertEqual([a['id'] for a in attempts], sorted(a['id'] for a in attempts))
        self.assertEqual(len(self.attempts_in_db()), 53)

    def test_saved_answers_cannot_be_updated_or_deleted(self):
        sid = self.session()
        q = self.question()
        self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                         json={'question_id': q['id'], 'choice': q['correct']})
        with closing(sqlite3.connect(self.path)) as db:
            with self.assertRaises(sqlite3.DatabaseError) as update:
                db.execute("UPDATE learning_workflow_quiz_attempts SET outcome='incorrect'")
            self.assertIn('append-only', str(update.exception))
            with self.assertRaises(sqlite3.DatabaseError) as delete:
                db.execute('DELETE FROM learning_workflow_quiz_attempts')
            self.assertIn('append-only', str(delete.exception))
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("INSERT INTO learning_workflow_quiz_attempts(session_id, tool_id, question_id, choice, outcome) "
                           "VALUES ('s','strings','q','z','correct')")
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("INSERT INTO learning_workflow_quiz_attempts(session_id, tool_id, question_id, choice, outcome) "
                           "VALUES ('s','strings','q','a','passed')")
        self.assertEqual(len(self.attempts_in_db()), 1)

    def test_an_older_database_without_the_table_gets_it_on_prepare(self):
        sid = self.session()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DROP TRIGGER quiz_attempts_no_delete')
            db.execute('DROP TRIGGER quiz_attempts_no_update')
            db.execute('DROP TABLE learning_workflow_quiz_attempts')
            db.commit()
        fresh = self.open_app()
        self.session(client=fresh)
        body = fresh.get(f'/api/learning/workflow/sessions/{sid}/quiz').json()
        self.assertEqual(body['attempts'], [])

    # closed behavior
    def test_the_quiz_never_calls_a_model_or_changes_the_lesson_session(self):
        # FakeModel.stream raises if used; the lesson session also stays at its level.
        sid = self.session()
        q = self.question()
        self.client.post(f'/api/learning/workflow/sessions/{sid}/quiz/answer',
                         json={'question_id': q['id'], 'choice': q['correct']})
        row = self.client.get(f'/api/learning/workflow/sessions/{sid}').json()
        self.assertEqual(row['turns'], [])
        self.assertIs(row['ran'], False)
        self.assertEqual(row['q1'], 'BLOCKED')


if __name__ == '__main__':
    unittest.main()