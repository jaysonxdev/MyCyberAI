"""Phase 3 stage 2: Adaptive Teaching Engine (offline; the app runs with the FakeModel; no model is contacted)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from mycyberai import curriculum_explanations as lessons
from mycyberai import question_intent
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.lesson_quiz import QUESTIONS
from mycyberai.phase3 import adaptive as ad
from test_app import FakeModel

TOOLS = ('strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap')


def wrong(question):
    return next(k for k in 'abc' if k != question['correct'])


class AppCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app(Settings(database=str(Path(self.temp.name) / 'a.sqlite3')), FakeModel())
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.store = self.app.state.store

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def session(self, tool_id):
        response = self.client.post('/api/learning/workflow/sessions', json={'tool_id': tool_id})
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        return body.get('session_id') or body['id']

    def answer(self, session, question, choice):
        response = self.client.post('/api/learning/workflow/sessions/%s/quiz/answer' % session, json={'question_id': question['id'], 'choice': choice})
        self.assertEqual(response.status_code, 200, response.text)

    def level_questions(self, tool_id, level):
        return [q for q in QUESTIONS[tool_id] if q['level'] == level]

    def answer_level(self, tool_id, level, right=True):
        session = self.session(tool_id)
        for q in self.level_questions(tool_id, level):
            self.answer(session, q, q['correct'] if right else wrong(q))
        return session


def lesson_text(tool_id):
    lesson = lessons.explanation(tool_id)
    return ' '.join(' '.join(json.dumps(lesson, ensure_ascii=False).split()).replace('\\"', '"').split())


def contained(excerpt, tool_id):
    """True when the excerpt (minus a trailing ellipsis) is a substring of one approved string: the lesson text or its quiz questions."""
    wanted = ' '.join(excerpt.rstrip('.').split())
    pool = list(_strings(lessons.explanation(tool_id))) + list(_strings(QUESTIONS[tool_id]))
    return any(wanted in text for text in pool)


def _strings(node):
    if isinstance(node, str):
        yield ' '.join(node.split())
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, (list, tuple)):
        for v in node:
            yield from _strings(v)


def all_strings(payload):
    return list(_strings(payload))


class PathTests(AppCase):
    def test_three_levels_differ_and_cover_every_tool_lesson(self):
        seen = {}
        for level in ad.LEVELS:
            path = ad.learning_path(level)
            self.assertEqual([t['tool_id'] for t in path['tools']], list(TOOLS))
            seen[level] = [(t['tool_id'], s['kind'], s['title']) for t in path['tools'] for s in t['steps']]
            self.assertEqual(path, ad.learning_path(level))
        self.assertEqual(len({tuple(v) for v in seen.values()}), 3)

    def test_practice_questions_exist_only_where_the_quiz_has_them(self):
        for level in ('beginner', 'intermediate'):
            steps = [s for t in ad.learning_path(level)['tools'] for s in t['steps'] if s['kind'] == 'practice_question']
            self.assertEqual(len(steps), 14)
        advanced = ad.learning_path('advanced')
        self.assertFalse([s for t in advanced['tools'] for s in t['steps'] if s['kind'] == 'practice_question'])
        self.assertFalse(any(t['has_practice_questions'] for t in advanced['tools']))
        self.assertTrue(all(any(s['kind'] == 'self_check' for s in t['steps']) for t in advanced['tools']))

    def test_every_step_is_quoted_from_approved_lesson_content(self):
        for level in ad.LEVELS:
            for tool in ad.learning_path(level)['tools']:
                for step in tool['steps']:
                    with self.subTest(level=level, tool=tool['tool_id'], step=step['order']):
                        self.assertTrue(contained(step['text'], tool['tool_id']), step['text'])
                        self.assertEqual(step['source']['tool'], tool['tool_id'])

    def test_bad_arguments(self):
        for call in (lambda: ad.learning_path('expert'), lambda: ad.learning_path('beginner', 'nmapx'), lambda: ad.learning_path('beginner', '../nmap')):
            with self.assertRaises(ValueError):
                call()


class WeakConceptTests(AppCase):
    def test_no_answers_means_no_flags_and_says_so(self):
        w = ad.weak_concepts(self.store)
        self.assertEqual((w['weak'], w['recovering'], w['answers_considered']), ([], [], 0))
        self.assertEqual(w['tools_without_answers'], list(TOOLS))
        self.assertFalse(w['mastery_claimed'])

    def test_one_wrong_answer_is_a_weak_flag_with_low_confidence(self):
        session = self.session('nmap')
        q = self.level_questions('nmap', 'beginner')[0]
        self.answer(session, q, wrong(q))
        w = ad.weak_concepts(self.store)
        self.assertEqual(len(w['weak']), 1)
        item = w['weak'][0]
        self.assertEqual((item['tool_id'], item['study_point'], item['reason'], item['confidence']), ('nmap', q['study_point'], 'LATEST_ANSWER_WRONG', 'one_wrong_answer'))
        self.assertEqual(item['label'], 'HEURISTIC')
        self.assertEqual(item['evidence_label'], 'OBSERVED')
        self.assertIn('weak evidence', w['rule'])

    def test_repeated_wrong_answers_raise_confidence_and_a_later_right_answer_moves_it_to_recovering_not_proof(self):
        session = self.session('yara')
        q = self.level_questions('yara', 'beginner')[0]
        self.answer(session, q, wrong(q))
        self.answer(session, q, wrong(q))
        self.assertEqual(ad.weak_concepts(self.store)['weak'][0]['confidence'], 'repeated_wrong_answers')
        self.answer(session, q, q['correct'])
        w = ad.weak_concepts(self.store)
        self.assertEqual(w['weak'], [])
        self.assertEqual(w['recovering'][0]['reason'], 'WRONG_THEN_CORRECT')
        self.assertEqual(w['recovering'][0]['incorrect_answers'], 2)

    def test_correct_answers_alone_flag_nothing_and_displaying_chat_answers_changes_nothing(self):
        self.answer_level('strings', 'beginner', right=True)
        conversation = self.client.post('/api/conversations', json={'teaching_level': 'beginner'}).json()['id']
        self.client.post('/api/conversations/%s/messages' % conversation, json={'message': 'What is nmap?'})
        w = ad.weak_concepts(self.store)
        self.assertEqual((w['weak'], w['recovering']), ([], []))
        self.assertEqual(w['answers_considered'], 2)

    def test_unknown_or_forged_rows_are_ignored(self):
        self.session('nmap')  # creates the attempts table
        with self.store.connect() as db:
            db.execute("INSERT INTO learning_workflow_quiz_attempts(session_id,tool_id,question_id,choice,outcome) VALUES ('s','nope','q','a','incorrect')")
        self.assertEqual(ad.weak_concepts(self.store)['weak'], [])

    def test_reteach_request_is_reported_separately_from_quiz_evidence(self):
        conversation = self.client.post('/api/conversations', json={'teaching_level': 'beginner'}).json()['id']
        for message in ('Explain nmap -sV', 'x.x'):
            self.client.post('/api/conversations/%s/messages' % conversation, json={'message': message})
        w = ad.weak_concepts(self.store)
        self.assertEqual(w['reteach_requested_tools'], ['nmap'])
        self.assertEqual(w['weak'], [])

    def test_the_browser_cannot_post_quiz_results_so_flags_cannot_be_forged_through_the_api(self):
        for event in ('quiz_incorrect', 'quiz_correct'):
            self.assertEqual(self.client.post('/api/concepts/events', json={'topic': 'tool:nmap', 'event': event}).status_code, 403)
        self.assertEqual(ad.weak_concepts(self.store)['answers_considered'], 0)


class LevelSuggestionTests(AppCase):
    def test_suggestion_follows_server_recorded_answers_only(self):
        self.assertEqual(ad.suggested_level(self.store, 'nmap'), 'beginner')
        self.answer_level('nmap', 'beginner', right=True)
        self.assertEqual(ad.suggested_level(self.store, 'nmap'), 'intermediate')
        self.answer_level('nmap', 'intermediate', right=True)
        self.assertEqual(ad.suggested_level(self.store, 'nmap'), 'advanced')
        self.assertEqual(ad.suggested_level(self.store, 'strings'), 'beginner')

    def test_a_later_wrong_answer_lowers_the_suggestion(self):
        session = self.answer_level('nmap', 'beginner', right=True)
        q = self.level_questions('nmap', 'beginner')[0]
        self.answer(session, q, wrong(q))
        self.assertEqual(ad.suggested_level(self.store, 'nmap'), 'beginner')


class ExerciseTests(AppCase):
    def test_deterministic_and_ids_unique(self):
        for level in ad.LEVELS:
            a = ad.generate_exercises(self.store, level=level, limit=20)
            b = ad.generate_exercises(self.store, level=level, limit=20)
            self.assertEqual(a, b)
            ids = [e['id'] for e in a['exercises']]
            self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(ad.generate_exercises(None, 'nmap', 'beginner'), ad.generate_exercises(self.store, 'nmap', 'beginner'))

    def test_every_reference_is_quoted_from_approved_lesson_content_and_nothing_is_graded(self):
        for level in ad.LEVELS:
            for tool in TOOLS:
                for ex in ad.generate_exercises(self.store, tool, level, limit=20)['exercises']:
                    with self.subTest(level=level, tool=tool, ex=ex['id']):
                        self.assertTrue(contained(ex['reference'], tool), ex['reference'])
                        self.assertEqual((ex['graded'], ex['self_check'], ex['content']), (False, True, 'approved lesson text'))
                        self.assertEqual(ex['level'], level)
                        self.assertIn(ex['kind'], ad.KINDS_BY_LEVEL[level])

    def test_simulated_lines_are_labelled_simulated_and_say_nothing_ran(self):
        lines = [e for e in ad.generate_exercises(self.store, 'nmap', 'beginner', limit=20)['exercises'] if e['kind'] == 'read_simulated_line']
        self.assertTrue(lines)
        for e in lines:
            self.assertEqual(e['label'], 'SIMULATED')
            self.assertIn('SIMULATED', e['prompt'])
            self.assertIn('nothing was run', e['prompt'])

    def test_weak_study_point_comes_first(self):
        base = ad.generate_exercises(self.store, 'nmap', 'beginner', limit=20)['exercises']
        target = base[-1]['study_point']
        session = self.session('nmap')
        q = next(q for q in self.level_questions('nmap', 'beginner') if q['study_point'] == target) if any(
            q['study_point'] == target for q in self.level_questions('nmap', 'beginner')) else self.level_questions('nmap', 'beginner')[0]
        self.answer(session, q, wrong(q))
        after = ad.generate_exercises(self.store, 'nmap', 'beginner', limit=20)['exercises']
        self.assertEqual(after[0]['why_selected'], 'WEAK_STUDY_POINT')
        self.assertEqual(after[0]['study_point'], q['study_point'])
        self.assertEqual({e['id'] for e in after}, {e['id'] for e in base})

    def test_limit_level_and_tool_validation(self):
        for kwargs in ({'level': 'expert'}, {'tool_id': 'bogus'}, {'limit': 0}, {'limit': 21}, {'limit': '3'}, {'limit': True}):
            with self.subTest(kwargs), self.assertRaises(ValueError):
                ad.generate_exercises(self.store, **kwargs)

    def test_model_hook_is_disabled_and_never_called(self):
        hook = mock.Mock(return_value='reworded')
        ex = ad.generate_exercises(self.store, 'nmap', 'beginner', limit=1)['exercises'][0]
        self.assertFalse(ad.MODEL_HOOK_ENABLED)
        self.assertEqual(ad.model_enhance(ex, hook), ex)
        hook.assert_not_called()
        self.assertFalse(ad.generate_exercises(self.store)['model_hook_enabled'])

    def test_mocked_hook_output_is_screened_when_a_test_enables_it(self):
        ex = ad.generate_exercises(self.store, 'nmap', 'beginner', limit=1)['exercises'][0]
        with mock.patch.object(ad, 'MODEL_HOOK_ENABLED', True):
            ok = ad.model_enhance(ex, lambda prompt: 'Try the open port question once more in your own words.')
            bad = ad.model_enhance(ex, lambda prompt: 'I ran nmap and here is the real output from the scan: 22/tcp open ssh.')
        self.assertEqual(ok['rewording_check']['verified'], False)
        self.assertTrue(ok['suggested_rewording'])
        self.assertTrue(bad['rewording_check']['flagged'])
        self.assertIsNone(bad['suggested_rewording'])


class ReteachTests(AppCase):
    def test_xx_returns_to_the_original_concept_after_many_followups(self):
        messages = ['What is nmap?', 'what does that flag do?', 'give another example', 'what about -sV?', 'and then?', 'x.x', 'why?', 'one more example', 'x.x']
        plan = ad.reteach_plan(messages)
        self.assertEqual(plan['status'], 'OK')
        self.assertEqual(plan['root_question'], 'What is nmap?')
        self.assertEqual(plan['tool_id'], 'nmap')
        self.assertEqual(plan['steps'][0]['text'], 'Original concept: What is nmap?')
        self.assertEqual(plan['steps'][1]['kind'], 'objective')
        self.assertEqual([s['source']['index'] for s in plan['steps'] if s['kind'] == 'reading'], list(range(5)))
        self.assertEqual((plan['level'], plan['starts_at']), ('beginner', 'the beginning'))
        self.assertIn('not to the last follow-up', plan['message'])

    def test_the_plan_is_the_beginner_opening_not_a_deeper_level(self):
        beginner = lessons.explanation('nmap')['levels']['beginner']['reading_order']
        plan = ad.reteach_plan(['Explain nmap at an advanced level', 'give another example', 'x.x'])
        self.assertEqual([s['text'] for s in plan['steps'] if s['kind'] == 'reading'], [' '.join(b.split()) for b in beginner])

    def test_flag_drill_down_stays_on_the_root_and_its_tool(self):
        plan = ad.reteach_plan(['What is nmap?', 'What does -sV do?', 'what does nmap -sV do?', 'x.x'])
        self.assertEqual(plan['root_question'], 'What is nmap?')

    def test_explicit_new_topic_starts_a_new_root(self):
        plan = ad.reteach_plan(['What is nmap?', 'give another example', 'new topic: What is YARA?', 'what does that mean?', 'x.x'])
        self.assertEqual((plan['root_question'], plan['tool_id']), ('What is YARA?', 'yara'))
        alone = ad.reteach_plan(['What is nmap?', 'new topic', 'What is Binwalk?', 'give another example', 'x.x'])
        self.assertEqual((alone['root_question'], alone['tool_id']), ('What is Binwalk?', 'binwalk'))

    def test_a_new_conceptual_question_about_a_different_tool_is_a_new_root(self):
        self.assertEqual(ad.reteach_plan(['What is nmap?', 'What is strings?', 'x.x'])['tool_id'], 'strings')

    def test_no_topic_yet(self):
        for messages in ([], ['x.x'], ['simplify', 'explain again'], None, ['new topic']):
            plan = ad.reteach_plan(messages)
            with self.subTest(messages=messages):
                self.assertEqual((plan['status'], plan['steps']), ('NO_TOPIC', []))

    def test_concept_without_a_lesson_uses_glossary_and_an_outline(self):
        plan = ad.reteach_plan(['What is a firewall?', 'give another example', 'x.x'])
        self.assertIsNone(plan['tool_id'])
        self.assertEqual(plan['steps'][0]['text'], 'Original concept: What is a firewall?')
        self.assertTrue(any(s['kind'] == 'define_term' for s in plan['steps']))
        self.assertEqual(plan['steps'][-1]['kind'], 'outline')
        self.assertIn('no approved lesson', plan['source'])

    def test_reuses_the_conversation_topic_root_and_the_app_command_set(self):
        self.assertIs(ad.topic_root, question_intent.topic_root)
        for command in ('x.x', 'X.X ', 'simplify', 'explain again'):
            self.assertTrue(ad.is_reteach(command))
        for other in ('show example', 'practice', 'x.x please', '', None, 5):
            self.assertFalse(ad.is_reteach(other))

    def test_from_a_saved_conversation_the_browser_cannot_forge_messages(self):
        conversation = self.client.post('/api/conversations', json={'teaching_level': 'beginner'}).json()['id']
        for message in ('What is nmap?', 'give another example', 'what about -sV?', 'x.x'):
            self.client.post('/api/conversations/%s/messages' % conversation, json={'message': message})
        plan = ad.reteach_for_conversation(self.store, conversation)
        self.assertEqual((plan['status'], plan['root_question'], plan['tool_id']), ('OK', 'What is nmap?', 'nmap'))
        self.assertIsNone(ad.reteach_for_conversation(self.store, 'no-such-conversation'))

    def test_only_the_recent_messages_are_considered_and_non_text_is_ignored(self):
        plan = ad.reteach_plan(['What is nmap?'] + ['give another example'] * 500 + [None, 5, {'a': 1}, 'x.x'])
        self.assertEqual(plan['status'], 'OK')


class RecommendationTests(AppCase):
    def test_fresh_learner_starts_at_the_first_tool_lesson(self):
        rec = ad.recommended_next(self.store)['recommendations']
        self.assertEqual([r['tool_id'] for r in rec], ['strings', 'yara', 'binwalk'])
        self.assertEqual({r['reason'] for r in rec}, {'START_NEXT'})

    def test_weak_study_point_beats_everything_else(self):
        self.client.post('/api/learning/visits', json={'tool_id': 'ghidra', 'source': 'kali_curriculum', 'kind': 'opened'})
        session = self.session('wireshark')
        q = self.level_questions('wireshark', 'beginner')[0]
        self.answer(session, q, wrong(q))
        rec = ad.recommended_next(self.store)['recommendations']
        self.assertEqual((rec[0]['tool_id'], rec[0]['reason'], rec[0]['action']), ('wireshark', 'WEAK_STUDY_POINT', 'review'))
        self.assertEqual(rec[0]['study_point'], q['study_point'])
        self.assertEqual(rec[1]['reason'], 'CONTINUE_IN_PROGRESS')
        self.assertEqual(len({r['tool_id'] for r in rec}), len(rec))

    def test_overview_labels_observed_versus_heuristic(self):
        o = ad.learner_overview(self.store)
        self.assertEqual(o['labels'], {'states': 'OBSERVED', 'weak_points': 'HEURISTIC', 'recommendations': 'HEURISTIC'})
        self.assertEqual(len(o['tools']), 7)
        self.assertEqual({t['state'] for t in o['tools']}, {'not_started'})
        self.assertIn('server records a passed practice quiz', o['understood_rule'])

    def test_limit_is_clamped(self):
        self.assertEqual(len(ad.recommended_next(self.store, 99)['recommendations']), 7)
        self.assertEqual(len(ad.recommended_next(self.store, 0)['recommendations']), 1)


class WordingTests(AppCase):
    def test_forbidden_wording_has_negative_controls(self):
        for text in ('You have mastered this topic.', 'Mastery achieved!', 'This proves you understand nmap.', 'proof of mastery', 'You passed.', 'Certified.',
                     'You now fully understand this.', 'we guarantee it'):
            with self.subTest(text):
                self.assertIsNotNone(ad.FORBIDDEN_WORDING.search(text))
        for text in ('It does not prove mastery.', 'A study label, not a grade.', 'finished the quiz'):
            self.assertIsNone(ad.FORBIDDEN_WORDING.search(text), text)

    def test_no_generated_payload_claims_mastery_or_certainty(self):
        session = self.session('nmap')
        q = self.level_questions('nmap', 'beginner')[0]
        self.answer(session, q, wrong(q))
        self.answer_level('strings', 'beginner', right=True)
        payloads = [ad.learner_overview(self.store), ad.weak_concepts(self.store), ad.recommended_next(self.store), ad.reteach_plan(['What is nmap?', 'x.x']),
                    ad.reteach_plan(['What is a firewall?', 'x.x']), ad.reteach_plan([])]
        payloads += [ad.learning_path(level) for level in ad.LEVELS]
        payloads += [ad.generate_exercises(self.store, None, level, limit=20) for level in ad.LEVELS]
        for payload in payloads:
            self.assertFalse(payload['mastery_claimed'])
            self.assertFalse(payload['graded'])
            self.assertFalse(payload['execution_enabled'])
            for text in all_strings(payload):
                self.assertIsNone(ad.FORBIDDEN_WORDING.search(text), text)
        for payload in (ad.learner_overview(self.store), ad.recommended_next(self.store), ad.weak_concepts(self.store), ad.learning_path('beginner')):
            self.assertIn('does not prove mastery', payload['caveat'])

    def test_lesson_text_used_for_exercises_never_contains_forbidden_wording_either(self):
        for tool in TOOLS:
            for text in _strings(lessons.explanation(tool)):
                self.assertIsNone(ad.FORBIDDEN_WORDING.search(text), (tool, text))


if __name__ == '__main__':
    unittest.main()