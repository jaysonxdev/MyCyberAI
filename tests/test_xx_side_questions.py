"""t83u decision 4: x.x returns to the ORIGINAL learning topic after ordinary tool-less side questions.

Multi-turn regression tests (no model, no socket, no browser, no subprocess): the pure `topic_root` rule, the Windows plain-chat flow
through an in-process client with a fake model, and the Phase 3 `reteach_plan`. Rules under test:
  - a side question that names no tool never replaces the root; several in a row do not either,
  - an explicit "new topic" (marker or plain-language request) resets the root, and x.x then uses the new one,
  - a question that names a DIFFERENT tool still starts a new lesson (existing behaviour, unchanged),
  - a greeting is not a concept: the first real question becomes the root.
Known limit (docs/NIGHTSHIFT_TEACHING_RESEARCH_LIMITATIONS.md): a learner who simply changes subject without saying so keeps the old root.
"""
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import RETEACH_RULE
from mycyberai.phase3 import adaptive as ad
from mycyberai.question_intent import new_topic, topic_root
from test_app import FakeModel

FIRST = 'What is a firewall?'


class TopicRootSideQuestionTests(unittest.TestCase):
    def test_one_side_question_then_xx_returns_to_the_root(self):
        self.assertEqual(topic_root([FIRST, 'how does TCP work?', 'x.x']), FIRST)

    def test_several_side_questions_then_xx_returns_to_the_root(self):
        turns = [FIRST, 'how does TCP work?', 'what is a port?', 'why do routers matter?', 'who invented DNS?', 'simplify']
        self.assertEqual(topic_root(turns), FIRST)

    def test_side_questions_mixed_with_followups_and_commands(self):
        turns = [FIRST, 'what is TCP?', 'give another example', 'x.x', 'what does that mean?', 'what is a port?', 'explain again']
        self.assertEqual(topic_root(turns), FIRST)

    def test_each_prefix_of_a_long_conversation_keeps_the_same_root(self):
        turns = [FIRST, 'what is TCP?', 'what is UDP?', 'how does DNS work?', 'x.x', 'what is a subnet?', 'x.x']
        for n in range(1, len(turns) + 1):
            with self.subTest(prefix=n):
                self.assertEqual(topic_root(turns[:n]), FIRST)

    def test_explicit_new_topic_marker_resets_and_xx_uses_the_new_topic(self):
        self.assertEqual(topic_root([FIRST, 'how does TCP work?', 'new topic: explain hashing', 'x.x']), 'explain hashing')
        self.assertEqual(topic_root([FIRST, "Let's start a new topic - what is a hash?", 'what is TCP?', 'x.x']), 'what is a hash?')

    def test_bare_marker_then_the_next_message_is_the_root_and_later_side_questions_keep_it(self):
        self.assertEqual(topic_root([FIRST, 'new topic', 'Explain hashing', 'what is TCP?', 'x.x']), 'Explain hashing')

    def test_plain_language_request_for_a_new_topic_resets_the_root(self):
        self.assertEqual(new_topic('let us talk about DNS now'), 'DNS')
        self.assertEqual(new_topic("I want to learn about hashing."), 'hashing')
        self.assertEqual(new_topic("ok, let's switch to subnetting"), 'subnetting')
        self.assertEqual(topic_root([FIRST, 'what is TCP?', 'let us talk about DNS now', 'x.x']), 'DNS')
        self.assertEqual(topic_root([FIRST, "I want to learn about hashing.", 'what is TCP?', 'x.x']), 'hashing')

    def test_plain_language_requests_that_are_not_topic_changes(self):
        for message in ('can we talk about that flag?', 'could we discuss this again?', 'What is a new topic model in machine learning?',
                        'Explain the topic of firewalls', 'please explain TCP', 'let us see an example'):
            with self.subTest(message=message):
                self.assertIsNone(new_topic(message))

    def test_a_question_naming_a_different_tool_still_starts_a_new_lesson(self):
        # Tool-involving cases keep the existing behaviour.
        self.assertEqual(topic_root(['What is nmap?', 'What is wireshark?', 'x.x']), 'What is wireshark?')
        self.assertEqual(topic_root([FIRST, 'what is nmap?']), 'what is nmap?')
        self.assertEqual(topic_root(['What is nmap?', 'how do I fix yara permission denied']), 'how do I fix yara permission denied')

    def test_same_tool_questions_and_flag_drilldowns_keep_the_tool_root(self):
        self.assertEqual(topic_root(['What is nmap?', 'What does nmap -sV do?', 'what does -sU do?', 'how does DNS work?', 'x.x']), 'What is nmap?')

    def test_a_tool_less_side_question_inside_a_tool_lesson_keeps_the_tool_root(self):
        self.assertEqual(topic_root(['What is nmap?', 'what is a port?', 'how does TCP work?', 'x.x']), 'What is nmap?')

    def test_a_greeting_is_not_a_concept(self):
        self.assertEqual(topic_root(['hi', FIRST, 'how does TCP work?', 'x.x']), FIRST)
        self.assertEqual(topic_root(['hi', 'thanks']), 'hi')   # nothing real yet: the first ordinary message is still reported, as before
        self.assertEqual(topic_root(['hi', 'what is nmap?', 'what is TCP?']), 'what is nmap?')

    def test_an_explicit_root_is_never_treated_as_a_weak_opener(self):
        self.assertEqual(topic_root(['new topic: hash functions', 'what is TCP?']), 'hash functions')

    def test_no_root_before_any_ordinary_message(self):
        self.assertEqual(topic_root(['x.x', 'what does that mean?']), '')


class PlainChatMultiTurnTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=str(Path(self.temp.name) / 'x.sqlite3')), self.model))
        self.client.__enter__()
        self.ident = self.client.post('/api/conversations', json={'teaching_level': 'beginner'}).json()['id']
        # Model fallback contract only; unmocked authored routing remains in protected acceptance.
        self.enterContext(patch.object(self.client.app.state.teaching.adaptive_engine, "process_turn", return_value={"handled": False}))

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def send(self, message):
        response = self.client.post('/api/conversations/' + self.ident + '/messages', json={'message': message})
        self.assertEqual(response.status_code, 200)
        return self.model.received[0]['content']

    def target(self, prompt):
        self.assertIn(RETEACH_RULE, prompt)
        return next((x for x in prompt.splitlines() if x.startswith('Original question to reteach')), '')

    def test_side_question_then_xx(self):
        self.send(FIRST)
        self.send('how does TCP work?')
        line = self.target(self.send('x.x'))
        self.assertIn('"What is a firewall?"', line)
        self.assertNotIn('TCP', line)

    def test_several_side_questions_then_each_alias(self):
        self.send(FIRST)
        for side in ('how does TCP work?', 'what is a port?', 'who invented DNS?'):
            self.send(side)
        for alias in ('x.x', 'simplify', 'explain again'):
            with self.subTest(alias=alias):
                line = self.target(self.send(alias))
                self.assertIn('"What is a firewall?"', line)
                self.assertNotIn('DNS', line)

    def test_explicit_new_topic_then_xx_uses_the_new_topic(self):
        self.send(FIRST)
        self.send('how does TCP work?')
        self.send('new topic: explain hashing')
        self.send('what is a port?')
        line = self.target(self.send('x.x'))
        self.assertIn('explain hashing', line)
        self.assertNotIn('firewall', line)

    def test_plain_language_new_topic_then_xx(self):
        self.send(FIRST)
        self.send('how does TCP work?')
        self.send('let us talk about DNS now')
        line = self.target(self.send('x.x'))
        self.assertIn('"DNS"', line)
        self.assertNotIn('firewall', line)

    def test_tool_named_question_preserves_the_existing_new_lesson_behaviour(self):
        self.send('What is nmap?')
        self.send('how does TCP work?')
        self.send('What is wireshark?')
        line = self.target(self.send('x.x'))
        self.assertIn('What is wireshark?', line)
        self.assertNotIn('nmap', line)


class Phase3ReteachPlanTests(unittest.TestCase):
    def test_reteach_plan_returns_to_the_original_concept_after_side_questions(self):
        plan = ad.reteach_plan([FIRST, 'how does TCP work?', 'what is a port?', 'x.x'])
        self.assertEqual((plan['status'], plan['root_question']), ('OK', FIRST))
        self.assertTrue(plan['steps'][0]['text'].endswith(FIRST))
        self.assertFalse(plan['new_topic_requested'])

    def test_reteach_plan_follows_an_explicit_new_topic(self):
        plan = ad.reteach_plan([FIRST, 'how does TCP work?', 'new topic: explain hashing', 'what is a port?', 'x.x'])
        self.assertEqual(plan['root_question'], 'explain hashing')

    def test_reteach_plan_with_a_different_tool_starts_that_lesson(self):
        plan = ad.reteach_plan(['What is nmap?', 'What is wireshark?', 'x.x'])
        self.assertEqual((plan['status'], plan['tool_id']), ('OK', 'wireshark'))


if __name__ == '__main__':
    unittest.main()