"""Milestone B cross-cutting tests on the Windows plain chat: intent + follow-up + x.x + glossary + screens.

The model is FakeModel or an httpx.MockTransport double; no socket is opened and nothing reaches port 11434."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from mycyberai.answer_screen import screen
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import RETEACH_RULE
from mycyberai.ollama import Ollama
from test_app import FakeModel

JPEG = 'How is firmware created and inserted into a JPEG image?'


class ChatBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=str(Path(self.temp.name) / 'b.sqlite3')), self.model))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def create(self, **values):
        return self.client.post('/api/conversations', json=values).json()['id']

    def send(self, ident, message):
        response = self.client.post('/api/conversations/' + ident + '/messages', json={'message': message})
        self.assertEqual(response.status_code, 200)
        return self.model.received[0]['content']


class IntentRoutingTests(ChatBase):
    def test_conceptual_jpeg_question_gets_conceptual_guidance_and_beginner_glossary(self):
        prompt = self.send(self.create(teaching_level='beginner'), JPEG)
        self.assertIn('Intent: conceptual question', prompt)
        self.assertIn('Firmware is the small program stored inside a device', prompt)
        self.assertIn('A JPEG is a compressed image file format.', prompt)
        self.assertNotIn(RETEACH_RULE, prompt)

    def test_glossary_only_for_beginners(self):
        prompt = self.send(self.create(teaching_level='advanced'), JPEG)
        self.assertIn('Intent: conceptual question', prompt)
        self.assertNotIn('Beginner glossary', prompt)

    def test_troubleshooting_demo_and_practical_guidance_reach_the_prompt(self):
        ident = self.create()
        self.assertIn('exact error text', self.send(ident, 'how do I fix nmap permission denied'))
        self.assertIn('SIMULATED OUTPUT - not executed', self.send(self.create(), 'Walk through a simulated strings run for a sample'))
        self.assertIn('ONE safe, text-only exercise', self.send(ident, 'give me a practice exercise on yara'))

    def test_unclear_message_asks_for_clarification(self):
        self.assertIn('Ask ONE short clarifying question', self.send(self.create(), 'nmap'))

    def test_serious_and_research_modes_get_no_teacher_guidance(self):
        for mode in ('serious', 'research'):
            with self.subTest(mode=mode):
                ident = self.create(mode=mode)
                self.assertNotIn('Turn guidance (Milestone B)', self.send(ident, 'how do I fix nmap permission denied'))


class FollowupAndResetTests(ChatBase):
    def test_followup_refers_to_previous_lesson(self):
        ident = self.create()
        self.send(ident, 'Explain nmap -sV')
        prompt = self.send(ident, 'what does that flag do?')
        self.assertIn('This is a follow-up', prompt)
        self.assertIn('"Explain nmap -sV"', prompt)
        prompt = self.send(ident, 'give another example')
        self.assertIn('"what does that flag do?"', prompt)  # latest ordinary user turn is the reference

    def test_first_message_followup_asks_which_topic(self):
        self.assertIn('there is no earlier question', self.send(self.create(), 'what does that flag do?'))

    def test_followup_then_xx_reteaches_the_original_concept_with_glossary(self):  # was a documented limitation before t75u
        ident = self.create(teaching_level='intermediate')
        self.send(ident, 'Explain a firewall')
        self.send(ident, 'give another example')
        prompt = self.send(ident, 'x.x')
        self.assertIn(RETEACH_RULE, prompt)
        # t75u item 1: x.x returns to the ORIGINAL concept; it used to quote the last ordinary question ("give another example").
        self.assertIn('"Explain a firewall"', prompt)
        self.assertNotIn('"give another example"', prompt)
        self.assertNotIn('Intent:', prompt)

    def test_xx_after_conceptual_question_is_unchanged_and_adds_glossary_for_beginners(self):
        ident = self.create(teaching_level='beginner')
        self.send(ident, JPEG)
        prompt = self.send(ident, 'x.x')
        self.assertIn(RETEACH_RULE, prompt)
        self.assertIn('"' + JPEG + '"', prompt)
        self.assertIn('Beginner glossary', prompt)
        self.assertNotIn('Intent:', prompt)

    def test_demo_requests_stay_on_the_existing_simulated_router_and_never_reach_the_model(self):
        ident = self.create()
        self.model.received = None
        response = self.client.post('/api/conversations/' + ident + '/messages', json={'message': 'Demonstrate strings'})
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.model.received)
        self.assertIn('no action has run', response.text)

    def test_other_teacher_commands_get_no_intent_guidance(self):
        ident = self.create()
        self.send(ident, 'Explain a firewall')
        for command in ('show example', 'practice'):
            self.assertNotIn('Intent:', self.send(ident, command))


class MockedOllamaTests(unittest.TestCase):
    def test_guidance_reaches_ollama_request_and_fabricated_reply_is_flagged_by_the_screen(self):
        bodies, real_client = [], httpx.AsyncClient
        reply = 'Here is the output:\nPORT   STATE SERVICE\n22/tcp open  ssh\n'

        def respond(request):
            if request.url.path == '/api/tags':
                return httpx.Response(200, json={'models': [{'name': Settings().model}]})
            self.assertEqual(request.url.path, '/api/chat')
            bodies.append(json.loads(request.content))
            return httpx.Response(200, text=json.dumps({'message': {'content': reply}, 'done': True}) + '\n')

        with tempfile.TemporaryDirectory() as temp:
            settings = Settings(database=str(Path(temp) / 'o.sqlite3'))
            with patch('mycyberai.ollama.httpx.AsyncClient', side_effect=lambda **kw: real_client(transport=httpx.MockTransport(respond), **kw)):
                with TestClient(create_app(settings, Ollama(settings))) as client:
                    ident = client.post('/api/conversations', json={}).json()['id']
                    response = client.post('/api/conversations/' + ident + '/messages', json={'message': 'how do I fix nmap permission denied'})
                    self.assertEqual(response.status_code, 200)
        self.assertTrue(bodies)
        system = '\n'.join(m['content'] for m in bodies[-1]['messages'] if m['role'] == 'system')
        self.assertIn('Intent: troubleshooting', system)
        result = screen(reply, 'how do I fix nmap permission denied')
        self.assertFalse(result['ok'])
        self.assertIn('fabricated_tool_output', result['flags'])


if __name__ == '__main__':
    unittest.main()