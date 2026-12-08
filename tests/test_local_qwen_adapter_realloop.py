"""Real-event-loop checks for the opt-in local Qwen workflow teacher.

The other adapter tests replace asyncio.run with a stub. These tests use a real event loop,
a real worker thread, and fake in-process model clients. Nothing opens a network connection:
DNS lookups and outbound connections are patched to fail, Ollama is never imported or
contacted, and every answer is simulated lesson text.
"""
import asyncio
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher

GOOD = '{"text": "Simulated lesson text. Nothing ran."}'


class FakeModel:
    async def status(self):
        return True

    async def stream(self, messages):
        yield 'unused'


class ScriptedClient:
    """In-process stand-in for the Ollama client. `script` is an async generator function."""
    last_finish_reason = 'stop'

    def __init__(self, script):
        self.script = script

    def stream(self, messages, schema=None, explanation_depth='deep'):
        return self.script()


def chunks(*parts):
    async def script():
        for part in parts:
            yield part
    return script


def raises(error):
    async def script():
        raise error
        yield  # pragma: no cover
    return script


class RealLoopTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.settings = Settings(
            database=str(Path(self.temp.name) / 'w.sqlite3'), research_online=False,
            research_scheduler_enabled=False, kali_ssh_enabled=False, lab_enabled=False,
            live_teacher_enabled=False)

    def ask(self, teacher, message='Explain what this tool is for'):
        client = TestClient(create_app(self.settings, FakeModel(), workflow_teacher=teacher))
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        session = client.post('/api/learning/workflow/sessions', json={'tool_id': 'strings'}).json()
        response = client.post('/api/learning/workflow/sessions/' + session['id'] + '/teacher', json={'message': message})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def adapter(self, script, **kwargs):
        return LocalQwenWorkflowTeacher(client=ScriptedClient(script), **kwargs)

    def assert_safe_fallback(self, body, status):
        self.assertEqual(body['teacher'], 'stub')
        self.assertEqual(body['teacher_status'], status)
        self.assertEqual(body['label'], 'SIMULATED')
        self.assertFalse(body['ran'])
        self.assertFalse(body['execution_enabled'])
        self.assertFalse(body['kali_contacted'])
        self.assertEqual(body['q1'], 'BLOCKED')
        self.assertIn('The tool was not started', body['text'])
        self.assertNotIn('fallback_reason', body)

    def test_success_uses_a_real_event_loop(self):
        result = self.adapter(chunks(GOOD)).answer(message='x', level='beginner', card={'id': 'strings'}, teaching={})
        self.assertEqual(result.response, {'text': 'Simulated lesson text. Nothing ran.'})
        body = self.ask(self.adapter(chunks(GOOD)))
        self.assertEqual(body['teacher_status'], 'answered')
        self.assertEqual(body['text'], 'Simulated lesson text. Nothing ran.')
        self.assertFalse(body['ran'])
        self.assertFalse(body['execution_enabled'])
        self.assertEqual(body['label'], 'SIMULATED')

    def test_connection_error_falls_back_without_leaking_details(self):
        error = httpx.ConnectError('refused http://127.0.0.1:11434/api/chat password=hunter2')
        body = self.ask(self.adapter(raises(error)))
        self.assert_safe_fallback(body, 'fallback_error')
        dumped = json.dumps(body)
        for secret in ('refused', '11434', 'hunter2', 'ConnectError', 'httpx', 'http://'):
            self.assertNotIn(secret, dumped)

    def test_cancelled_model_call_falls_back(self):
        adapter = self.adapter(raises(asyncio.CancelledError()))
        with self.assertRaises(RuntimeError):
            adapter.answer(message='x', level='beginner', card={'id': 'strings'}, teaching={})
        self.assert_safe_fallback(self.ask(self.adapter(raises(asyncio.CancelledError()))), 'fallback_error')

    def test_a_teacher_that_raises_cancelled_error_cannot_crash_the_lesson(self):
        class Cancelling:
            def answer(self, **kwargs):
                raise asyncio.CancelledError()
        # A cancelled call is its own fallback label since the cancel button (it was fallback_error before).
        self.assert_safe_fallback(self.ask(Cancelling()), 'fallback_cancelled')

    def test_malformed_empty_and_unsafe_output_falls_back(self):
        cases = (
            (chunks('not json'), 'fallback_invalid'),  # a reply that is not JSON is invalid, not a transport error
            (chunks('{"text": ""}'), 'fallback_invalid'),
            (chunks('{}'), 'fallback_invalid'),
            (chunks('{"text": 5}'), 'fallback_invalid'),
            (chunks('[1, 2]'), 'fallback_invalid'),
            (chunks('{"text": "ok", "executed": true}'), 'fallback_invalid'),
            (chunks('{"text": "ok", "q1": "APPROVED"}'), 'fallback_invalid'),
            (chunks('{"text": "Live Kali output: scan completed."}'), 'fallback_invalid'),
            (chunks('x' * 40000), 'fallback_error'),
            (chunks(b'bytes'), 'fallback_error'),
        )
        for script, status in cases:
            with self.subTest(status=status):
                self.assert_safe_fallback(self.ask(self.adapter(script)), status)

    def test_deadline_cancels_the_in_flight_call_and_frees_the_adapter(self):
        reached = threading.Event()
        cancelled = threading.Event()
        calls = []

        async def script():
            calls.append(1)
            if len(calls) == 1:
                reached.set()
                try:
                    await asyncio.sleep(30)
                except asyncio.CancelledError:
                    cancelled.set()
                    raise
            yield GOOD

        adapter = self.adapter(script, deadline=0.3)
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            adapter.answer(message='x', level='beginner', card={'id': 'strings'}, teaching={})
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(reached.is_set())
        self.assertTrue(cancelled.wait(30), 'the deadline must cancel the in-flight model call, not only stop waiting')
        for _ in range(50):
            try:
                result = adapter.answer(message='x', level='beginner', card={'id': 'strings'}, teaching={})
                break
            except TimeoutError as error:
                if 'still active' not in str(error):
                    raise
                time.sleep(0.1)
        else:
            self.fail('adapter stayed busy after cancellation')
        self.assertEqual(result.response['text'], 'Simulated lesson text. Nothing ran.')

    def test_deadline_reaches_the_stub_through_the_api(self):
        async def slow():
            await asyncio.sleep(30)
            yield GOOD
        body = self.ask(self.adapter(slow, deadline=0.3))
        self.assert_safe_fallback(body, 'fallback_timeout')

    def test_restart_aliases_never_call_the_model(self):
        calls = []

        async def script():
            calls.append(1)
            yield GOOD
        adapter = self.adapter(script)
        for alias in ('x.x', 'simplify', 'explain again'):
            body = self.ask(adapter, alias)
            self.assertTrue(body['restart'])
            self.assertEqual(body['teacher'], 'stub')
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
