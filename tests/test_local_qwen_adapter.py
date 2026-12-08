"""Dependency-free tests for the explicit streaming adapter; no networking."""
import json
import asyncio
import unittest
from threading import Event
from time import monotonic
from unittest.mock import patch

from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher


class StreamDouble:
    last_finish_reason = 'stop'

    def __init__(self, chunks):
        self.chunks = chunks
        self.calls = []

    async def stream(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        for chunk in self.chunks:
            yield chunk


def run_mock_coroutine(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    finally:
        coroutine.close()
    raise AssertionError('Unexpected real asynchronous I/O')


class AdapterTests(unittest.TestCase):
    def setUp(self):
        # Mock coroutines never suspend. Avoid Windows asyncio's internal
        # loopback socketpair as well as any application networking.
        runner = patch('mycyberai.local_qwen_workflow_teacher.asyncio.run', side_effect=run_mock_coroutine)
        runner.start()
        self.addCleanup(runner.stop)

    def answer(self, client):
        return LocalQwenWorkflowTeacher(client=client).answer(
            message='Explain', level='beginner', card={'id': 'strings'}, teaching={'fixed': True})

    def test_requires_explicit_configuration(self):
        with self.assertRaises(ValueError):
            LocalQwenWorkflowTeacher()

    def test_collects_json_and_passes_context_and_schema(self):
        client = StreamDouble(['{"text":', '"Simulated lesson"}'])
        self.assertEqual(self.answer(client).response, {'text': 'Simulated lesson'})
        messages, kwargs = client.calls[0]
        self.assertIn('not executed', messages[0]['content'])
        self.assertIn('strings', messages[0]['content'])
        self.assertEqual(messages[1]['content'], 'Explain')
        self.assertEqual(kwargs['schema']['required'], ['text'])

    def test_running_loop_bridge(self):
        # A caller already marked as running an event loop must not receive
        # asyncio.run's nested-loop error. No sockets or loop I/O are started.
        caller_loop = object()
        asyncio.events._set_running_loop(caller_loop)
        try:
            self.assertIs(asyncio.get_running_loop(), caller_loop)
            self.assertEqual(self.answer(StreamDouble(['{"text":"Simulated"}'])).response, {'text': 'Simulated'})
            self.assertIs(asyncio.get_running_loop(), caller_loop)
        finally:
            asyncio.events._set_running_loop(None)

    def test_bad_or_oversized_stream_raises(self):
        for chunks in (['not json'], [], [None], ['x' * 32001]):
            with self.subTest(chunks_type=type(chunks[0]).__name__ if chunks else 'empty'):
                with self.assertRaises((ValueError, TypeError)):
                    self.answer(StreamDouble(chunks))

    def test_truncated_generation_raises(self):
        client = StreamDouble([json.dumps({'text': 'partial'})])
        client.last_finish_reason = 'length'
        with self.assertRaises(ValueError):
            self.answer(client)

    def test_stream_exception_propagates_for_workflow_fallback(self):
        class Broken(StreamDouble):
            async def stream(self, *args, **kwargs):
                raise RuntimeError('unavailable')
                yield
        with self.assertRaises(RuntimeError):
            self.answer(Broken([]))

    def test_deadline_and_busy_worker_are_bounded(self):
        started, release = Event(), Event()
        class Blocking(StreamDouble):
            async def stream(self, *args, **kwargs):
                started.set()
                release.wait(2)  # deliberately cancellation-uncooperative double
                yield '{"text":"late"}'
        teacher = LocalQwenWorkflowTeacher(client=Blocking([]), deadline=0.04)
        before = monotonic()
        try:
            with self.assertRaises(TimeoutError):
                teacher.answer(message='q', level='beginner', card={}, teaching={})
            self.assertLess(monotonic() - before, 0.8)
            self.assertTrue(started.is_set())
            before = monotonic()
            with self.assertRaises(TimeoutError):
                teacher.answer(message='q', level='beginner', card={}, teaching={})
            self.assertLess(monotonic() - before, 0.2)
        finally:
            release.set()
        self.assertTrue(teacher._busy.acquire(timeout=1))
        teacher._busy.release()

    def test_deadline_configuration(self):
        for deadline in (0, -1, float('inf'), float('nan'), True, 181):
            with self.assertRaises(ValueError):
                LocalQwenWorkflowTeacher(client=StreamDouble([]), deadline=deadline)

    def test_injected_names_never_establish_local_contact(self):
        client = StreamDouble(['{"text":"Simulated"}'])
        client.name = 'local_qwen'
        result = self.answer(client)
        self.assertEqual(result.provenance, 'injected')
        result = LocalQwenWorkflowTeacher(client=client, client_provenance='mock').answer(
            message='q', level='beginner', card={}, teaching={})
        self.assertEqual(result.provenance, 'mock')
        with self.assertRaises(ValueError):
            LocalQwenWorkflowTeacher(client=client, client_provenance='local_qwen')

    def test_unicode_size_limit_is_in_bytes(self):
        with self.assertRaises(ValueError):
            self.answer(StreamDouble(['?' * 11000]))

    def test_serialization_error_releases_worker(self):
        teacher = LocalQwenWorkflowTeacher(client=StreamDouble(['{"text":"ok"}']))
        with self.assertRaises(TypeError):
            teacher.answer(message='q', level='beginner', card={'bad': object()}, teaching={})
        self.assertEqual(teacher.answer(message='q', level='beginner', card={}, teaching={}).response['text'], 'ok')

    def test_deadline_requests_cancellation_without_waiting_for_it(self):
        from unittest.mock import Mock
        release = Event()
        loop, task = Mock(), Mock()
        class Blocking(StreamDouble):
            async def stream(self, *args, **kwargs):
                release.wait(2)
                yield '{"text":"late"}'
        teacher = LocalQwenWorkflowTeacher(client=Blocking([]), deadline=0.04)
        try:
            with patch('asyncio.get_running_loop', return_value=loop), patch('asyncio.current_task', return_value=task):
                with self.assertRaises(TimeoutError):
                    teacher.answer(message='q', level='beginner', card={}, teaching={})
                loop.call_soon_threadsafe.assert_called_once_with(task.cancel)
        finally:
            release.set()
        self.assertTrue(teacher._busy.acquire(timeout=1))
        teacher._busy.release()
