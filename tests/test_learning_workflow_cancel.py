"""Offline backend tests for teaching request cancellation (Task B).

Validates:
1. Cancel route: POST /api/learning/workflow/sessions/{id}/teacher/cancel returns 200 and fallback_cancelled.
2. 404 on cancelling an unknown session.
3. LocalQwenWorkflowTeacher.cancel_active() cancels in-flight streaming safely and releases busy lock.
4. Late completion from a cancelled generation does not overwrite subsequent lesson turns.
5. Normal timeout and fallback behaviors remain preserved.
"""
import asyncio
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.learning_workflow import (
    PIN_ORDER,
    _finish_answer,
    ask_teacher,
    cancel_teacher,
    verified_lessons,
)
from mycyberai.level_structure import compliant_answer
from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher


class HangingClient:
    """Mock client that hangs until cancelled."""
    last_finish_reason = 'stop'

    def __init__(self):
        self.started = asyncio.Event()

    async def stream(self, messages, **kwargs):
        self.started.set()
        while True:
            await asyncio.sleep(0.05)
            yield json.dumps({'text': 'hanging...'})


class SlowClient:
    """Mock client that emits tokens with controllable delay."""
    last_finish_reason = 'stop'

    def __init__(self, delay=0.5, hold=False):
        self.delay = delay
        self.hold = hold                   # t82u: hold=True waits for release.set() instead of a real-time delay (no race with a slow cancel)
        self.release = threading.Event()
        self.started = threading.Event()   # t82u: set when the model call is really in flight
        self.finished = threading.Event()  # set when the call ended (late reply produced, or cancelled/closed)

    async def stream(self, messages, **kwargs):
        self.started.set()
        try:
            if self.hold:
                while not self.release.is_set():
                    await asyncio.sleep(0.005)
            else:
                await asyncio.sleep(self.delay)
            yield json.dumps({'text': 'Delayed answer that should not overwrite a cancelled session.'})
        finally:
            self.finished.set()


def _settings(path):
    return Settings(
        database=path,
        research_online=False,
        research_scheduler_enabled=False,
        kali_ssh_enabled=False,
        lab_enabled=False,
        live_teacher_enabled=False,
    )


class CancelBackendTests(unittest.TestCase):
    def setUp(self):
        self.guard = patch('mycyberai.ollama.httpx.AsyncClient', side_effect=AssertionError('network forbidden'))
        self.guard.start()
        self.addCleanup(self.guard.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'cancel_test.sqlite3')
        self.lessons = verified_lessons()

    def tearDown(self):
        self.temp.cleanup()

    def test_cancel_route_returns_fallback_cancelled(self):
        with TestClient(create_app(_settings(self.path))) as client:
            session = client.post('/api/learning/workflow/sessions', json={'tool_id': 'strings'}).json()
            session_id = session['id']
            url = f'/api/learning/workflow/sessions/{session_id}/teacher/cancel'
            resp = client.post(url)
            self.assertEqual(resp.status_code, 200)
            data = resp.json()
            self.assertEqual(data['teacher_status'], 'fallback_cancelled')
            self.assertTrue(data['cancelled'])
            self.assertEqual(data['teacher'], 'stub')
            self.assertEqual(data['label'], 'SIMULATED')
            self.assertEqual(data['q1'], 'BLOCKED')
            self.assertFalse(data['execution_enabled'])
            self.assertFalse(data['ran'])

    def test_cancel_unknown_session_returns_404(self):
        with TestClient(create_app(_settings(self.path))) as client:
            resp = client.post('/api/learning/workflow/sessions/nonexistent-session-id/teacher/cancel')
            self.assertEqual(resp.status_code, 404)

    def test_teacher_cancel_active_releases_lock_and_returns_fallback_cancelled(self):
        client = HangingClient()
        teacher = LocalQwenWorkflowTeacher(client=client, client_provenance='mock', deadline=10.0)

        # Trigger answer in a thread and cancel it via cancel_active()
        lesson = self.lessons['strings']
        result_container = []

        def run_answer():
            res = _finish_answer(teacher, 'Explain', 'beginner', lesson['card'], lesson['teaching'])
            result_container.append(res)

        import threading
        thread = threading.Thread(target=run_answer)
        thread.start()

        # Cancel only once the model call is really in flight (no fixed sleep)
        deadline = time.monotonic() + 30
        while not client.started.is_set() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(client.started.is_set(), 'the worker never reached the model call')
        teacher.cancel_active()
        thread.join(timeout=3.0)
        self.assertFalse(thread.is_alive(), "Worker thread should terminate on cancel")
        self.assertEqual(len(result_container), 1)
        res = result_container[0]
        self.assertEqual(res['teacher_status'], 'fallback_cancelled')
        self.assertEqual(res['teacher'], 'stub')

        # Verify busy lock was released and teacher can accept new requests
        compliant = json.dumps({'text': compliant_answer('beginner', lesson['card'], lesson['teaching'])})

        class QuickClient:
            last_finish_reason = 'stop'
            async def stream(self, messages, **kwargs):
                yield compliant

        quick_teacher = LocalQwenWorkflowTeacher(client=QuickClient(), client_provenance='mock')
        res2 = _finish_answer(quick_teacher, 'Explain', 'beginner', lesson['card'], lesson['teaching'])
        self.assertEqual(res2['teacher_status'], 'answered')

    def test_late_reply_cannot_overwrite_cancelled_session(self):
        # A slow client whose response arrives after cancellation
        slow = SlowClient(delay=0.3)
        teacher = LocalQwenWorkflowTeacher(client=slow, client_provenance='mock', deadline=5.0)

        with TestClient(create_app(_settings(self.path), workflow_teacher=teacher)) as test_client:
            session = test_client.post('/api/learning/workflow/sessions', json={'tool_id': 'nmap'}).json()
            session_id = session['id']

            # Cancel the session before or during slow processing
            cancel_res = test_client.post(f'/api/learning/workflow/sessions/{session_id}/teacher/cancel').json()
            self.assertEqual(cancel_res['teacher_status'], 'fallback_cancelled')

            # Verify session history reflects the cancelled state and no model turns overwrite it
            session_view = test_client.get(f'/api/learning/workflow/sessions/{session_id}').json()
            teacher_turns = [t for t in session_view['turns'] if t['role'] == 'teacher']
            self.assertTrue(len(teacher_turns) >= 1)
            # None of the turns should contain the late text
            for turn in teacher_turns:
                self.assertNotIn('Delayed answer that should not overwrite', turn['content'])

    def test_cancel_during_a_real_request_wins_and_the_late_reply_is_not_saved(self):
        # A genuinely in-flight ask: the slow model would answer after the cancel. The ask must come back
        # as fallback_cancelled and the late model text must never reach the saved history.
        import threading
        slow = SlowClient(hold=True)
        teacher = LocalQwenWorkflowTeacher(client=slow, client_provenance='mock', deadline=120.0)  # only an upper bound; the reply is released by the test
        with TestClient(create_app(_settings(self.path), workflow_teacher=teacher)) as client:
            session_id = client.post('/api/learning/workflow/sessions', json={'tool_id': 'strings'}).json()['id']
            box = {}

            def ask():
                box['response'] = client.post(
                    f'/api/learning/workflow/sessions/{session_id}/teacher', json={'message': 'Explain this tool'})

            thread = threading.Thread(target=ask)
            thread.start()
            self.assertTrue(slow.started.wait(30), 'the model call never started')
            cancel = client.post(f'/api/learning/workflow/sessions/{session_id}/teacher/cancel')
            self.assertEqual(cancel.status_code, 200)
            thread.join(timeout=60.0)
            self.assertFalse(thread.is_alive())
            asked = box['response'].json()
            self.assertEqual(asked['teacher_status'], 'fallback_cancelled')
            self.assertEqual(asked['teacher'], 'stub')
            slow.release.set()  # now the model is allowed to answer: the late reply, if the call is still alive, is produced here
            self.assertTrue(slow.finished.wait(30), 'the slow model call neither replied nor was closed')  # its late reply has had its chance
            history = json.dumps(client.get(f'/api/learning/workflow/sessions/{session_id}').json())
            self.assertNotIn('Delayed answer that should not overwrite', history)
            # The teacher is free again afterwards.
            again = client.post(f'/api/learning/workflow/sessions/{session_id}/teacher', json={'message': 'Explain this tool'})
            self.assertIn(again.status_code, (200, 504))

    def test_timeout_behavior_and_fallbacks_preserved(self):
        # Teacher with a tiny deadline triggers fallback_timeout
        client = HangingClient()
        teacher = LocalQwenWorkflowTeacher(client=client, client_provenance='mock', deadline=0.05)
        lesson = self.lessons['strings']
        res = _finish_answer(teacher, 'Explain', 'beginner', lesson['card'], lesson['teaching'])
        self.assertEqual(res['teacher_status'], 'fallback_timeout')
        self.assertEqual(res['teacher'], 'stub')


if __name__ == '__main__':
    unittest.main()
