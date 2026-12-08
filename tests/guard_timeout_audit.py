"""Offline behavioral timeout audit. All observations/assertions occur after guard code.

No real child, wait, signals, credential access or Linux privileges are involved.
The limit is independent of the implementation constant being checked.
"""
import math
import subprocess
from contextlib import ExitStack
from unittest.mock import Mock, patch

MAX_REAP_SECONDS = 0.4

def assert_finite_wait_calls(calls):
    if len(calls) != 1:
        raise AssertionError('Expected exactly one bounded cleanup wait')
    args, kwargs = calls[0]
    if args or set(kwargs) != {'timeout'}:
        raise AssertionError('Cleanup wait must provide an explicit timeout')
    value = kwargs['timeout']
    if type(value) not in (int, float) or not 0 < value <= MAX_REAP_SECONDS or not math.isfinite(value):
        raise AssertionError('Cleanup timeout must be finite, positive and at most 0.4 seconds')
    return value

def probe_cleanup_timeout(guard):
    """Exercise the actual cleanup call site using a recording, nonblocking fake wait."""
    calls = []
    def wait(*args, **kwargs):
        # No assertions here: guard catches Exception. Never actually wait.
        calls.append((args, dict(kwargs)))
        raise subprocess.TimeoutExpired('offline-stalled-child', kwargs.get('timeout'))
    child = Mock(pid=424242, returncode=None)
    child.wait.side_effect = wait
    rejected = False
    with ExitStack() as stack:
        stack.enter_context(patch.object(guard, 'observe_child', return_value=None))
        stack.enter_context(patch.object(guard.os, 'killpg', create=True))
        stack.enter_context(patch.object(guard.signal, 'SIGKILL', 9, create=True))
        stack.enter_context(patch.object(guard, 'group_exists', return_value=False))
        stack.enter_context(patch.object(guard.time, 'sleep'))
        try:
            guard.cleanup_child(child)
        except guard.CleanupUnconfirmed:
            rejected = True
    # Everything below is OUTSIDE the guard and its exception handlers.
    value = assert_finite_wait_calls(calls)
    if not rejected:
        raise AssertionError('Stalled-child reaping failure did not fail closed')
    child.stdout.close.assert_called_once()
    child.stderr.close.assert_called_once()
    return {'timeout_seconds': value, 'maximum_seconds': MAX_REAP_SECONDS,
            'wait_calls': len(calls), 'assertions_outside_guard': True,
            'real_process_or_signals': False}
