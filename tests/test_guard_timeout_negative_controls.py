"""In-memory mutations must be rejected. Never wait using a mutated timeout."""
import ast
import inspect
import unittest
from unittest.mock import patch

from lab_runner import containment_service as guard
from guard_timeout_audit import assert_finite_wait_calls, probe_cleanup_timeout
import test_guard_cleanup_predeployment as regression_tests

INVALID = (None, float('inf'), float('nan'), 0, -0.1, 0.5, True, False,
           '0.4', [], {}, object(), complex(0.4, 0), float('-inf'), 10**1000)

def missing_timeout_cleanup():
    tree = ast.parse(inspect.getsource(guard.cleanup_child))
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'wait':
            node.keywords = [k for k in node.keywords if k.arg != 'timeout']
            count += 1
    if count != 1:
        raise AssertionError('Mutation fixture needs exactly one cleanup wait')
    local = {}
    # New function uses the actual module globals; no file/global definition is replaced.
    exec(compile(ast.fix_missing_locations(tree), '<memory-only-missing-timeout>', 'exec'), guard.__dict__, local)
    return local['cleanup_child']

def primary_regression_result():
    result = unittest.TestResult()
    regression_tests.GuardCleanupPredeploymentTests('test_stalled_child_cleanup_never_uses_unbounded_wait').run(result)
    return result

class GuardTimeoutNegativeControls(unittest.TestCase):
    def test_current_cleanup_value_is_accepted(self):
        self.assertEqual(probe_cleanup_timeout(guard)['timeout_seconds'], 0.4)

    def test_invalid_values_fail_behavioral_verifier(self):
        for index, value in enumerate(INVALID):
            with self.subTest(index=index), patch.object(guard, 'REAP_SECONDS', value):
                with self.assertRaisesRegex(AssertionError, 'timeout'):
                    probe_cleanup_timeout(guard)

    def test_invalid_values_make_primary_regression_fail(self):
        for index, value in enumerate(INVALID):
            with self.subTest(index=index), patch.object(guard, 'REAP_SECONDS', value):
                result = primary_regression_result()
                self.assertFalse(result.wasSuccessful(), 'STOP: invalid timeout mutation survived')
                self.assertEqual(len(result.errors), 0)
                self.assertEqual(len(result.failures), 1)
                self.assertIn('timeout must be finite', result.failures[0][1])

    def test_removed_timeout_fails_verifier_and_primary_regression(self):
        with patch.object(guard, 'cleanup_child', missing_timeout_cleanup()):
            with self.assertRaisesRegex(AssertionError, 'explicit timeout'):
                probe_cleanup_timeout(guard)
            result = primary_regression_result()
        self.assertFalse(result.wasSuccessful(), 'STOP: missing-timeout mutation survived')
        self.assertEqual(len(result.errors), 0)
        self.assertEqual(len(result.failures), 1)
        self.assertIn('explicit timeout', result.failures[0][1])

    def test_independent_upper_bound_does_not_follow_guard_constant(self):
        with patch.object(guard, 'REAP_SECONDS', 60):
            with self.assertRaisesRegex(AssertionError, 'at most 0.4'):
                probe_cleanup_timeout(guard)

    def test_no_wait_or_positional_or_extra_arguments_are_rejected(self):
        for calls in ([], [((0.4,), {})], [((), {})], [((), {'timeout':0.4,'extra':True})]):
            with self.subTest(calls=calls), self.assertRaises(AssertionError):
                assert_finite_wait_calls(calls)

if __name__ == '__main__': unittest.main()
