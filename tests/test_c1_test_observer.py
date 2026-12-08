"""Observer self-checks: refused fixture stays ERROR, not PASS/skip or executed."""
import importlib.util
import io
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('c1_observer',ROOT/'docs/c1-post-merge/observe.py')
observer=importlib.util.module_from_spec(spec);spec.loader.exec_module(observer)


class Reporting(unittest.TestCase):
    def test_refusal_is_reported_as_error_and_next_test_runs(self):
        calls=[]
        class Refused(unittest.TestCase):
            def run(self,result=None):raise AssertionError('SYNTHETIC_PIN_REFUSAL')
            def test_body(self):calls.append('MUST_NOT_EXECUTE')
        class Next(unittest.TestCase):
            def test_body(self):calls.append('next')
        suite=unittest.TestSuite([Refused('test_body'),Next('test_body')])
        observer.protect_custom_runs(suite)
        result=unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertEqual(result.testsRun,2);self.assertEqual(len(result.errors),1)
        self.assertIn('SYNTHETIC_PIN_REFUSAL',result.errors[0][1]);self.assertFalse(result.wasSuccessful())
        self.assertEqual(calls,['next'])
    def test_normal_assertions_remain_failures(self):
        class Normal(unittest.TestCase):
            def test_body(self):self.assertEqual(1,2)
        suite=unittest.TestSuite([Normal('test_body')]);observer.protect_custom_runs(suite)
        result=unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertEqual(len(result.failures),1);self.assertEqual(len(result.errors),0)

    def test_suite_refusal_marks_all_unexecuted_children_error_and_continues(self):
        calls=[]
        class Body(unittest.TestCase):
            def test_body(self):calls.append('MUST_NOT_EXECUTE')
        class Gate(unittest.TestSuite):
            def run(self,result,debug=False):raise AssertionError('SYNTHETIC_SUITE_PIN_REFUSAL')
        class Next(unittest.TestCase):
            def test_body(self):calls.append('next')
        suite=unittest.TestSuite([Gate([Body('test_body'),Body('test_body')]),Next('test_body')])
        observer.protect_custom_runs(suite)
        result=unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertEqual(result.testsRun,3);self.assertEqual(len(result.errors),2)
        self.assertEqual(calls,['next']);self.assertFalse(result.wasSuccessful())
        self.assertTrue(result.c1_fixture_refusals[0]['all_child_bodies_unexecuted'])
