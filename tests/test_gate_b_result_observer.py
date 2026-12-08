"""Result observation must retain native failures and skip reasons."""
import io,unittest
from tools.gate_b_observe import ObservedResult,describe
class ObserverContract(unittest.TestCase):
 def test_native_failure_and_skip_are_not_converted_to_success(self):
  class Failure(unittest.TestCase):
   def runTest(self):self.fail('synthetic negative control')
  class Skipped(unittest.TestCase):
   def runTest(self):self.skipTest('synthetic unavailable control')
  result=unittest.TextTestRunner(stream=io.StringIO(),resultclass=ObservedResult).run(unittest.TestSuite([Failure(),Skipped()]))
  record=describe(result);self.assertFalse(result.wasSuccessful());self.assertFalse(record['was_successful']);self.assertEqual(record['run'],2);self.assertEqual(len(record['failures']),1);self.assertEqual(len(record['skips']),1);self.assertEqual(record['skips'][0]['reason'],'synthetic unavailable control');self.assertEqual(record['success_ids'],[])

 def test_string_id_attribute_cannot_break_native_success_reporting(self):
  class APIFixture(unittest.TestCase):
   def runTest(self):self.id='synthetic-conversation';self.assertTrue(True)
  case=APIFixture();result=unittest.TextTestRunner(stream=io.StringIO(),resultclass=ObservedResult).run(unittest.TestSuite([case]))
  self.assertTrue(result.wasSuccessful());self.assertEqual(describe(result)['success_ids'],[unittest.TestCase.id(case)])
