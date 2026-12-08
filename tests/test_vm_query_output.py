import json
import unittest
from mycyberai.tutor.vm_query_output import parse_command_line_output as parse

class QueryOutput(unittest.TestCase):
    def test_empty_and_whitespace_are_explicit(self):
        for b in (b'',b'\r\n',b'  '):
            self.assertEqual(parse(b,b'',0)[1]['status'],'EMPTY_OUTPUT')
    def test_null_objects_and_multiple_records_not_accepted(self):
        for b in (b'null',b'""',b'{}',b'[]',b'"one"\n"two"',b'"a\\u0000b"'):
            self.assertIsNone(parse(b,b'',0)[0])
    def test_encoding_and_errors_fail_closed(self):
        for b in (b'error',b'\xff', '"command"'.encode('utf-16')):
            self.assertIsNone(parse(b,b'',0)[0])
        self.assertIsNone(parse(b'"command"',b'warning',0)[0])
        self.assertIsNone(parse(b'"command"',b'',5)[0])
    def test_valid_json_does_not_claim_binding(self):
        value,facts=parse(json.dumps('exact command').encode(),b'',0)
        self.assertEqual(value,'exact command')
        self.assertEqual(facts['status'],'PARSED_NOT_IDENTITY_ACCEPTANCE')
