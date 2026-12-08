"""Offline actual-document regressions; no installed/native execution."""
import json
from pathlib import Path
import unittest
from mycyberai.tutor.protocol import decode,LIMITS
from mycyberai.tutor.q1_documents import decode_document,MAX_DOCUMENT_BYTES
from mycyberai.tutor.q1_io import validate_manifest

class Tests(unittest.TestCase):
    @unittest.skipUnless(Path('artifacts/tutor-host-custody-provisioning/install-failure-58118120074843d09eb99fbbc29f5a23/revised-package/Q1_CHANGE_MANIFEST.json').is_file(),
                         'Historical Q1 manifest excluded from checkout')
    def test_actual_pinned_manifest_reproduces_wire_bound_and_local_fix(self):
        p=Path('artifacts/tutor-host-custody-provisioning/install-failure-58118120074843d09eb99fbbc29f5a23/revised-package/Q1_CHANGE_MANIFEST.json')
        raw=p.read_bytes()
        self.assertGreater(len(raw),LIMITS['frame_bytes'])
        with self.assertRaisesRegex(ValueError,'Frame bound'):decode(raw)
        self.assertEqual(validate_manifest(decode_document(raw))['operator_sid'].split('-')[-1],'1001')
    def test_wire_bound_remains_32768(self):
        self.assertEqual(LIMITS['frame_bytes'],32768)
        with self.assertRaises(ValueError):decode(b' '*32769)
    def test_document_bound_and_per_record_bound(self):
        with self.assertRaises(ValueError):decode_document(b' '*(MAX_DOCUMENT_BYTES+1))
        with self.assertRaises(ValueError):decode_document(b'{"long":"value"}',limit=4)
        for limit in (True,0,MAX_DOCUMENT_BYTES+1):
            with self.assertRaises(ValueError):decode_document(b'{}',limit)
    def test_strict_json_semantics_preserved(self):
        for raw in (b'{"a":1,"a":2}',b'{"x":NaN}',b'{"x":Infinity}',b'{"x":1e999}',b'\xff',b'',b'{'):
            with self.subTest(raw=raw),self.assertRaises((ValueError,UnicodeError)):decode_document(raw)
    @unittest.skipUnless(Path('artifacts/tutor-host-custody-provisioning/install-failure-58118120074843d09eb99fbbc29f5a23/revised-package/Q1_CHANGE_MANIFEST.json').is_file(),
                         'Historical Q1 manifest excluded from checkout')
    def test_decoding_does_not_admit_changed_identity(self):
        p=Path('artifacts/tutor-host-custody-provisioning/install-failure-58118120074843d09eb99fbbc29f5a23/revised-package/Q1_CHANGE_MANIFEST.json')
        value=json.loads(p.read_text());value['operator_sid']=value['operator_sid'][:-4]+'1004'
        with self.assertRaises(PermissionError):validate_manifest(decode_document(json.dumps(value).encode()))
