"""Synthetic adversarial provenance and storage tests; no tool/network execution."""
import copy
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.tools_hub.models import ToolsHubAuditRecord,EpistemicStatus
from mycyberai.tools_hub.demonstration import DemonstrationEngine
from mycyberai.tools_hub.adapter import attach_tools_hub_to_app
from mycyberai.tools_hub.audit_store import AuditStore,MAX_LOG

class Integrity(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'audit.jsonl';self.engine=DemonstrationEngine(str(self.path))
    def record(self,**changes):
        value=dict(audit_id='fixture-id',timestamp='2026-11-15T00:00:00+00:00',tool_id='ghidra',action='simulation',epistemic_status='SIMULATED_EXAMPLE',command='NEVER EXECUTED',operator='Max',notes='synthetic')
        value.update(changes);return value
    def seed(self,values):self.path.write_text(''.join(json.dumps(v)+'\n' for v in values),encoding='utf-8')
    def assert_unverified(self,record):
        self.assertNotEqual(record.epistemic_status,EpistemicStatus.EXPERIMENTALLY_VERIFIED)
        self.assertEqual(record.verification_state,'UNVERIFIED');self.assertFalse(record.reviewer_authenticated)
        self.assertTrue(record.verification_reason)
    def test_forged_experimental_status(self):
        self.seed([self.record(epistemic_status='EXPERIMENTALLY_VERIFIED')]);before=self.path.read_bytes()
        row=self.engine.list_audit_history()[0];self.assert_unverified(row)
        self.assertEqual(row.claimed_epistemic_status,'EXPERIMENTALLY_VERIFIED');self.assertEqual(self.path.read_bytes(),before)
    def test_spoofed_reviewer_and_trust_fields(self):
        self.seed([self.record(epistemic_status='EXPERIMENTALLY_VERIFIED',reviewer_authenticated=True,verification_state='VERIFIED',provenance='SIGNED_BY_MAX',verification_reason='Approved')])
        row=self.engine.list_audit_history()[0];self.assert_unverified(row);self.assertEqual(row.operator,'Max')
        self.assertEqual(row.provenance,'UNTRUSTED_LOCAL_AUDIT_FILE')
    def test_missing_execution_evidence(self):
        self.seed([self.record(epistemic_status='OBSERVED')]);self.assert_unverified(self.engine.list_audit_history()[0])
    def test_tampered_evidence_never_upgrades(self):
        for evidence in [None,{},dict(digest='0'*64,authenticated=True),dict(signature='invented',command='different'),dict(artifact='http://example.invalid/not-retrieved')]:
            self.seed([self.record(epistemic_status='EXPERIMENTALLY_VERIFIED',evidence=evidence)])
            self.assert_unverified(self.engine.list_audit_history()[0])
    def test_evidence_wrong_experiment(self):
        self.seed([self.record(epistemic_status='EXPERIMENTALLY_VERIFIED',evidence=dict(experiment_id='different',tool='capa',result_hash='1'*64))])
        self.assert_unverified(self.engine.list_audit_history()[0])
    def test_replayed_evidence_and_identifier(self):
        self.seed([self.record(),self.record(epistemic_status='EXPERIMENTALLY_VERIFIED')])
        rows=self.engine.list_audit_history();self.assertEqual(len(rows),2)
        for row in rows:self.assert_unverified(row);self.assertIn('replayed',row.verification_reason)
    def test_malformed_records_preserved_and_visible(self):
        for raw in [b'{broken\n',b'null\n',b'[]\n',b'{}\n',b'\xff\n',b'{"audit_id":"a","audit_id":"b"}\n']:
            self.path.write_bytes(raw);rows=self.engine.list_audit_history('ghidra')
            self.assertEqual(len(rows),1);self.assertEqual(rows[0].action,'INVALID_LOCAL_RECORD')
            self.assert_unverified(rows[0]);self.assertEqual(self.path.read_bytes(),raw)
    def test_conflicting_states_preserved_unverified(self):
        self.seed([self.record(epistemic_status='TEACHING_TEXT_ONLY'),self.record(audit_id='other',epistemic_status='EXPERIMENTALLY_VERIFIED')])
        rows=self.engine.list_audit_history();self.assertEqual(len(rows),2)
        self.assertEqual(rows[0].epistemic_status,EpistemicStatus.TEACHING_TEXT_ONLY)
        for row in rows:self.assert_unverified(row)
    def test_unauthorized_transitions_rejected_before_io(self):
        self.engine.execute_demonstration('ghidra','Ghidra');before=self.path.read_bytes()
        for change in [dict(epistemic_status='EXPERIMENTALLY_VERIFIED'),dict(epistemic_status='OBSERVED'),dict(reviewer_authenticated=True),dict(verification_state='VERIFIED')]:
            with self.assertRaises(PermissionError):self.engine.record_audit(ToolsHubAuditRecord(**self.record(**change)))
            self.assertEqual(self.path.read_bytes(),before)
    def test_historical_compatibility_and_restart(self):
        self.seed([self.record()]);before=self.path.read_bytes()
        row=DemonstrationEngine(str(self.path)).list_audit_history()[0]
        self.assertEqual(row.audit_id,'fixture-id');self.assertEqual(row.epistemic_status,EpistemicStatus.SIMULATED_EXAMPLE)
        self.assertEqual(row.command,'NEVER EXECUTED');self.assert_unverified(row);self.assertEqual(self.path.read_bytes(),before)
    def test_legitimate_append_restart(self):
        result=self.engine.execute_demonstration('ghidra','Ghidra')
        row=DemonstrationEngine(str(self.path)).list_audit_history()[0]
        self.assertEqual(row.audit_id,result.audit_id);self.assert_unverified(row)
    def test_duplicate_write_rejected(self):
        record=ToolsHubAuditRecord(**self.record());self.engine.record_audit(record);before=self.path.read_bytes()
        with self.assertRaises(PermissionError):self.engine.record_audit(record)
        self.assertEqual(self.path.read_bytes(),before)
    def test_traversal_and_no_request_selected_paths(self):
        with self.assertRaises(ValueError):AuditStore(str(self.path.parent/'..'/'escaped.jsonl'))
        app=FastAPI();attach_tools_hub_to_app(app,audit_file=str(self.path))
        with TestClient(app) as client:
            response=client.post('/api/tools-hub/demonstrations',json=dict(tool_id='ghidra',audit_file='../escape'))
        self.assertEqual(response.status_code,422);self.assertFalse(self.path.exists())
    def test_reparse_check_fails_closed_unit_double(self):
        from mycyberai.release_engineering.rollback import RollbackManager
        with patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFREG,st_file_attributes=0x400)):
            with self.assertRaises(PermissionError):RollbackManager._no_links(self.path)
    def test_hardlink_not_read_or_modified(self):
        self.seed([self.record()]);other=Path(self.temp.name)/'linked.jsonl';os.link(self.path,other);before=self.path.read_bytes()
        with self.assertRaises(PermissionError):self.engine.list_audit_history()
        with self.assertRaises(PermissionError):self.engine.execute_demonstration('ghidra','Ghidra')
        self.assertEqual(other.read_bytes(),before)
    def test_interrupted_history_not_overwritten(self):
        self.engine.execute_demonstration('ghidra','Ghidra')
        with self.path.open('ab') as f:f.write(b'{interrupted')
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):self.engine.execute_demonstration('ghidra','Ghidra')
        self.assertEqual(self.path.read_bytes(),before)
        self.assertTrue(any(r.action=='INVALID_LOCAL_RECORD' for r in self.engine.list_audit_history()))
    def test_audit_write_failure_is_not_completion(self):
        with patch('mycyberai.tools_hub.audit_store.os.fsync',side_effect=OSError('synthetic disk fault')):
            with self.assertRaises(OSError):self.engine.execute_demonstration('ghidra','Ghidra')
        # Even bytes written before a durability error never become verified.
        for row in self.engine.list_audit_history():self.assert_unverified(row)
    def test_concurrent_threads(self):
        with ThreadPoolExecutor(4) as pool:results=list(pool.map(lambda _:self.engine.execute_demonstration('capa','capa'),range(12)))
        rows=self.engine.list_audit_history();self.assertEqual(len(rows),12)
        self.assertEqual({r.audit_id for r in rows},{r.audit_id for r in results})
    def test_concurrent_instances_fail_closed_on_contention(self):
        engines=[self.engine,DemonstrationEngine(str(self.path))]
        def run(i):
            try:return engines[i%2].execute_demonstration('capa','capa').audit_id
            except OSError:return None
        with ThreadPoolExecutor(4) as pool:results=list(pool.map(run,range(12)))
        rows=self.engine.list_audit_history();self.assertEqual({r.audit_id for r in rows},{r for r in results if r})
        self.assertTrue(rows)
    def test_posix_pinned_root_identity_unit_double(self):
        # Exercise the identity mismatch branch; not a real Linux race experiment.
        with patch('mycyberai.tools_hub.audit_store.os.name','posix'),patch('mycyberai.tools_hub.audit_store.os.open',return_value=20),patch('mycyberai.tools_hub.audit_store.os.close'),patch('mycyberai.tools_hub.audit_store.os.fstat',return_value=SimpleNamespace(st_dev=-1,st_ino=-1)),patch('mycyberai.tools_hub.audit_store.os.O_DIRECTORY',0x10000,create=True),patch('mycyberai.tools_hub.audit_store.os.O_NOFOLLOW',0x20000,create=True):
            with self.assertRaisesRegex(PermissionError,'Pinned audit directory identity mismatch'):
                with self.engine.store.opened():self.fail('Must not expose a file from a different root')

    def test_many_tiny_malformed_records_are_bounded(self):
        raw=b'{}\n'*10001;self.path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'line budget exceeded'):self.engine.list_audit_history()
        self.assertEqual(self.path.read_bytes(),raw)

    def test_history_limit_and_budget(self):
        for limit in [0,-1,201,True]:
            with self.assertRaises(ValueError):self.engine.list_audit_history(limit=limit)
        self.path.write_bytes(b'x'*(MAX_LOG+1))
        with self.assertRaises(ValueError):self.engine.list_audit_history()
    def test_handles_released_after_exception(self):
        self.engine.execute_demonstration('ghidra','Ghidra')
        with patch('mycyberai.tools_hub.audit_store.os.fsync',side_effect=OSError('failure')):
            with self.assertRaises(OSError):self.engine.execute_demonstration('ghidra','Ghidra')
        renamed=self.path.with_name('renamed.jsonl');self.path.rename(renamed);renamed.unlink()
        self.assertFalse(self.path.exists())
    def test_api_consistency_and_bad_transition(self):
        self.seed([self.record(epistemic_status='EXPERIMENTALLY_VERIFIED')])
        app=FastAPI();attach_tools_hub_to_app(app,audit_file=str(self.path))
        with TestClient(app) as client:
            row=client.get('/api/tools-hub/history').json()[0]
            self.assertEqual(row['epistemic_status'],'UNVERIFIED');self.assertFalse(row['reviewer_authenticated'])
            self.assertEqual(row['operator'],'Max');self.assertIn('cannot authenticate',row['verification_reason'])
            response=client.post('/api/tools-hub/demonstrations',json=dict(tool_id='ghidra',epistemic_status='EXPERIMENTALLY_VERIFIED'))
            self.assertEqual(response.status_code,422)
            self.assertEqual(client.get('/api/tools-hub/history?limit=-1').status_code,422)
            self.assertEqual(client.post('/api/tools-hub/history',json=row).status_code,405)
            self.assertEqual(client.post('/api/tools-hub/verify',json=row).status_code,404)
    def test_failed_api_audit_reports_error(self):
        app=FastAPI();attach_tools_hub_to_app(app,audit_file=str(self.path))
        with TestClient(app) as client,patch.object(app.state.tools_hub_service.demo_engine,'record_audit',side_effect=OSError('fault')):
            self.assertEqual(client.post('/api/tools-hub/demonstrations',json=dict(tool_id='ghidra')).status_code,503)
    def test_preflight_assertions_unchanged(self):
        self.assertEqual(Path('tests/test_tools_hub_integrity_preflight.py').read_bytes(),Path('docs/master-integration/phase16-preflight/test_tools_hub_integrity_preflight.py').read_bytes())

if __name__=='__main__':unittest.main()
