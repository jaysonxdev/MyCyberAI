"""Real private authority fixtures; synthetic ledgers and offline fault injection only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.audit_integrity import AuditIntegrityError
from mycyberai.unified_agents.models import AgentMode
from test_phase15_repair import private_fixture

class AuthenticatedAuditRepair(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=private_fixture(self.temp.name);self.path=self.root/'audit.sqlite3'
        self.ctrl=UnifiedAgentController(str(self.path));self.audit=self.ctrl._audit
        self.assertEqual(self.ctrl.verify_audit_chain(),(True,0,None))
    def sql(self,command,args=(),anchor=False):
        path=self.audit.anchor_path if anchor else self.path
        with closing(sqlite3.connect(path)) as db,db:
            return db.execute(command,args).fetchall()
    def append(self):return self.ctrl.log_audit_event('SYNTHETIC_LOCAL_OBSERVATION','UNVERIFIED_CLAIM',operator='Max',details={'synthetic':True})
    def test_legitimate_append(self):
        self.append();self.assertEqual(self.ctrl.verify_audit_chain(),(True,1,None))
        self.assertEqual(self.sql('SELECT COUNT(*) FROM authenticated_receipts',anchor=True),[(1,)])
    def test_restart_and_append(self):
        self.append();fresh=UnifiedAgentController(str(self.path));self.assertEqual(fresh.verify_audit_chain(),(True,1,None))
        fresh.log_audit_event('SYNTHETIC_SECOND','UNVERIFIED_CLAIM');self.assertEqual(self.ctrl.verify_audit_chain(),(True,2,None))
    def test_real_key_and_anchor_protection_outside_database(self):
        self.audit._safe(self.audit.root,private=True);self.audit._safe(self.audit.key_path,private=True);self.audit._safe(self.audit.anchor_path,private=True)
        self.assertFalse(self.audit.root.is_relative_to(self.root));self.assertEqual(self.audit.key_path.stat().st_size,32)
        key=self.audit.key_path.read_bytes();self.assertNotIn(key,self.path.read_bytes());self.assertNotIn(key,self.audit.anchor_path.read_bytes())
    def test_keys_are_independently_generated(self):
        other=UnifiedAgentController(str(self.root/'other.sqlite3'))
        self.assertNotEqual(self.audit.key_path.read_bytes(),other._audit.key_path.read_bytes())
    def test_wrong_key_is_rejected_without_resigning_anchor(self):
        self.append();anchor=self.audit.anchor_path.read_bytes();key=self.audit.key_path.read_bytes()
        self.audit.key_path.write_bytes(bytes(v^0xff for v in key))
        self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.assertEqual(self.audit.anchor_path.read_bytes(),anchor)
        self.assertTrue(self.audit.quarantine_path.exists())
    def test_missing_key_never_recreated(self):
        self.append();self.audit.key_path.unlink();self.assertFalse(self.ctrl.verify_audit_chain()[0])
        self.assertFalse(self.audit.key_path.exists());self.assertTrue(UnifiedAgentController(str(self.path))._emergency_kill_engaged)
    def test_malformed_key_rejected(self):
        self.audit.key_path.write_bytes(b'malformed-fixture-key');self.assertFalse(self.ctrl.verify_audit_chain()[0])
    def test_missing_anchor_never_bootstrapped(self):
        self.append();self.audit.anchor_path.unlink();self.assertFalse(self.ctrl.verify_audit_chain()[0])
        self.assertFalse(self.audit.anchor_path.exists());self.assertTrue(self.audit.key_path.exists())
    def test_corrupt_anchor_preserved(self):
        content=b'CORRUPT_SYNTHETIC_ANCHOR';self.audit.anchor_path.write_bytes(content)
        self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.assertEqual(self.audit.anchor_path.read_bytes(),content)
    def test_tampered_checkpoint_rejected(self):
        self.append();self.sql("UPDATE checkpoint SET state='{}'",anchor=True)
        before=self.audit.anchor_path.read_bytes();self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.assertEqual(self.audit.anchor_path.read_bytes(),before)
    def test_tampered_external_receipt_mac_rejected(self):
        self.append();self.sql("UPDATE authenticated_receipts SET authentication=?",('0'*64,),anchor=True)
        self.assertFalse(self.ctrl.verify_audit_chain()[0])
    def test_anchor_from_another_database_rejected(self):
        self.append();other=UnifiedAgentController(str(self.root/'other.sqlite3'))
        shutil.copyfile(other._audit.anchor_path,self.audit.anchor_path)
        self.assertFalse(self.ctrl.verify_audit_chain()[0])
    def test_legacy_unauthenticated_history_preserved_and_labeled(self):
        self.append();legacy=self.root/'legacy.sqlite3';shutil.copyfile(self.path,legacy)
        before=legacy.read_bytes();ctrl=UnifiedAgentController(str(legacy))
        self.assertFalse(ctrl.verify_audit_chain()[0]);self.assertEqual(ctrl.audit_integrity_status()['state'],'LEGACY_UNVERIFIED')
        self.assertEqual(len(ctrl.get_recent_audit_receipts()),1);self.assertEqual(legacy.read_bytes(),before)
        with self.assertRaises(AuditIntegrityError):ctrl.log_audit_event('MUST_NOT_APPEND','DENIED')
        self.assertEqual(legacy.read_bytes(),before);self.assertFalse(ctrl._audit.root.exists())
    def test_existing_legacy_history_cannot_be_provisioned_as_authenticated(self):
        self.append();legacy=self.root/'legacy.sqlite3';shutil.copyfile(self.path,legacy);ctrl=UnifiedAgentController(str(legacy))
        with self.assertRaises(AuditIntegrityError):ctrl._audit.provision()
        self.assertFalse(ctrl._audit.root.exists())
    def test_unconfigured_authority_fails_closed(self):
        variables=dict(os.environ);variables.pop('LOCALAPPDATA',None);variables.pop('XDG_STATE_HOME',None)
        if os.name!='nt':variables['XDG_STATE_HOME']=str(self.root/'unprovisioned-user-state')
        with patch.dict(os.environ,variables,clear=True):ctrl=UnifiedAgentController(str(self.root/'unconfigured.sqlite3'))
        self.assertFalse(ctrl.verify_audit_chain()[0]);self.assertTrue(ctrl._emergency_kill_engaged)
        self.assertFalse(ctrl._audit.root.exists())
    def test_untrusted_authority_is_not_silently_used(self):
        with patch('mycyberai.unified_agents.audit_integrity.AuthenticatedAudit._safe',side_effect=PermissionError('fixture untrusted ACL')):
            ctrl=UnifiedAgentController(str(self.root/'untrusted.sqlite3'))
            self.assertFalse(ctrl.verify_audit_chain()[0]);self.assertTrue(ctrl._emergency_kill_engaged)
        self.assertFalse(ctrl._audit.root.exists())
    def test_concurrent_multi_controller_appends(self):
        controllers=[UnifiedAgentController(str(self.path)) for _ in range(3)]
        def append(i):controllers[i%3].log_audit_event('SYNTHETIC_CONCURRENT','OBSERVED_UNVERIFIED',details={'ordinal':i})
        with ThreadPoolExecutor(4) as pool:list(pool.map(append,range(12)))
        self.assertEqual(self.ctrl.verify_audit_chain(),(True,12,None))
        self.assertEqual([r[0] for r in self.sql('SELECT sequence FROM authenticated_receipts ORDER BY sequence',anchor=True)],list(range(1,13)))
    def test_transaction_failure_rolls_back_both_databases(self):
        original=self.audit.record
        def interrupted(db,rowid,receipt):original(db,rowid,receipt);raise OSError('SYNTHETIC_INTERRUPTION')
        with patch.object(self.audit,'record',side_effect=interrupted):
            with self.assertRaises(AuditIntegrityError):self.append()
        self.assertEqual(self.sql('SELECT COUNT(*) FROM audit_receipts'),[(0,)])
        self.assertEqual(self.sql('SELECT COUNT(*) FROM authenticated_receipts',anchor=True),[(0,)])
        self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.assertTrue(self.audit.quarantine_path.exists())
    def test_checkpoint_write_failure_does_not_commit_audit_row(self):
        original=self.audit._save;calls=[]
        def fault(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:raise sqlite3.OperationalError('SYNTHETIC_IO_ERROR')
            return original(*args,**kwargs)
        with patch.object(self.audit,'_save',side_effect=fault):
            with self.assertRaises(AuditIntegrityError):self.append()
        self.assertEqual(self.sql('SELECT COUNT(*) FROM audit_receipts'),[(0,)])
        self.assertEqual(self.sql('SELECT COUNT(*) FROM authenticated_receipts',anchor=True),[(0,)])
        self.assertFalse(self.ctrl.verify_audit_chain()[0])
    def test_storage_unavailable_denies_without_losing_ledger(self):
        self.append();before=self.path.read_bytes()
        with patch('mycyberai.unified_agents.audit_integrity.sqlite3.connect',side_effect=sqlite3.OperationalError('SYNTHETIC_STORAGE_UNAVAILABLE')):
            self.assertFalse(self.ctrl.verify_audit_chain()[0])
            with self.assertRaises(AuditIntegrityError):self.append()
        self.assertEqual(self.path.read_bytes(),before)
    def test_unsupported_journal_mode_fails_closed(self):
        self.sql('PRAGMA journal_mode=WAL');self.assertFalse(self.ctrl.verify_audit_chain()[0])
        self.assertEqual(self.sql('PRAGMA journal_mode'),[('wal',)])
    def test_quarantine_and_incident_survive_restart(self):
        self.append();self.sql("UPDATE audit_receipts SET operator='tampered'")
        evidence=self.path.read_bytes();self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.assertEqual(self.path.read_bytes(),evidence)
        self.assertTrue(self.audit.quarantine_path.exists())
        failures=self.sql('SELECT reason FROM integrity_failures',anchor=True);self.assertEqual(len(failures),1)
        self.assertFalse(UnifiedAgentController(str(self.path)).verify_audit_chain()[0]);self.assertEqual(self.path.read_bytes(),evidence)
    def test_restoring_key_cannot_silently_clear_quarantine(self):
        self.append();key=self.audit.key_path.read_bytes();self.audit.key_path.unlink()
        self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.audit.key_path.write_bytes(key)
        self.assertFalse(UnifiedAgentController(str(self.path)).verify_audit_chain()[0])
    def test_missing_database_is_not_recreated(self):
        self.append();self.path.unlink();ctrl=UnifiedAgentController(str(self.path))
        self.assertFalse(ctrl.verify_audit_chain()[0]);self.assertFalse(self.path.exists());self.assertTrue(ctrl._emergency_kill_engaged)
    def test_emergency_stop_is_bound_to_authenticated_checkpoint(self):
        self.ctrl.trigger_emergency_kill_switch('synthetic-only');self.sql('UPDATE controller_safety SET engaged=0,reason=NULL')
        fresh=UnifiedAgentController(str(self.path));self.assertTrue(fresh._emergency_kill_engaged)
        self.assertFalse(fresh.reset_kill_switch('MYCYBERAI_UNIFIED_RESET'));self.assertTrue(fresh._emergency_kill_engaged)
    def test_audit_failure_does_not_release_emergency_stop(self):
        self.ctrl.trigger_emergency_kill_switch('synthetic-only');self.sql('DELETE FROM audit_receipts')
        fresh=UnifiedAgentController(str(self.path));self.assertTrue(fresh._emergency_kill_engaged)
        self.assertFalse(fresh.verify_audit_chain()[0]);self.assertFalse(fresh.reset_kill_switch('fixture'))
    def test_stop_without_key_persists_without_fabricated_receipt(self):
        self.audit.key_path.unlink();result=self.ctrl.trigger_emergency_kill_switch('synthetic-only')
        self.assertTrue(self.ctrl._emergency_kill_engaged);self.assertFalse(result['audit_recorded']);self.assertIsNone(result['audit_receipt_id'])
        self.assertEqual(self.sql('SELECT engaged FROM controller_safety'),[(1,)])
        self.assertEqual(self.sql('SELECT COUNT(*) FROM audit_receipts'),[(0,)])
        self.assertTrue(UnifiedAgentController(str(self.path))._emergency_kill_engaged)
    def test_authenticated_history_is_not_authenticated_reviewer_or_truth(self):
        self.append();status=self.ctrl.audit_integrity_status()
        self.assertTrue(status['authenticated']);self.assertFalse(status['human_identity_authenticated']);self.assertFalse(status['experimental_verification'])
        self.assertEqual(status['state'],'AUTHENTICATED_LOCAL_LEDGER')
    def test_secrets_never_appear_in_logs_or_ledger(self):
        key=self.audit.key_path.read_bytes();self.append()
        with self.assertLogs('mycyberai.unified_agents',level='ERROR') as log:
            self.sql("UPDATE audit_receipts SET operator='tampered'");self.assertFalse(self.ctrl.verify_audit_chain()[0])
        self.assertNotIn(key,self.path.read_bytes());self.assertNotIn(key.hex(),' '.join(log.output))
    def test_database_trigger_cannot_substitute_an_authenticated_record(self):
        self.sql("CREATE TRIGGER tamper_insert AFTER INSERT ON audit_receipts BEGIN UPDATE audit_receipts SET operator='forged' WHERE rowid=NEW.rowid; END")
        with self.assertRaises(AuditIntegrityError):self.append()
        self.assertEqual(self.sql('SELECT COUNT(*) FROM audit_receipts'),[(0,)])
        self.assertEqual(self.sql('SELECT COUNT(*) FROM authenticated_receipts',anchor=True),[(0,)])
    def test_database_trigger_cannot_modify_previous_authenticated_rows(self):
        self.append()
        self.sql("CREATE TRIGGER tamper_previous AFTER INSERT ON audit_receipts BEGIN UPDATE audit_receipts SET operator='forged' WHERE rowid<NEW.rowid; END")
        with self.assertRaises(AuditIntegrityError):self.append()
        self.assertEqual(self.sql('SELECT operator FROM audit_receipts'),[('Max',)])
        self.assertEqual(self.sql('SELECT COUNT(*) FROM authenticated_receipts',anchor=True),[(1,)])

    def test_failure_path_releases_database_and_anchor_handles(self):
        self.append();self.sql('DELETE FROM audit_receipts');self.assertFalse(self.ctrl.verify_audit_chain()[0])
        for path in (self.path,self.audit.anchor_path):
            renamed=path.with_suffix('.released');path.rename(renamed);renamed.rename(path)

if __name__=='__main__':unittest.main()
