"""Unchanged before/after attack matrix on disposable SQLite ledgers."""
from contextlib import closing
import datetime
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AuditReceipt,AgentMode
from test_phase15_repair import private_fixture

class AuditAttacks(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=private_fixture(self.temp.name);self.path=self.root/'audit.sqlite3'
        self.ctrl=UnifiedAgentController(str(self.path))
        self.ctrl.log_audit_event('SYNTHETIC_FIRST','OBSERVED_UNVERIFIED')
        self.old=self.root/'old.sqlite3';shutil.copyfile(self.path,self.old)
        self.ctrl.log_audit_event('SYNTHETIC_SECOND','OBSERVED_UNVERIFIED')
        self.ctrl.log_audit_event('SYNTHETIC_THIRD','OBSERVED_UNVERIFIED')
        self.assertEqual(self.ctrl.verify_audit_chain()[:2],(True,3))
    def sql(self,command,args=()):
        with closing(sqlite3.connect(self.path)) as db,db:db.execute(command,args)
    def rejected(self):
        self.assertFalse(self.ctrl.verify_audit_chain()[0])
        self.assertFalse(UnifiedAgentController(str(self.path)).verify_audit_chain()[0])
    def test_modified_record(self):self.sql("UPDATE audit_receipts SET operator='forged-reviewer' WHERE rowid=2");self.rejected()
    def test_deleted_record(self):self.sql('DELETE FROM audit_receipts WHERE rowid=2');self.rejected()
    def test_full_ledger_deleted(self):self.sql('DELETE FROM audit_receipts');self.rejected()
    def test_truncated_history(self):self.sql('DELETE FROM audit_receipts WHERE rowid=3');self.rejected()
    def test_reordered_records(self):self.sql('UPDATE audit_receipts SET rowid=99 WHERE rowid=1');self.rejected()
    def test_inserted_record_with_valid_public_sha256(self):
        receipt=AuditReceipt(receipt_id='forged-fixture',timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),agent_mode=AgentMode.ASSISTANT,action='FORGED',operator='forged-reviewer',status='CLAIMED',previous_hash=self.ctrl._latest_audit_hash)
        receipt.receipt_hash=receipt.compute_hash()
        self.sql('INSERT INTO audit_receipts VALUES (?,?,?,?,?,?,?,?,?,?)',(receipt.receipt_id,receipt.timestamp,receipt.agent_mode.value,receipt.action,None,receipt.operator,receipt.status,'{}',receipt.previous_hash,receipt.receipt_hash))
        self.rejected()
    def test_older_database_snapshot(self):shutil.copyfile(self.old,self.path);self.rejected()
    def test_database_replaced_after_restart(self):
        copy=self.root/'replacement.sqlite3';shutil.copyfile(self.path,copy);os.replace(copy,self.path)
        self.assertFalse(UnifiedAgentController(str(self.path)).verify_audit_chain()[0])
    def test_empty_ledger_substitution(self):
        self.sql('DROP TABLE audit_receipts')
        self.assertFalse(UnifiedAgentController(str(self.path)).verify_audit_chain()[0])

if __name__=='__main__':unittest.main()
