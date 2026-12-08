"""S5: bounded contention does not become permanent tamper quarantine."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3,tempfile,threading,time,unittest
from pathlib import Path
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.audit_integrity import AuditUnavailable
from test_phase15_repair import private_fixture
class TransientAuditStorage(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=private_fixture(self.temp.name);self.ctrl=UnifiedAgentController(str(self.root/'audit.sqlite3'))
 def test_invalid_nonserializable_input_has_no_row_or_quarantine(self):
  for details in [{'bad':object()},{'bad':float('nan')}]:
   with self.assertRaises((ValueError,TypeError)):self.ctrl.log_audit_event('NOTE','UNVERIFIED_CLAIM',details=details)
  self.assertEqual(self.ctrl.verify_audit_chain(),(True,0,None));self.assertFalse(self.ctrl._audit.quarantine_path.exists())
 def test_thirty_second_exclusive_lock_recovers_without_quarantine(self):
  ready=threading.Event();release=threading.Event()
  def hold():
   with closing(sqlite3.connect(self.ctrl.db_path,timeout=1)) as db:
    db.execute('BEGIN EXCLUSIVE');ready.set();release.wait(30);db.rollback()
  with ThreadPoolExecutor(1) as pool:
   future=pool.submit(hold);self.assertTrue(ready.wait(3));start=time.monotonic()
   try:
    valid,_,reason=self.ctrl.verify_audit_chain();self.assertFalse(valid);self.assertEqual(reason,'AUDIT_TEMPORARILY_UNAVAILABLE')
    with self.assertRaises(AuditUnavailable):self.ctrl.log_audit_event('NOTE','UNVERIFIED_CLAIM')
    self.assertFalse(self.ctrl._audit.quarantine_path.exists());self.assertLess(time.monotonic()-start,5)
    # The lock really remains held for thirty seconds; no retry hides it.
    self.assertFalse(release.wait(max(0,30-(time.monotonic()-start))))
   finally:release.set();future.result(timeout=5)
  self.assertEqual(self.ctrl.verify_audit_chain(),(True,0,None))
  fresh=UnifiedAgentController(self.ctrl.db_path);fresh.log_audit_event('NOTE','UNVERIFIED_CLAIM');self.assertEqual(fresh.verify_audit_chain(),(True,1,None));self.assertFalse(fresh._audit.quarantine_path.exists())
 def test_real_modification_still_quarantines(self):
  self.ctrl.log_audit_event('NOTE','UNVERIFIED_CLAIM')
  with closing(sqlite3.connect(self.ctrl.db_path)) as db,db:db.execute("UPDATE audit_receipts SET operator='tampered'")
  self.assertFalse(self.ctrl.verify_audit_chain()[0]);self.assertTrue(self.ctrl._audit.quarantine_path.exists())
