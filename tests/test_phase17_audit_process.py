"""Two strict workers share a synthetic ledger and private external audit authority."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import unittest
from mycyberai.unified_agents.controller import UnifiedAgentController
from test_phase15_repair import private_fixture

class AuditProcessRestart(unittest.TestCase):
    def test_authentication_and_quarantine_persist_across_processes(self):
        parent=Path(os.environ['PHASE17_RESTART_ROOT']);stage=os.environ['PHASE17_RESTART_STAGE']
        if stage=='seed':
            root=private_fixture(parent);(parent/'location.json').write_text(json.dumps(str(root)),encoding='utf-8')
            ctrl=UnifiedAgentController(str(root/'audit.sqlite3'))
            ctrl.log_audit_event('SYNTHETIC_FIRST','OBSERVED_UNVERIFIED')
            ctrl.trigger_emergency_kill_switch('synthetic-only')
            self.assertEqual(ctrl.verify_audit_chain(),(True,2,None))
        else:
            self.assertEqual(stage,'reload');root=Path(json.loads((parent/'location.json').read_text(encoding='utf-8')))
            ctrl=UnifiedAgentController(str(root/'audit.sqlite3'))
            self.assertEqual(ctrl.verify_audit_chain(),(True,2,None));self.assertTrue(ctrl._emergency_kill_engaged)
            with closing(sqlite3.connect(ctrl.db_path)) as db,db:db.execute('DELETE FROM audit_receipts')
            self.assertFalse(ctrl.verify_audit_chain()[0])
            fresh=UnifiedAgentController(ctrl.db_path);self.assertFalse(fresh.verify_audit_chain()[0]);self.assertTrue(fresh._emergency_kill_engaged)

if __name__=='__main__':unittest.main()
