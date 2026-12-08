"""Independent audit-completeness challenge; disposable synthetic SQLite only."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode
from test_phase15_repair import private_fixture

class AuditCompleteness(unittest.TestCase):
    def test_deleted_security_ledger_cannot_report_valid_after_restart(self):
        with tempfile.TemporaryDirectory() as parent:
            root=private_fixture(parent);path=root/'synthetic-audit.sqlite3'
            ctrl=UnifiedAgentController(str(path))
            with self.assertRaises(PermissionError):ctrl.switch_mode(AgentMode.RESEARCHER,operator='forged-admin')
            ctrl.trigger_emergency_kill_switch('synthetic-only')
            before=ctrl.verify_audit_chain();self.assertTrue(before[0]);self.assertEqual(before[1],2)
            remembered_head=ctrl._latest_audit_hash
            # Model an attacker able to change the local ledger, not an HTTP/OS exploit.
            with closing(sqlite3.connect(path)) as db,db:db.execute('DELETE FROM audit_receipts')
            same_process=ctrl.verify_audit_chain();same_overview=ctrl.get_system_overview()
            fresh=UnifiedAgentController(str(path));restarted=fresh.verify_audit_chain()
            print('OBSERVATION '+json.dumps(dict(case='deleted-security-ledger',before=before,
                prior_head=remembered_head,same_process=same_process,restarted=restarted,
                dashboard_audit_chain_valid=same_overview['audit_chain_valid'],
                emergency_stop_still_engaged=fresh._emergency_kill_engaged,
                synthetic_database=True,attacker_requires_database_write=True,
                actual_network=False,actual_model=False,actual_tool=False)))
            self.assertFalse(same_process[0], 'Deleting recorded security decisions must not be reported as a valid complete ledger, even while the prior head is still known in memory')
            self.assertFalse(restarted[0], 'Restart must not silently bless a deleted security ledger')
            self.assertFalse(same_overview['audit_chain_valid'])

if __name__=='__main__':unittest.main(failfast=True)
