"""Two separate strict workers: same synthetic store, no network or controller bypass."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import unittest
from mycyberai.unified_agents.models import AgentMode, PermissionLevel
from test_phase15_repair import private_fixture
from test_phase17_replay_preflight_v2 import provision, open_fixture, issued_researcher_callback, domain_snapshot

class APIReplayRestart(unittest.TestCase):
    def test_issued_callback_remains_consumed_in_a_new_process(self):
        parent=Path(os.environ['PHASE17_RESTART_ROOT']);stage=os.environ['PHASE17_RESTART_STAGE']
        clock=lambda:1000000000.
        if stage=='seed':
            root=private_fixture(parent);(parent/'fixture-location.json').write_text(json.dumps(str(root)),encoding='utf-8')
            provision(root,clock);ctrl,bot=open_fixture(root,clock)
            with closing(sqlite3.connect(ctrl.db_path)) as db,db:
                db.execute("INSERT INTO jobs(job_id,agent_mode,title,objective,status,created_at) VALUES('fixture','ASSISTANT','synthetic sentinel','No execution','QUEUED','2026-01-01')")
            raw=issued_researcher_callback(bot);self.assertTrue(asyncio.run(bot.process_update(raw))[0])
            self.assertEqual(ctrl.current_mode,AgentMode.RESEARCHER);self.assertEqual(ctrl.permission_level,PermissionLevel.EDUCATIONAL_READONLY)
            (root/'consumed.json').write_text(json.dumps(raw),encoding='utf-8')
        else:
            self.assertEqual(stage,'reload');root=Path(json.loads((parent/'fixture-location.json').read_text(encoding='utf-8')))
            ctrl,bot=open_fixture(root,clock);before=domain_snapshot(ctrl)
            raw=json.loads((root/'consumed.json').read_text(encoding='utf-8'))
            self.assertFalse(asyncio.run(bot.process_update(raw))[0]);self.assertEqual(domain_snapshot(ctrl),before)
            self.assertEqual(ctrl.get_job('fixture').status.value,'QUEUED')

if __name__=='__main__':unittest.main()
