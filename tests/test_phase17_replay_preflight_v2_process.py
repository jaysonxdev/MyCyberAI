"""Same v2 issued-menu fixture executed in two strict, separate Python workers."""
import asyncio
import copy
import json
import os
from pathlib import Path
import unittest
from test_phase17_replay_preflight_v2 import NOW,provision,open_fixture,issued_researcher_callback,domain_snapshot,private_fixture

class ReplayPreflightV2Process(unittest.TestCase):
    def test_exact_consumed_callback_across_process_restart(self):
        parent=Path(os.environ['PHASE17_RESTART_ROOT']);stage=os.environ['PHASE17_RESTART_STAGE']
        root=private_fixture(parent) if stage=='seed' else parent/'owned';clock=lambda:NOW
        if stage=='seed':provision(root,clock)
        ctrl,bot=open_fixture(root,clock)
        if stage=='seed':
            raw=issued_researcher_callback(bot);result=asyncio.run(bot.process_update(raw));self.assertTrue(result[0]);self.assertEqual(ctrl.current_mode.value,'RESEARCHER')
            (root/'v2-consumed-callback.json').write_text(json.dumps(raw),encoding='utf-8')
        else:
            raw=json.loads((root/'v2-consumed-callback.json').read_text(encoding='utf-8'))
            before=domain_snapshot(ctrl);self.assertEqual(before['mode'],'ASSISTANT')
            result=asyncio.run(bot.process_update(copy.deepcopy(raw)));self.assertFalse(result[0]);self.assertEqual(domain_snapshot(ctrl),before)
