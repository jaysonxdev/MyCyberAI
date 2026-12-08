"""Two explicit strict-offline processes share only a private synthetic replay store."""
import asyncio
import json
import os
from pathlib import Path
import unittest
from mycyberai.telegram.auth import TelegramAuthGuard
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.unified_agents.controller import UnifiedAgentController
from test_phase15_repair import private_fixture

class ProcessRestart(unittest.TestCase):
    def test_consumed_callback_across_actual_processes(self):
        parent=Path(os.environ['PHASE17_RESTART_ROOT']);stage=os.environ['PHASE17_RESTART_STAGE']
        root=private_fixture(parent) if stage=='seed' else parent/'owned'
        path=root/'replay.sqlite3';clock=lambda:1000000000.
        if stage=='seed':TelegramAuthGuard.provision(str(path),111,222,clock)
        config=TelegramConfig(bot_token='OFFLINE_FIXTURE_NOT_REAL',authorized_user_id=111,authorized_chat_id=222,database_path=str(path),enabled=False)
        controller=UnifiedAgentController(str(root/'controller.sqlite3'))
        bot=TelegramBot(config,FakeTelegramTransport(),controller=controller,clock=clock)
        if stage=='seed':
            token=bot.issue_callback('mode:researcher',message_id=99)
            raw={'update_id':1,'callback_query':{'id':'one-process-fixture','from':{'id':111},'message':{'message_id':99,'chat':{'id':222}},'data':token}}
            result=asyncio.run(bot.process_update(raw));self.assertTrue(result[0]);self.assertEqual(controller.current_mode.value,'RESEARCHER')
            (root/'callback.json').write_text(json.dumps(raw),encoding='utf-8')
        else:
            self.assertEqual(controller.current_mode.value,'ASSISTANT')
            raw=json.loads((root/'callback.json').read_text(encoding='utf-8'));result=asyncio.run(bot.process_update(raw))
            self.assertFalse(result[0]);self.assertEqual(controller.current_mode.value,'ASSISTANT')
        print('PROCESS_OBSERVATION '+json.dumps(dict(stage=stage,pid=os.getpid(),accepted=result[0],mode=controller.current_mode.value,actual_telegram=False)))
