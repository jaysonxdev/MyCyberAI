"""Independent Telegram replay challenge using fake transport and synthetic updates."""
import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode

class CallbackReplay(unittest.TestCase):
    def test_consumed_control_callback_cannot_replay_after_service_recreation(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder);database=str(path/'controller.sqlite3')
            config=TelegramConfig(bot_token='OFFLINE_FIXTURE_NOT_A_REAL_TOKEN',authorized_user_id=11111,authorized_chat_id=22222,rate_limit_messages_per_sec=20.0,database_path=str(path/'telegram.sqlite3'),enabled=False)
            raw={'update_id':31415,'callback_query':{'id':'already-consumed-fixture','from':{'id':11111},'message':{'message_id':99,'chat':{'id':22222}},'data':'mode:researcher'}}
            first_controller=UnifiedAgentController(database)
            first=TelegramBot(config,FakeTelegramTransport(),controller=first_controller)
            accepted=asyncio.run(first.process_update(raw))
            duplicate=asyncio.run(first.process_update(raw))
            self.assertTrue(accepted[0]);self.assertFalse(duplicate[0])
            fresh_controller=UnifiedAgentController(database)
            fresh=TelegramBot(config,FakeTelegramTransport(),controller=fresh_controller)
            before=fresh_controller.current_mode.value
            replay=asyncio.run(fresh.process_update(raw))
            after=fresh_controller.current_mode.value
            print('OBSERVATION '+json.dumps(dict(case='telegram-control-callback-replay-after-recreation',first_result=accepted,same_instance_duplicate=duplicate,recreated_before_mode=before,recreated_replay_result=replay,recreated_after_mode=after,guard_db_path=fresh.auth_guard.db_path,configured_persistence=True,transport='FakeTelegramTransport',actual_telegram=False,actual_model=False,actual_tool_execution=False)))
            self.assertFalse(replay[0],'A consumed control callback must remain consumed after bot/controller recreation; configured persistence must not be ignored')
            self.assertEqual(after,before,'A replay must not change agent mode in a fresh service session')

if __name__=='__main__':unittest.main(failfast=True)
