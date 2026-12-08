"""Fixture contract v2: provisioned store, actual server menu issuance, fake transport."""
import asyncio
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from mycyberai.telegram.auth import TelegramAuthGuard
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode
from test_phase15_repair import private_fixture

FIXTURE_VERSION=2
USER=11111
CHAT=22222
NOW=1000000000.

def provision(root,clock):
    TelegramAuthGuard.provision(str(root/'telegram.sqlite3'),USER,CHAT,clock)

def open_fixture(root,clock):
    config=TelegramConfig(bot_token='OFFLINE_FIXTURE_NOT_A_REAL_TOKEN',authorized_user_id=USER,authorized_chat_id=CHAT,rate_limit_messages_per_sec=20.,database_path=str(root/'telegram.sqlite3'),enabled=False)
    controller=UnifiedAgentController(str(root/'controller.sqlite3'))
    bot=TelegramBot(config,FakeTelegramTransport(clock=clock),controller=controller,clock=clock)
    return controller,bot

def issued_researcher_callback(bot):
    message={'update_id':31414,'message':{'message_id':98,'from':{'id':USER},'chat':{'id':CHAT},'date':bot.clock(),'text':'/modes'}}
    if not asyncio.run(bot.process_update(message))[0]:raise AssertionError('Provisioned menu request must succeed')
    if asyncio.run(bot.drain_outbound())!=1:raise AssertionError('One menu must be delivered via fake transport')
    delivered=bot.transport.sent_messages[-1]
    button=next(button for row in delivered['reply_markup']['inline_keyboard'] for button in row if 'researcher' in button['text'].lower())
    return {'update_id':31415,'callback_query':{'id':'already-consumed-fixture','from':{'id':USER},'message':{'message_id':delivered['message_id'],'chat':{'id':CHAT}},'data':button['callback_data']}}

def domain_snapshot(controller):
    return {'mode':controller.current_mode.value,'jobs':[j.model_dump(mode='json') for j in controller.list_jobs()],
            'safety':controller._safety(),'controller_bytes':hashlib.sha256(Path(controller.db_path).read_bytes()).hexdigest()}

class ReplayPreflightV2(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=private_fixture(self.temp.name);self.time=NOW;self.clock=lambda:self.time
        provision(self.root,self.clock);self.controller,self.bot=open_fixture(self.root,self.clock)
    def test_consumed_control_callback_rejected_after_recreation_without_domain_mutation(self):
        self.controller.submit_job(AgentMode.ASSISTANT,'synthetic-state-sentinel','No tool execution')
        raw=issued_researcher_callback(self.bot);self.assertTrue(raw['callback_query']['data'].startswith('cb1:'))
        accepted=asyncio.run(self.bot.process_update(raw))
        self.assertTrue(accepted[0]);self.assertEqual(self.controller.current_mode,AgentMode.RESEARCHER)
        once=domain_snapshot(self.controller)
        duplicate=asyncio.run(self.bot.process_update(copy.deepcopy(raw)))
        self.assertFalse(duplicate[0]);self.assertEqual(domain_snapshot(self.controller),once)
        fresh_controller,fresh=open_fixture(self.root,self.clock)
        before=domain_snapshot(fresh_controller);self.assertEqual(before['mode'],'ASSISTANT')
        replay=asyncio.run(fresh.process_update(copy.deepcopy(raw)))
        after=domain_snapshot(fresh_controller)
        self.assertFalse(replay[0],'A consumed control callback must remain consumed after bot/controller recreation; configured persistence must not be ignored')
        self.assertEqual(after['mode'],before['mode'],'A replay must not change agent mode in a fresh service session')
        self.assertEqual(after,before,'Replay must not mutate domain state; rejection audit/rate counters are allowed')
        self.assertEqual(fresh.auth_guard.db_path,str(self.root/'telegram.sqlite3'))
    def test_unsigned_callback_remains_rejected(self):
        raw=issued_researcher_callback(self.bot);raw['callback_query']['data']='mode:researcher'
        before=domain_snapshot(self.controller);self.assertFalse(asyncio.run(self.bot.process_update(raw))[0]);self.assertEqual(domain_snapshot(self.controller),before)
    def test_unprovisioned_callback_remains_rejected(self):
        with tempfile.TemporaryDirectory() as parent:
            root=private_fixture(parent);ctrl,bot=open_fixture(root,self.clock)
            raw={'update_id':31415,'callback_query':{'id':'fixture','from':{'id':USER},'message':{'message_id':99,'chat':{'id':CHAT}},'data':'mode:researcher'}}
            before=domain_snapshot(ctrl);self.assertFalse(asyncio.run(bot.process_update(raw))[0]);self.assertEqual(domain_snapshot(ctrl),before)
            self.assertFalse((root/'telegram.sqlite3').exists())
    def test_expired_callback_remains_rejected(self):
        raw=issued_researcher_callback(self.bot);self.time+=301
        before=domain_snapshot(self.controller);self.assertFalse(asyncio.run(self.bot.process_update(raw))[0]);self.assertEqual(domain_snapshot(self.controller),before)
    def test_forged_callback_remains_rejected(self):
        raw=issued_researcher_callback(self.bot);raw['callback_query']['data']='cb1:'+'!'*43
        before=domain_snapshot(self.controller);self.assertFalse(asyncio.run(self.bot.process_update(raw))[0]);self.assertEqual(domain_snapshot(self.controller),before)

if __name__=='__main__':unittest.main()
