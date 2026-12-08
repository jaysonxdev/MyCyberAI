"""Issued callback fixtures, private durable storage and fake transport only."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from mycyberai.telegram.auth import TelegramAuthGuard,ValidatedMessage
from mycyberai.telegram.replay import ReplayStore,ReplayUnavailable,CallbackDenied
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.models import AgentMode
from test_phase15_repair import private_fixture

class ReplayRepair(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=private_fixture(self.temp.name);self.path=self.root/'replay.sqlite3';self.time=1000000000.
        self.clock=lambda:self.time;TelegramAuthGuard.provision(str(self.path),111,222,self.clock)
        self.config=TelegramConfig(bot_token='OFFLINE_FIXTURE_NOT_A_REAL_TOKEN',authorized_user_id=111,authorized_chat_id=222,database_path=str(self.path),enabled=False,rate_limit_messages_per_sec=30)
        self.ctrl=UnifiedAgentController(str(self.root/'controller.sqlite3'));self.bot=self.fresh(self.ctrl)
    def fresh(self,controller=None):return TelegramBot(self.config,FakeTelegramTransport(clock=self.clock),controller=controller or self.ctrl,clock=self.clock)
    def raw(self,token,update=1,callback='fixture-callback',mid=99,user=111,chat=222):
        return {'update_id':update,'callback_query':{'id':callback,'from':{'id':user},'message':{'message_id':mid,'chat':{'id':chat}},'data':token}}
    def token(self,action='mode:researcher',**kw):return self.bot.issue_callback(action,message_id=99,**kw)
    def send(self,raw,bot=None):return asyncio.run((bot or self.bot).process_update(raw))
    def test_valid_first_time(self):
        self.assertTrue(self.send(self.raw(self.token()))[0]);self.assertEqual(self.ctrl.current_mode,AgentMode.RESEARCHER)
    def test_immediate_replay(self):
        raw=self.raw(self.token());self.assertTrue(self.send(raw)[0]);self.assertFalse(self.send(raw)[0])
    def test_replay_after_bot_recreation(self):
        raw=self.raw(self.token());self.assertTrue(self.send(raw)[0]);self.assertFalse(self.send(raw,self.fresh())[0])
    def test_replay_after_controller_recreation(self):
        raw=self.raw(self.token());self.assertTrue(self.send(raw)[0])
        ctrl=UnifiedAgentController(str(self.root/'controller.sqlite3'));fresh=self.fresh(ctrl)
        self.assertFalse(self.send(raw,fresh)[0]);self.assertEqual(ctrl.current_mode,AgentMode.ASSISTANT)
    def test_concurrent_duplicate(self):
        raw=self.raw(self.token('mode:assistant'));bots=[self.fresh() for _ in range(4)]
        with ThreadPoolExecutor(4) as pool:results=list(pool.map(lambda i:self.send(raw,bots[i])[0],range(4)))
        self.assertEqual(sum(results),1)
    def test_query_id_replay_with_new_update_and_intent(self):
        self.assertTrue(self.send(self.raw(self.token('mode:assistant')))[0])
        self.assertFalse(self.send(self.raw(self.token('mode:assistant'),update=2))[0])
    def test_wrong_user_or_chat(self):
        token=self.token()
        self.assertFalse(self.send(self.raw(token,user=999))[0]);self.assertFalse(self.send(self.raw(token,chat=999))[0])
        self.assertTrue(self.send(self.raw(token))[0])
    def test_expired_callback(self):
        token=self.token(ttl=2);self.time+=3;self.assertFalse(self.send(self.raw(token))[0])
    def test_malformed_callback(self):
        for raw in [{}, {'update_id':True},self.raw('mode:researcher'),self.raw('cb1:bad'),self.raw(self.token(),mid=True)]:self.assertFalse(self.send(raw)[0])
    def test_tampered_token(self):
        token=self.token();changed=token[:-1]+('a' if token[-1]!='a' else 'b')
        self.assertFalse(self.send(self.raw(changed))[0]);self.assertTrue(self.send(self.raw(token))[0])
    def test_wrong_message(self):
        token=self.token();self.assertFalse(self.send(self.raw(token,mid=100))[0]);self.assertTrue(self.send(self.raw(token))[0])
    def test_other_controller_cannot_consume_intent(self):
        token=self.token();other=UnifiedAgentController(str(self.root/'other-controller.sqlite3'));bot=self.fresh(other)
        self.assertFalse(self.send(self.raw(token),bot)[0]);self.assertEqual(other.current_mode,AgentMode.ASSISTANT)
        self.assertTrue(self.send(self.raw(token))[0])

    def test_session_mismatch(self):
        guard=TelegramAuthGuard(111,222,db_path=str(self.path),clock=self.clock,session='another-session')
        self.assertFalse(guard.ready);self.assertFalse(guard.validate_update(self.raw(self.token()))[0])
    def test_missing_store(self):
        self.path.unlink();self.assertFalse(self.send(self.raw('cb1:'+'a'*43))[0]);self.assertFalse(self.path.exists())
    def test_unprovisioned_store_is_not_bootstrapped(self):
        self.path.unlink();self.path.write_bytes(b'')
        bot=self.fresh();self.assertFalse(bot.auth_guard.ready);self.assertFalse(self.send(self.raw('mode:researcher'),bot)[0])
    def test_corrupted_store(self):
        self.path.write_bytes(b'not a sqlite database')
        self.assertFalse(self.send(self.raw('cb1:'+'a'*43))[0]);self.assertEqual(self.path.read_bytes(),b'not a sqlite database')
    def test_unwritable_storage_fails_closed(self):
        raw=self.raw(self.token())
        with patch('mycyberai.telegram.replay.sqlite3.connect',side_effect=sqlite3.OperationalError('fixture access denied')):
            self.assertFalse(self.send(raw)[0])
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_retention_and_expiration_do_not_revive_old_updates(self):
        raw=self.raw(self.token('mode:assistant'));self.assertTrue(self.send(raw)[0])
        self.time+=ReplayStore.RETENTION+1
        fresh=self.token('mode:assistant');self.assertFalse(self.send(self.raw(fresh))[0])
        self.assertTrue(self.send(self.raw(fresh,update=2,callback='fresh-query'))[0])
    def test_intent_quota_expires_safely(self):
        with patch.object(ReplayStore,'MAX_INTENTS',2):
            self.token(ttl=1);self.token(ttl=1)
            with self.assertRaises(ReplayUnavailable):self.token(ttl=1)
            self.time+=2;self.token(ttl=1)
    def test_raw_dataclass_is_not_authentication(self):
        msg=ValidatedMessage(1,111,222,99,'',True,'fixture','mode:researcher')
        self.assertEqual(asyncio.run(self.bot.handle_callback_query(msg)),'UNAUTHORIZED_CALLBACK_DISPATCH')
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_dispatch_cannot_be_changed_or_reused(self):
        allowed,_,msg=self.bot.auth_guard.validate_update(self.raw(self.token()))
        self.assertTrue(allowed);msg.data='mode:pentester'
        self.assertEqual(asyncio.run(self.bot.handle_callback_query(msg)),'UNAUTHORIZED_CALLBACK_DISPATCH')
    def test_storage_loss_before_dispatch_is_denied(self):
        allowed,_,msg=self.bot.auth_guard.validate_update(self.raw(self.token()))
        self.assertTrue(allowed);self.path.unlink()
        self.assertEqual(asyncio.run(self.bot.handle_callback_query(msg)),'UNAUTHORIZED_CALLBACK_DISPATCH')
        self.assertEqual(self.ctrl.current_mode,AgentMode.ASSISTANT)
    def test_malformed_dispatch_token_is_denied(self):
        msg=ValidatedMessage(1,111,222,99,'',True,'fixture','mode:researcher',dispatch_token=[])
        self.assertEqual(asyncio.run(self.bot.handle_callback_query(msg)),'UNAUTHORIZED_CALLBACK_DISPATCH')
    def test_malformed_callback_identity_is_denied(self):
        token=self.token();self.assertFalse(self.send(self.raw(token,callback='\nsecret'))[0])

    def test_context_change_after_consumption_cannot_rebind_intent(self):
        raw=self.raw(self.token());consume=self.bot.auth_guard.store.consume
        def race(*args):
            result=consume(*args);self.ctrl.switch_mode(AgentMode.PENTESTER);return result
        with patch.object(self.bot.auth_guard.store,'consume',side_effect=race):
            allowed,_,msg=self.bot.auth_guard.validate_update(raw)
        self.assertTrue(allowed)
        self.assertEqual(asyncio.run(self.bot.handle_callback_query(msg)),'UNAUTHORIZED_CALLBACK_DISPATCH')
        self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)

    def test_stale_mode_context(self):
        token=self.token();self.ctrl.switch_mode(AgentMode.PENTESTER)
        self.assertFalse(self.send(self.raw(token))[0]);self.assertEqual(self.ctrl.current_mode,AgentMode.PENTESTER)
    def test_job_control_valid_and_replay(self):
        job=self.ctrl.submit_job(AgentMode.ASSISTANT,'fixture','fixture')
        token=self.token('job_pause:'+job.job_id);raw=self.raw(token)
        self.assertEqual(self.send(raw),(True,'JOB_PAUSED'));self.assertFalse(self.send(raw)[0])
        self.assertEqual(self.ctrl.get_job(job.job_id).status.value,'PAUSED')
    def test_job_context_change_rejects_old_control(self):
        job=self.ctrl.submit_job(AgentMode.ASSISTANT,'fixture','fixture');token=self.token('job_pause:'+job.job_id)
        self.ctrl.cancel_job(job.job_id);self.assertFalse(self.send(self.raw(token))[0])
    def test_stop_invalidates_callbacks_and_reset_stays_disabled(self):
        token=self.token();self.ctrl.trigger_emergency_kill_switch('fixture');self.assertFalse(self.send(self.raw(token))[0])
        self.assertFalse(self.ctrl.reset_kill_switch('MYCYBERAI_UNIFIED_RESET'))
    def test_outbound_message_binding(self):
        raw={'update_id':1,'message':{'from':{'id':111},'chat':{'id':222},'message_id':1,'date':self.time,'text':'/modes'}}
        self.assertTrue(self.send(raw)[0]);asyncio.run(self.bot.drain_outbound())
        message=self.bot.transport.sent_messages[0];token=message['reply_markup']['inline_keyboard'][1][0]['callback_data']
        self.assertTrue(token.startswith('cb1:'));self.assertTrue(self.send(self.raw(token,update=2,mid=message['message_id']))[0])
    def test_outbound_uncertainty_is_not_retried_or_authorized(self):
        self.bot._enqueue(2,222,'fixture',reply_markup={'inline_keyboard':[[{'text':'select','callback_data':'mode:researcher'}]]})
        self.bot.transport.simulate_failure(1,ConnectionError('SYNTHETIC_SECRET'))
        with self.assertLogs('mycyberai.telegram',level='ERROR') as log:asyncio.run(self.bot.drain_outbound())
        self.assertNotIn('SYNTHETIC_SECRET',''.join(log.output))
    def test_reject_logs_and_audit_contain_no_callback_secret(self):
        secret='cb1:'+'Z'*43
        with self.assertLogs('mycyberai.telegram',level='WARNING') as log:self.send(self.raw(secret))
        self.assertNotIn(secret,' '.join(log.output))
        with sqlite3.connect(self.path) as db:rows=db.execute('SELECT event,reason FROM tg_replay_audit').fetchall()
        db.close();self.assertTrue(any(r[0]=='DENIED' for r in rows));self.assertNotIn(secret,str(rows))
    def test_no_memory_only_fallback(self):
        guard=TelegramAuthGuard(111,222,db_path=None,clock=self.clock)
        self.assertFalse(guard.ready);self.assertFalse(guard.validate_update(self.raw('mode:researcher'))[0])
    def test_backward_clock_fails_closed(self):
        token=self.token();self.time-=1;self.assertFalse(self.send(self.raw(token))[0])
    def test_original_replay_test_unchanged(self):
        self.assertEqual(Path('tests/test_phase17_remaining_preflight.py').read_bytes(),Path('docs/phase17-reset-repair/original-replay-test.py').read_bytes())

if __name__=='__main__':unittest.main()
