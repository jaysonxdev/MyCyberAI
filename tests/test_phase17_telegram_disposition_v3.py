"""Provisioned-store replacements only; pure fake transport and inert demo fixtures."""
import asyncio,copy,tempfile,unittest
from mycyberai.telegram.auth import TelegramAuthGuard,ValidatedMessage
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.telegram.queue import P2_ALERT
from mycyberai.continuous_learning.engine import ContinuousLearningEngine
from mycyberai.unified_agents.controller import UnifiedAgentController
from test_phase15_repair import private_fixture

class ProvisionedTelegramV3(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=private_fixture(self.temp.name)
  self.time=1000000000.;self.clock=lambda:self.time;self.next_update=0;self.path=str(self.root/'telegram.sqlite3')
  TelegramAuthGuard.provision(self.path,111,222,self.clock)
  self.config=TelegramConfig.offline_test_config(user_id=111,chat_id=222,database_path=self.path,backoff_base_seconds=2.,rate_limit_messages_per_sec=20.)
  self.ctrl=UnifiedAgentController(str(self.root/'controller.sqlite3'))
  self.bot=self.fresh()
 def fresh(self):
  return TelegramBot(self.config,FakeTelegramTransport(clock=self.clock),controller=self.ctrl,learning_engine=ContinuousLearningEngine(),clock=self.clock)
 def raw(self,text,user=111,chat=222):
  self.time+=1;self.next_update+=1
  return {'update_id':self.next_update,'message':{'message_id':self.next_update,'from':{'id':user},'chat':{'id':chat},'date':self.time,'text':text}}
 def send(self,text,expected):
  self.assertEqual(asyncio.run(self.bot.process_update(self.raw(text))),(True,expected))
  self.assertEqual(asyncio.run(self.bot.drain_outbound()),1)
  return self.bot.transport.sent_messages[-1]
 def test_provisioned_identity_freshness_and_durable_text_replay(self):
  guard=self.bot.auth_guard;raw=self.raw('Hello bot');allowed,reason,msg=guard.validate_update(raw)
  self.assertTrue(allowed);self.assertEqual(reason,'AUTHORIZED');self.assertEqual(msg.text,'Hello bot');self.assertTrue(guard.consume_dispatch(msg));self.assertFalse(guard.consume_dispatch(msg))
  self.assertFalse(guard.validate_update(copy.deepcopy(raw))[0]);self.assertFalse(self.fresh().auth_guard.validate_update(copy.deepcopy(raw))[0])
  for user,chat,expected in [(999,222,'UNAUTHORIZED_USER'),(111,999,'UNAUTHORIZED_CHAT')]:
   allowed,reason,msg=guard.validate_update(self.raw('Forged identity',user,chat));self.assertFalse(allowed);self.assertEqual(reason,expected);self.assertIsNone(msg)
  undated=self.raw('Undated');undated['message'].pop('date');self.assertEqual(guard.validate_update(undated),(False,'EXPIRED_OR_UNDATED_MESSAGE',None))
  stale=self.raw('Stale');stale['message']['date']-=301;self.assertEqual(guard.validate_update(stale),(False,'EXPIRED_OR_UNDATED_MESSAGE',None))
 def test_provisioned_token_bucket_rate_limit(self):
  guard=TelegramAuthGuard(111,222,db_path=self.path,clock=self.clock,rate_limit_per_sec=1.,burst_capacity=2)
  raws=[]
  for i in range(3):raws.append({'update_id':i+1,'message':{'message_id':i+1,'from':{'id':111},'chat':{'id':222},'date':self.time,'text':'Synthetic'}})
  self.assertTrue(guard.validate_update(raws[0])[0]);self.assertTrue(guard.validate_update(raws[1])[0]);self.assertEqual(guard.validate_update(raws[2]),(False,'RATE_LIMITED',None))
  self.time+=1;raws[2]['message']['date']=self.time;self.assertTrue(guard.validate_update(raws[2])[0])
 def test_readonly_commands_use_real_dispatch_and_honest_fixture_metrics(self):
  for text,result,fragment in [('/start','HELP','Welcome to MyCyberAI'),('/help','HELP','/modes'),('/modes','MODES','Mode A'),('/status','STATUS','MyCyberAI Unified Status'),('/progress','PROGRESS','Not evaluated'),('/report','NO_REPORT','No Reports Available'),('/approvals','APPROVALS','No Pending Approvals')]:
   message=self.send(text,result);self.assertIn(fragment,message['text'])
   if text=='/modes':
    tokens=[b['callback_data'] for row in message['reply_markup']['inline_keyboard'] for b in row]
    self.assertTrue(tokens);self.assertTrue(all(t.startswith('cb1:') for t in tokens))
   if text=='/progress':self.assertIn('Fixture Evaluation Status',message['text']);self.assertNotIn('85.0%',message['text']);self.assertIn('NOT PERFORMED',message['text'])
  self.assertEqual(self.ctrl.permission_level.value,'EDUCATIONAL_READONLY');self.assertEqual(self.ctrl.list_jobs(),[])
 def test_teaching_and_confusion_use_provisioned_dated_updates(self):
  message=self.send('What is an ELF binary?','TEACHER_RESPONSE');self.assertIn('MYCYBERAI TUTOR',message['text'])
  message=self.send('x.x','SIMPLIFICATION');self.assertIn('Simplified Concept',message['text']);self.assertIn('ELF',message['text'])
  self.send('/learn Linux File Permissions','LEARN');self.send('x.x','SIMPLIFICATION');self.send('x.x.x','SIMPLIFICATION_ELI5')
  self.assertEqual(self.ctrl.permission_level.value,'EDUCATIONAL_READONLY');self.assertEqual(self.ctrl.list_jobs(),[])
 def test_raw_messages_cannot_bypass_dispatch_even_with_a_provisioned_store(self):
  for text in ['/start','/modes','/mode researcher','/status','/learn Python','/research fixture','/progress','/report','/pause','/resume','/stop','/approvals','x.x']:
   msg=ValidatedMessage(1,111,222,10,text)
   self.assertEqual(asyncio.run(self.bot.handle_text_message(msg)),'UNAUTHORIZED_MESSAGE_DISPATCH')
  self.assertEqual(self.bot.queue.pending_count(),0);self.assertEqual(self.ctrl.current_mode.value,'ASSISTANT');self.assertEqual(self.ctrl.list_jobs(),[])
 def test_demo_callback_is_issued_message_bound_and_single_use(self):
  message=self.send('Show me a demo of C compilation','DEMO_PROPOSAL');self.assertIn('PRACTICAL DEMONSTRATION PROPOSAL',message['text'])
  token=message['reply_markup']['inline_keyboard'][0][0]['callback_data'];self.assertTrue(token.startswith('cb1:'))
  def callback(mid):
   self.next_update+=1
   return {'update_id':self.next_update,'callback_query':{'id':'fixture-'+str(self.next_update),'from':{'id':111},'message':{'message_id':mid,'chat':{'id':222}},'data':token}}
  self.assertFalse(asyncio.run(self.bot.process_update(callback(message['message_id']+1)))[0])
  raw=callback(message['message_id']);self.assertEqual(asyncio.run(self.bot.process_update(raw)),(True,'DEMO_EXECUTED'))
  self.assertEqual(asyncio.run(self.bot.drain_outbound()),1);receipt=self.bot.transport.sent_messages[-1]['text'];self.assertIn('DEMONSTRATION COMPLETED',receipt);self.assertIn('Simulated: `True`',receipt)
  count=len(self.bot.transport.sent_messages);self.assertFalse(asyncio.run(self.bot.process_update(copy.deepcopy(raw)))[0]);self.assertEqual(asyncio.run(self.bot.drain_outbound()),0);self.assertEqual(len(self.bot.transport.sent_messages),count);self.assertEqual(self.ctrl.list_jobs(),[])
 def test_text_demo_approval_requires_provisioned_message_dispatch(self):
  self.send('Demonstrate Linux file permissions','DEMO_PROPOSAL');prefix=next(iter(self.bot._pending_proposals))
  message=self.send('approve '+prefix,'TEXT_APPROVAL');self.assertIn('DEMONSTRATION COMPLETED',message['text']);self.assertIn('Simulated: `True`',message['text']);self.assertFalse(self.bot._pending_proposals);self.assertEqual(self.ctrl.list_jobs(),[])
 def test_plain_outbound_retry_and_restart_use_provisioned_store(self):
  self.bot._enqueue(P2_ALERT,222,'Unverified synthetic advisory fixture');self.bot.transport.simulate_failure(count=1,exc=ConnectionError('SYNTHETIC_FAILURE'))
  self.assertEqual(asyncio.run(self.bot.drain_outbound()),0);self.assertEqual(self.bot.queue.pending_count(),1);self.assertEqual(self.bot.transport.sent_messages,[])
  restarted=self.fresh();self.assertEqual(asyncio.run(restarted.drain_outbound()),0)
  self.time+=3;self.assertEqual(asyncio.run(restarted.drain_outbound()),1);self.assertEqual(restarted.queue.pending_count(),0);self.assertEqual(len(restarted.transport.sent_messages),1)
  self.assertEqual(asyncio.run(restarted.drain_outbound()),0);self.assertEqual(len(restarted.transport.sent_messages),1)
