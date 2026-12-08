"""Offline cross-module integration regressions; every model response is a double."""
import asyncio,json,tempfile,unittest
from pathlib import Path
from unittest.mock import AsyncMock,patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.model_manager import LocalModelManager,ModelNotFoundError
from mycyberai.storage import Store
from mycyberai.adaptive_engine import AdaptiveTeachingEngine
from test_final_teaching import RecordingModel
class IntegrationTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=str(Path(self.tmp.name)/'db.sqlite');self.settings=Settings(database=self.path,research_online=False,research_scheduler_enabled=False,kali_ssh_enabled=False,lab_enabled=False,live_teacher_enabled=False)
 def test_model_switch_preserves_lesson_and_sqlite_restart(self):
  model=RecordingModel();app=create_app(self.settings,model)
  with TestClient(app) as c:
   sid=c.post('/api/conversations',json={'mode':'teacher'}).json()['id']
   def ask(t):return c.post('/api/conversations/'+sid+'/messages',json={'message':t})
   ask('Teach me Python loops');first=ask('x.x').text
   with patch.object(app.state.model_manager,'list_installed_tags',AsyncMock(return_value=['qwen2.5:7b','fixture:latest'])):
    self.assertEqual(c.post('/api/models/select',json={'model':'fixture:latest'}).status_code,200)
   second=ask('x.x').text;self.assertNotEqual(first,second)
   before=app.state.teaching.adaptive_engine.get_or_create_state(sid);self.assertIn('Loops',before['root_topic'])
  with TestClient(create_app(self.settings,RecordingModel())) as c:
   self.assertEqual(c.app.state.model_manager.active_model,'fixture:latest')
   restored=c.app.state.teaching.adaptive_engine.get_or_create_state(sid);self.assertEqual(restored['confusion_count'],2);self.assertEqual(restored['root_topic'],before['root_topic'])
 def test_generated_turn_pinned_during_selection(self):
  model=RecordingModel();app=create_app(self.settings,model);seen=[]
  async def stream(messages,model=None,**kwargs):
   seen.append(model);app.state.model_manager.active_model='fixture:latest';yield 'MODEL DOUBLE; no inference'
  model.stream=stream
  with TestClient(app) as c:
   sid=c.post('/api/conversations',json={'mode':'research'}).json()['id']
   self.assertEqual(c.post('/api/conversations/'+sid+'/messages',json={'message':'Explain BGP route reflectors'}).status_code,200)
   self.assertEqual(seen,['qwen2.5:7b']);self.assertEqual(app.state.model_manager.active_model,'fixture:latest')
 def test_failed_generation_is_saved_as_failed(self):
  model=RecordingModel()
  async def stream(messages,model=None,**kwargs):
   raise OSError('fixture failure')
   yield ''
  model.stream=stream
  with TestClient(create_app(self.settings,model)) as c:
   sid=c.post('/api/conversations',json={'mode':'research'}).json()['id'];r=c.post('/api/conversations/'+sid+'/messages',json={'message':'Explain BGP route reflectors'})
   self.assertIn('error',r.text);messages=c.get('/api/conversations/'+sid).json()['messages'];self.assertNotEqual(messages[-1]['status'],'complete')
 def test_persist_failure_does_not_change_live_model(self):
  store=Store(self.path);store.initialize();model=RecordingModel();mgr=LocalModelManager(store,self.settings,model)
  with patch.object(mgr,'list_installed_tags',AsyncMock(return_value=['fixture:latest'])),patch.object(store,'set_setting',side_effect=OSError('disk fixture')):
   with self.assertRaises(OSError):asyncio.run(mgr.select_model('fixture:latest'))
  self.assertEqual(mgr.active_model,'qwen2.5:7b');self.assertEqual(model.active_model,'qwen2.5:7b')
 def test_untagged_model_never_selects_arbitrary_variant(self):
  store=Store(self.path);store.initialize();mgr=LocalModelManager(store,self.settings,RecordingModel())
  with patch.object(mgr,'list_installed_tags',AsyncMock(return_value=['fixture:9b','fixture:3b'])):
   with self.assertRaises(ModelNotFoundError):asyncio.run(mgr.select_model('fixture'))
 def test_restart_keeps_unresolved_diagnostic_state(self):
  a=AdaptiveTeachingEngine(self.path);a.process_turn('s','nmap: command not found');a.process_turn('s',"I have not tested the fix; would it work?")
  b=AdaptiveTeachingEngine(self.path);state=b.troubleshooter.get_or_create('s');self.assertFalse(state['resolved']);self.assertEqual(state['attempted_command'],'nmap')
 def test_side_question_return_and_new_topic(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','Teach me Python loops');root=e.get_or_create_state('s')['root_topic'];r=e.process_turn('s','What is DNS?');self.assertEqual(r['root_topic'],root)
  self.assertEqual(e.process_turn('s','go back')['root_topic'],root);self.assertIn('DNS',e.process_turn('s','New topic: DNS')['root_topic'])
 def test_explain_side_question_preserves_authored_parent(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','Teach me Python loops');root=e.get_or_create_state('s')['root_topic'];r=e.process_turn('s','Explain DNS');self.assertEqual(r['root_topic'],root);self.assertEqual(r['stage'],'side_question')
 def test_short_context_preserves_learner_facts(self):
  from mycyberai.teaching import history_context
  messages=history_context({'messages':[dict(role='user',content='counter = 12',status='complete'),dict(role='assistant',content='x'*1000,status='complete')]},100,20)
  self.assertLessEqual(sum(len(m['content']) for m in messages),100);self.assertTrue(any('counter = 12' in m['content'] for m in messages))
 def test_dns_error_confusion_retains_dns(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','On Linux, ping example.test says Name or service not known. What should I check first?',current_topic='On Linux, ping example.test says Name or service not known. What should I check first?')
  replies=[e.process_turn('s','x.x')['response'] for _ in range(3)]
  self.assertEqual(len(set(replies)),3);self.assertTrue(all('DNS' in r for r in replies))
 def test_negated_gateway_report_is_not_positive_evidence(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','Name or service not known')
  r=e.process_turn('s','I cannot reach the router by IP address')
  self.assertNotIn('Gateway Reachable',r.get('response',''));self.assertFalse(e.troubleshooter.get_or_create('s')['resolved'])
 def test_new_error_revokes_prior_resolution_after_restart(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','nmap: command not found');e.process_turn('s','I tested it and it works');self.assertTrue(e.troubleshooter.get_or_create('s')['resolved'])
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','same error');self.assertFalse(e.troubleshooter.get_or_create('s')['resolved'])
 def test_new_topic_clears_diagnostic_state_after_restart(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('s','nmap: command not found');e=AdaptiveTeachingEngine(self.path);e.process_turn('s','New topic: Python loops');state=e.troubleshooter.get_or_create('s');self.assertEqual(state['error_text'],'');self.assertFalse(state['resolved'])
 def test_identifier_rejects_trailing_newline(self):
  from mycyberai.model_manager import validate_identifier,ModelValidationError
  with self.assertRaises(ModelValidationError):validate_identifier('qwen2.5:7b\n')
 def test_negative_answer_aliases_are_question_specific(self):
  from mycyberai.teaching_answers import answer_correct
  self.assertFalse(answer_correct('not encrypted','Does a familiar logo prove a message is genuine?','no'))
  self.assertTrue(answer_correct('not encrypted','Is ordinary DNS encrypted?','no'))
 def test_long_reply_preserves_earlier_fact_and_recent_question(self):
  from mycyberai.teaching import history_context
  messages=[dict(role='user',content='My value is count = 12',status='complete'),dict(role='assistant',content='count refers to 12',status='complete'),dict(role='user',content='What value did I choose?',status='complete'),dict(role='assistant',content='x'*1000,status='complete')]
  kept=history_context({'messages':messages},100,20)
  self.assertLessEqual(sum(len(m['content']) for m in kept),100)
  self.assertTrue(any(m['content']=='My value is count = 12' for m in kept))
  self.assertTrue(any(m['content']=='What value did I choose?' for m in kept))
 def test_file_error_confusion_stays_on_paths(self):
  e=AdaptiveTeachingEngine(self.path);topic='On Linux, cat report.txt says No such file or directory. What should I check?'
  e.process_turn('files',topic,current_topic=topic)
  outputs=[e.process_turn('files','x.x')['response'] for _ in range(3)]
  self.assertEqual(len(set(outputs)),3);self.assertTrue(all('path' in text.lower() for text in outputs))
 def test_correct_answer_is_not_completion_and_feedback_matches_topic(self):
  e=AdaptiveTeachingEngine(self.path);e.process_turn('quiz','Teach me DNS');e.process_turn('quiz','quiz me')
  r=e.process_turn('quiz','no');self.assertIn('Exactly Correct',r['response']);self.assertNotIn('specific instances',r['response'])
  self.assertEqual(e.get_or_create_state('quiz')['completed_concepts'],[])
class ConcurrentIntegrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_busy_generation_is_pinned_while_preference_changes(self):
  import httpx
  entered=asyncio.Event();release=asyncio.Event();seen=[];model=RecordingModel()
  async def stream(messages,model=None,**kwargs):
   seen.append(model);entered.set();await asyncio.wait_for(release.wait(),3);yield 'MODEL DOUBLE; no inference'
  model.stream=stream
  with tempfile.TemporaryDirectory() as d:
   app=create_app(Settings(database=str(Path(d)/'db.sqlite'),research_online=False,research_scheduler_enabled=False,kali_ssh_enabled=False,lab_enabled=False,live_teacher_enabled=False),model)
   async with app.router.lifespan_context(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://testserver') as c:
     sid=(await c.post('/api/conversations',json={'mode':'research'})).json()['id'];url='/api/conversations/'+sid+'/messages'
     pending=asyncio.create_task(c.post(url,json={'message':'Explain BGP route reflectors'}))
     try:
      await asyncio.wait_for(entered.wait(),3)
      busy=await c.post(url,json={'message':'Another request'});self.assertEqual(busy.status_code,409)
      with patch.object(app.state.model_manager,'list_installed_tags',AsyncMock(return_value=['fixture:latest'])):
       selected=await c.post('/api/models/select',json={'model':'fixture:latest'});self.assertEqual(selected.status_code,409)
      self.assertEqual(app.state.model_manager.active_model,'qwen2.5:7b')
      release.set();self.assertEqual((await asyncio.wait_for(pending,3)).status_code,200);self.assertEqual(seen,['qwen2.5:7b'])
      with patch.object(app.state.model_manager,'list_installed_tags',AsyncMock(return_value=['fixture:latest'])):
       self.assertEqual((await c.post('/api/models/select',json={'model':'fixture:latest'})).status_code,200)
      self.assertEqual(app.state.model_manager.active_model,'fixture:latest')
     finally:
      release.set()
      if not pending.done():pending.cancel()
      await asyncio.gather(pending,return_exceptions=True)
 async def test_active_generated_stream_is_cancelled_before_delete(self):
  import httpx
  entered=asyncio.Event();closed=asyncio.Event();model=RecordingModel()
  async def stream(messages,model=None,**kwargs):
   try:
    entered.set();yield 'partial';await asyncio.sleep(30)
   finally:closed.set()
  model.stream=stream
  with tempfile.TemporaryDirectory() as d:
   app=create_app(Settings(database=str(Path(d)/'db.sqlite'),research_online=False,research_scheduler_enabled=False,kali_ssh_enabled=False,lab_enabled=False,live_teacher_enabled=False),model)
   async with app.router.lifespan_context(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://testserver') as c:
     sid=(await c.post('/api/conversations',json={'mode':'research'})).json()['id'];url='/api/conversations/'+sid
     pending=asyncio.create_task(c.post(url+'/messages',json={'message':'Explain BGP route reflectors'}))
     try:
      await asyncio.wait_for(entered.wait(),3);r=await asyncio.wait_for(c.delete(url),3)
      self.assertEqual(r.status_code,200);self.assertTrue(closed.is_set());self.assertEqual((await c.get(url)).status_code,404)
     finally:
      if not pending.done():pending.cancel()
      await asyncio.gather(pending,return_exceptions=True)
if __name__=='__main__':unittest.main()

