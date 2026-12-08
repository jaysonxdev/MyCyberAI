"""Master stabilization contracts; real authored routing and fake-model fallback tested independently."""
import json,tempfile,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.modes import TEACHER_COMMANDS
from mycyberai.question_intent import classify

class ExactCommandTests(unittest.TestCase):
 def test_exact_commands_keep_dedicated_routing(self):
  for command in TEACHER_COMMANDS:
   with self.subTest(command=command):self.assertFalse(classify(command)['followup'])
 def test_expanded_confusion_stays_a_contextual_followup(self):
  for message in ['Explain again with an example.','Please explain that again using a simple example','Show it again with another example!']:
   with self.subTest(message=message):self.assertTrue(classify(message)['followup'])
 def test_unmocked_authored_and_model_paths_remain_distinct(self):
  class Model:
   def __init__(self):self.calls=[]
   async def stream(self,messages):self.calls.append(messages);yield '[MODEL DOUBLE ONLY]'
  with tempfile.TemporaryDirectory() as d:
   model=Model()
   with TestClient(create_app(Settings(database=str(Path(d)/'state.sqlite'),research_online=False,research_scheduler_enabled=False),model)) as c:
    cid=c.post('/api/conversations',json={}).json()['id'];path=f'/api/conversations/{cid}/messages'
    r=c.post(path,json={'message':'Teach me TCP'});self.assertEqual(r.status_code,200);self.assertIn('TCP',r.text);self.assertEqual(model.calls,[])
    r=c.post(path,json={'message':'x.x'});self.assertEqual(r.status_code,200);self.assertEqual(model.calls,[])
    message='new topic: Explain QUIC packet numbering';r=c.post(path,json={'message':message});self.assertEqual(r.status_code,200);self.assertIn('[MODEL DOUBLE ONLY]',r.text);self.assertEqual(len(model.calls),1);self.assertEqual(model.calls[0][-1]['content'],message)

 def test_natural_uncovered_topic_clears_pending_lesson_and_persists(self):
  from mycyberai.adaptive_engine import AdaptiveTeachingEngine
  with tempfile.TemporaryDirectory() as d:
   db=str(Path(d)/'state.sqlite');e=AdaptiveTeachingEngine(db);e.process_turn('s','Teach me Python classes')
   r=e.process_turn('s','let us talk about QUIC packet numbering now');self.assertFalse(r['handled'])
   state=AdaptiveTeachingEngine(db).get_or_create_state('s');self.assertEqual(state['root_topic'],'QUIC packet numbering');self.assertIsNone(state['pending_check_question']);self.assertIsNone(state['sub_concept'])
