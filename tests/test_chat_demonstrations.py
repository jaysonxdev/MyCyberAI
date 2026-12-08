import json
import tempfile
from pathlib import Path
import unittest
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.supervised import demo_intent,resolve_demo_request

class ChatDemonstrations(unittest.TestCase):
    def test_live_requests_do_not_fall_back_to_model_or_simulation(self):
        from unittest.mock import patch
        from mycyberai.supervised import Supervised
        with patch.object(Supervised,'create',side_effect=AssertionError('No implicit simulation')):
            for message in ('perform a live demonstration of whoami','Can you demonstrate Linux permissions live?',
                            'Run whoami in Kali','Show me live'):
                events=self.send(message)
                self.assertFalse(any(e['type']=='demonstration' for e in events))
                answer=''.join(e.get('content','') for e in events if e['type']=='token')
                self.assertIn('unavailable',answer)
                self.assertIn('No command ran',answer)
                if 'whoami' in message:
                    self.assertEqual(next(e['session'] for e in events if e['type']=='live_teacher')['state'],'BLOCKED')
                legacy=self.c.post('/chat',json={'message':message})
                self.assertIn('Live Kali execution is unavailable',legacy.json()['answer'])
        blocked=self.c.post('/api/supervised/plans',json={'request':'Demonstrate HTTP live'})
        self.assertEqual(blocked.status_code,422)
        resolved=self.c.post('/api/teacher-commands/resolve',json={'request':'Perform a live demonstration of whoami'})
        self.assertEqual(resolved.status_code,409)
        from mycyberai.supervised import live_unavailable_answer
        self.assertIsNone(live_unavailable_answer('Show me a real-world HTTP example'))
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        class Model:
            async def stream(self,messages):yield 'Teacher explanation, no actions.'
        self.app=create_app(Settings(database=str(Path(self.tmp.name)/'test.db')),Model())
        self.c=TestClient(self.app);self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None)
        self.ident=self.c.post('/api/conversations',json={}).json()['id']
    def send(self,message):
        r=self.c.post('/api/conversations/'+self.ident+'/messages',json={'message':message})
        self.assertEqual(r.status_code,200);return [json.loads(line) for line in r.text.splitlines()]
    def demo(self):
        self.send('Explain Linux file permissions.')
        events=self.send('Can you demonstrate that?')
        return next(e['session'] for e in events if e['type']=='demonstration')
    def control(self,row,action,**extra):
        return self.c.post(f'/api/conversations/{self.ident}/demonstrations/{row["id"]}/control',json={'action':action,**extra})
    def test_context_resolution_clarifies_missing_and_unrelated(self):
        for request in ('Can you demonstrate this?','Show me live','Demonstrate using Kali'):
            self.assertTrue(demo_intent(request))
            convo={'messages':[{'role':'user','status':'complete','content':'Explain HTTP requests'}]}
            self.assertEqual(resolve_demo_request(request,convo),'Explain HTTP requests')
        self.assertFalse(demo_intent('What is a demonstration?'))
        events=self.send('Can you demonstrate that?');self.assertFalse(any(e['type']=='demonstration' for e in events))
        self.demo();self.send('Explain the weather')
        events=self.send('Show me live');self.assertFalse(any(e['type']=='demonstration' for e in events))
    def test_inline_plan_approval_state_transcript_and_restore(self):
        row=self.demo();self.assertEqual(row['label'],'SIMULATED');self.assertEqual(row['state'],'DISCONNECTED')
        self.assertEqual(self.control(row,'start').status_code,422)
        for _ in range(4):self.assertEqual(self.control(row,'advance').status_code,200)
        self.assertEqual(self.control(row,'approve',digest='x'*64,consent=True).status_code,422)
        self.assertEqual(self.control(row,'approve',digest=row['digest'],consent=True).status_code,200)
        self.control(row,'start');self.control(row,'step');self.control(row,'pause')
        self.send('Why is least privilege useful?')
        state=self.c.get(f'/api/conversations/{self.ident}/demonstrations/{row["id"]}').json()
        self.assertEqual(state['state'],'PAUSED');self.assertTrue(state['transcript']);self.assertTrue(state['audit'])
        restored=self.c.get('/api/conversations/'+self.ident).json()
        demo=next(m['demonstrations'][0] for m in restored['messages'] if m.get('demonstrations'))
        self.assertEqual(demo['id'],row['id']);self.assertEqual(demo['state'],'PAUSED')
        self.control(row,'take_control');self.assertEqual(self.control(row,'resume').status_code,422)
        self.control(row,'handback');self.assertEqual(self.control(row,'start').status_code,422)
    def test_conversation_binding_deletion_and_live_denial(self):
        row=self.demo();other=self.c.post('/api/conversations',json={}).json()['id']
        self.assertEqual(self.c.post(f'/api/conversations/{other}/demonstrations/{row["id"]}/control',json={'action':'stop'}).status_code,404)
        self.assertEqual(self.c.post('/api/supervised/sessions/'+row['id']+'/live').status_code,403)
        self.assertEqual(self.c.delete('/api/conversations/'+self.ident).status_code,200)
        self.assertEqual(self.c.get(f'/api/conversations/{self.ident}/demonstrations/{row["id"]}').status_code,404)
        self.assertEqual(self.c.get('/api/supervised/sessions/'+row['id']).json()['state'],'STOPPED')

    def test_transcript_failure_rolls_back_progress_but_not_stop(self):
        from unittest.mock import patch
        from mycyberai.supervised import Supervised
        row=self.demo()
        with patch.object(Supervised,'record_chat_snapshot',side_effect=ValueError('Transcript unavailable')):
            self.assertEqual(self.control(row,'advance').status_code,422)
            state=self.c.get(f'/api/conversations/{self.ident}/demonstrations/{row["id"]}').json()
            self.assertEqual(state['state'],'DISCONNECTED')
            self.assertEqual(self.control(row,'stop').status_code,422)
        state=self.c.get(f'/api/conversations/{self.ident}/demonstrations/{row["id"]}').json()
        self.assertEqual(state['state'],'STOPPED');self.assertEqual(state['approved'],'')
