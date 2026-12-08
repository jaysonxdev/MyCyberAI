"""Combined-app Academy contracts. TestClient/model doubles only; no services or tools."""
import json,sqlite3,tempfile,unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch,AsyncMock
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.academy import attach_academy_to_app,AcademyProgressStore,AcademyService
from mycyberai.academy.curriculum import list_all_lessons
from mycyberai.academy.labs import LAB_FIXTURES
from test_final_teaching import RecordingModel
class AcademyIntegrationTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'db.sqlite')
  self.settings=Settings(database=self.db,research_online=False,research_scheduler_enabled=False,kali_ssh_enabled=False,lab_enabled=False,live_teacher_enabled=False)
  self.model=RecordingModel();self.app=create_app(self.settings,self.model);self.c=TestClient(self.app);self.c.__enter__();self.addCleanup(self.c.__exit__,None,None,None)
 def chat(self,lesson,message,session='academy-test'):
  r=self.c.post('/api/academy/chat',json=dict(lesson_id=lesson,message=message,session_id=session));self.assertEqual(r.status_code,200,r.text);return r.json()
 def test_single_adapter_mount_and_explicit_service_rebind(self):
  original=self.app.state.academy;self.assertIs(attach_academy_to_app(self.app),original)
  replacement=AcademyService(AcademyProgressStore(self.db));self.assertIs(attach_academy_to_app(self.app,service=replacement),replacement)
  def walk(routes):
   for route in routes:
    if getattr(route,'path','').startswith('/api/academy/'):yield (route.path,tuple(sorted(route.methods)))
    nested=getattr(route,'original_router',None)
    if nested is not None:yield from walk(nested.routes)
  routes=list(walk(self.app.routes))
  self.assertEqual(len(routes),9);self.assertEqual(len(set(routes)),9)
  self.chat('linux_shell_and_navigation','x.x');self.assertIn('academy-test',replacement._tutors)
  from fastapi import FastAPI
  conflicting=FastAPI()
  conflicting.get('/api/academy/paths')(lambda: {})
  with self.assertRaises(ValueError):attach_academy_to_app(conflicting,service=replacement)
 def test_navigation_assets_and_csp(self):
  root=self.c.get('/');self.assertEqual(root.status_code,200);self.assertIn('/static/model-manager.js',root.text)
  self.assertIn('href="/static/academy.html"',root.text);self.assertNotIn('onclick="location.href',root.text)
  for path in ['/static/academy.html','/static/academy.js','/static/academy.css']:
   r=self.c.get(path);self.assertEqual(r.status_code,200);self.assertNotIn("unsafe-inline",r.headers['content-security-policy'])
 def test_all_paths_lessons_and_difficulty_content_accessible(self):
  r=self.c.get('/api/academy/paths');self.assertEqual(r.status_code,200);paths=r.json()['paths'];self.assertEqual(len(paths),10)
  ids=[]
  for item in paths:
   path=self.c.get('/api/academy/paths/'+item['id']);self.assertEqual(path.status_code,200);ids.extend(l['id'] for l in path.json()['lessons'])
  self.assertEqual(len(ids),14);self.assertEqual(len(set(ids)),14)
  for lesson in ids:
   for level in ('beginner','intermediate','advanced'):
    r=self.c.get('/api/academy/lessons/'+lesson,params={'difficulty':level});self.assertEqual(r.status_code,200);self.assertEqual(r.json()['active_explanation'],r.json()[level+'_explanation'])
 def test_every_lab_is_inert_and_correctly_graded(self):
  self.assertEqual(len(self.c.get('/api/academy/labs').json()['labs']),12)
  with patch('subprocess.Popen',side_effect=AssertionError('No process execution')),patch('os.system',side_effect=AssertionError('No shell execution')):
   for ident,fixture in LAB_FIXTURES.items():
    r=self.c.get('/api/academy/labs/'+ident);self.assertEqual(r.status_code,200);self.assertIn('NO HOST EXECUTION',r.json()['safety_label']);self.assertIn('SIMULATION',r.json()['simulated_output'])
    body={'fixture_id':ident,'answers':{c.id:c.expected_answer for c in fixture.checks}}
    graded=self.c.post('/api/academy/labs/submit',json=body);self.assertEqual(graded.status_code,200);self.assertTrue(graded.json()['passed']);self.assertEqual(graded.json()['score_percent'],100)
    body['answers']={c.id:'__import__("os").system("not-a-command")' for c in fixture.checks};body['passed']=True
    failed=self.c.post('/api/academy/labs/submit',json=body);self.assertEqual(failed.status_code,200);self.assertFalse(failed.json()['passed'])
  self.assertEqual(self.model.calls,[])
 def test_quiz_progress_and_competency_survive_new_application(self):
  lesson=list_all_lessons()[0];wrong={q.id:(q.correct_index+1)%len(q.options) for q in lesson.quiz}
  r=self.c.post('/api/academy/quiz/submit',json={'lesson_id':lesson.id,'answers':wrong});self.assertFalse(r.json()['passed'])
  r=self.c.post('/api/academy/quiz/submit',json={'lesson_id':lesson.id,'answers':{q.id:q.correct_index for q in lesson.quiz}});self.assertTrue(r.json()['passed']);self.assertTrue(r.json()['earned_competencies'])
  before=self.c.get('/api/academy/progress').json();self.assertGreaterEqual(before['completed_lessons_count'],1);self.assertGreaterEqual(before['earned_competencies_count'],1)
  with TestClient(create_app(self.settings,RecordingModel())) as restarted:
   self.assertEqual(restarted.get('/api/academy/progress').json(),before)
   with closing(sqlite3.connect(self.db)) as db:self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
 def test_three_simplifications_for_every_lesson(self):
  for lesson in list_all_lessons():
   with self.subTest(lesson=lesson.id):
    self.assertGreaterEqual(len(lesson.simplification_levels),3);self.assertEqual(len(set(lesson.simplification_levels[:3])),3)
    for index in range(3):
     r=self.chat(lesson.id,'x.x',lesson.id);self.assertEqual(r['level'],index+1);self.assertIn(lesson.simplification_levels[index],r['response'])
 def test_side_question_return_and_explicit_lesson_selection(self):
  first,second=list_all_lessons()[:2];self.chat(first.id,'x.x');side=self.chat(first.id,'What is a firewall?');self.assertEqual(side['lesson_id'],first.id)
  back=self.chat(first.id,'go back');self.assertEqual(back['action'],'returned_to_bookmark');self.assertEqual(back['lesson_id'],first.id)
  self.chat(first.id,'What is a firewall?');self.chat(second.id,'x.x');back=self.chat(second.id,'go back')
  self.assertEqual(back['lesson_id'],second.id);self.assertNotEqual(back.get('action'),'returned_to_bookmark')
 def test_boundary_denial_and_invalid_resources(self):
  for method,path,body in [('GET','/api/academy/paths',None),('POST','/api/academy/chat',{'message':'x.x'})]:
   r=self.c.request(method,path,json=body,headers={'Origin':'https://untrusted.example'});self.assertEqual(r.status_code,403)
  for path in ['/api/academy/paths/does-not-exist','/api/academy/lessons/does-not-exist','/api/academy/labs/does-not-exist']:self.assertEqual(self.c.get(path).status_code,404)
  self.assertEqual(self.c.post('/api/academy/chat',json={'message':''}).status_code,422)
 def test_academy_does_not_reset_core_lesson_or_model_preference(self):
  sid=self.c.post('/api/conversations',json={'mode':'teacher'}).json()['id'];url='/api/conversations/'+sid+'/messages'
  self.c.post(url,json={'message':'Teach me Python loops'});self.c.post(url,json={'message':'x.x'});before=self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
  with patch.object(self.app.state.model_manager,'list_installed_tags',AsyncMock(return_value=['fixture:latest'])):
   self.assertEqual(self.c.post('/api/models/select',json={'model':'fixture:latest'}).status_code,200)
  self.chat('linux_shell_and_navigation','x.x');after=self.app.state.teaching.adaptive_engine.get_or_create_state(sid)
  self.assertEqual(after,before);self.assertEqual(self.app.state.model_manager.active_model,'fixture:latest')
  with TestClient(create_app(self.settings,RecordingModel())) as restarted:
   self.assertEqual(restarted.app.state.model_manager.active_model,'fixture:latest');self.assertEqual(restarted.app.state.teaching.adaptive_engine.get_or_create_state(sid)['root_topic'],before['root_topic'])
