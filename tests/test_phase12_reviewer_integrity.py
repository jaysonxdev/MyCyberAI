"""Reviewer integrity: disposable SQLite, no external services or model inference."""
import json, sqlite3, tempfile, threading, unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from mycyberai.research_orchestrator.queue import ResearchJobQueue
from mycyberai.research_orchestrator.orchestrator import ResearchOrchestrator
from mycyberai.research_orchestrator.models import HumanReviewStatus

class ReviewerIntegrityTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'jobs.sqlite');self.q=ResearchJobQueue(self.db);self.o=ResearchOrchestrator(self.q)
 def approved(self):
  j=self.o.submit_and_execute('CVE-2024-38077');self.o.approve_report(j.job_id,'reviewer-A',expected_hash=j.report.report_hash,expected_review_version=j.report.review_version);return self.q.get_job(j.job_id)
 def raw(self,j):
  with closing(sqlite3.connect(self.db)) as c:return json.loads(c.execute('SELECT report_json FROM jobs WHERE job_id=?',(j.job_id,)).fetchone()[0])
 def replace(self,j,raw):
  with closing(sqlite3.connect(self.db)) as c:c.execute('UPDATE jobs SET report_json=? WHERE job_id=?',(json.dumps(raw),j.job_id));c.commit()
 def test_review_metadata_tampering_cannot_silently_preserve_approval(self):
  j=self.approved();raw=self.raw(j);raw['reviewer_id']='forged-reviewer';self.replace(j,raw)
  self.assertNotEqual(self.q.get_job(j.job_id).report.review_status,HumanReviewStatus.APPROVED)
  self.assertEqual(self.raw(j)['reviewer_id'],'forged-reviewer')
 def test_replacement_requires_new_review_and_records_new_actor(self):
  j=self.approved();r=j.report;self.o.approve_report(j.job_id,'reviewer-B',expected_hash=r.report_hash,expected_review_version=r.review_version)
  saved=self.q.get_job(j.job_id);self.assertEqual(saved.report.reviewer_id,'reviewer-B');self.assertEqual(saved.report.review_status,HumanReviewStatus.APPROVED);self.assertGreater(saved.report.review_version,r.review_version)
  event=[e for e in saved.audit_events if e.action=='report_reviewed'][-1];self.assertEqual(event.actor,'reviewer-B');self.assertEqual(event.details['reviewed_at'],saved.report.reviewed_at)
 def test_blank_and_malformed_stored_metadata(self):
  j=self.approved();original=self.raw(j)
  for key,value in [('reviewer_id',''),('reviewer_id','  '),('reviewer_id',None),('reviewer_id',{}),('reviewed_at','bad'),('reviewed_at',None),('review_notes','forged'),('review_version',0),('review_status','REJECTED')]:
   with self.subTest(key=key,value=value):
    raw=dict(original);raw[key]=value;self.replace(j,raw);saved=self.q.get_job(j.job_id);self.assertTrue(saved.report is None or saved.report.review_status!=HumanReviewStatus.APPROVED)
 def test_invalid_new_reviewer_rolls_back(self):
  j=self.approved();original=self.raw(j)
  for name in ['', '   ', 'name\nforged', 'name\x00', 'x'*129, None, 7]:
   with self.subTest(name=name),self.assertRaises(ValueError):self.o.approve_report(j.job_id,name)
  self.assertEqual(self.raw(j),original)
 def test_report_mutation_invalidates_approval(self):
  j=self.approved();raw=self.raw(j);raw['executive_summary']='Changed after approval';self.replace(j,raw);self.assertNotEqual(self.q.get_job(j.job_id).report.review_status,HumanReviewStatus.APPROVED)
 def test_old_snapshot_replay_after_new_review(self):
  j=self.approved();old=self.raw(j);self.o.reject_report(j.job_id,'reviewer-B','Needs review');self.replace(j,old)
  saved=self.q.get_job(j.job_id);self.assertNotEqual(saved.report.review_status,HumanReviewStatus.APPROVED)
  with self.assertRaises(ValueError):self.o.approve_report(j.job_id,'reviewer-C',expected_hash=old['report_hash'],expected_review_version=old['review_version'])
 def test_restart_accepts_bound_review_but_not_tampered_review(self):
  j=self.approved();fresh=ResearchJobQueue(self.db);self.assertEqual(fresh.get_job(j.job_id).report.review_status,HumanReviewStatus.APPROVED)
  raw=self.raw(j);raw['reviewer_id']='forged';self.replace(j,raw);fresh=ResearchJobQueue(self.db);self.assertNotEqual(fresh.get_job(j.job_id).report.review_status,HumanReviewStatus.APPROVED)
 def test_concurrent_review_compare_and_swap(self):
  j=self.o.submit_and_execute('CVE-2024-38077');barrier=threading.Barrier(2)
  def approve(name):
   other=ResearchOrchestrator(ResearchJobQueue(self.db));barrier.wait(3)
   try:other.approve_report(j.job_id,name,expected_hash=j.report.report_hash,expected_review_version=j.report.review_version);return True
   except ValueError:return False
  with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(approve,['A','B']))
  self.assertEqual(sorted(results),[False,True]);saved=self.q.get_job(j.job_id);self.assertEqual(saved.report.review_status,HumanReviewStatus.APPROVED);self.assertEqual(len([e for e in saved.audit_events if e.action=='report_reviewed']),1)
 def test_audit_actor_tamper_fails_closed(self):
  j=self.approved()
  with closing(sqlite3.connect(self.db)) as c:c.execute("UPDATE audit_log SET actor='forged' WHERE action='report_reviewed'");c.commit()
  with self.assertRaises(ValueError):self.q.get_job(j.job_id)
 def test_lifecycle_and_revision_change_invalidate(self):
  for column,value in [('revision',999),('status','PAUSED'),('cancel_requested',1),('expires_at','2000-01-01T00:00:00+00:00')]:
   with self.subTest(column=column):
    self.setUp();j=self.approved()
    with closing(sqlite3.connect(self.db)) as c:c.execute('UPDATE jobs SET '+column+'=? WHERE job_id=?',(value,j.job_id));c.commit()
    self.assertNotEqual(self.q.get_job(j.job_id).report.review_status,HumanReviewStatus.APPROVED)
 def test_failed_audit_write_rolls_back_review(self):
  from unittest.mock import patch
  j=self.approved();original=self.raw(j)
  with patch.object(self.q,'_record_audit_raw',side_effect=ValueError('audit unavailable')),self.assertRaises(ValueError):self.o.approve_report(j.job_id,'reviewer-B')
  self.assertEqual(self.raw(j),original)
 def test_legacy_review_without_binding_needs_review(self):
  j=self.approved()
  self.q.record_audit(j.job_id,'reviewer-A','report_reviewed',{'decision':'APPROVED','report_hash':j.report.report_hash,'review_version':j.report.review_version})
  self.assertNotEqual(self.q.get_job(j.job_id).report.review_status,HumanReviewStatus.APPROVED)

class ReviewerApiTests(unittest.TestCase):
 from test_academy_integration import AcademyIntegrationTests
 setUp=AcademyIntegrationTests.setUp
 def test_api_reload_list_and_detail_never_cache_tampered_approval(self):
  j=self.c.post('/api/research/jobs',json={'research_question':'CVE-2024-38077'}).json();path='/api/research/jobs/'+j['job_id'];r=j['report']
  approved=self.c.post(path+'/approve',json={'reviewer_id':'A','expected_report_hash':r['report_hash'],'expected_review_version':r['review_version']});self.assertEqual(approved.status_code,200);self.assertEqual(approved.headers['cache-control'],'no-store')
  queue=self.c.app.state.research_orchestrator.queue
  with closing(sqlite3.connect(queue.db_path)) as c:
   raw=json.loads(c.execute('SELECT report_json FROM jobs WHERE job_id=?',(j['job_id'],)).fetchone()[0]);raw['reviewer_id']='B';c.execute('UPDATE jobs SET report_json=? WHERE job_id=?',(json.dumps(raw),j['job_id']));c.commit()
  for url in [path,'/api/research/jobs']:
   response=self.c.get(url);self.assertEqual(response.status_code,200);self.assertEqual(response.headers['cache-control'],'no-store');data=response.json();data=data[0] if isinstance(data,list) else data;self.assertEqual(data['report']['review_status'],'CHANGES_REQUESTED')
