"""Offline repair regressions: real SQLite transactions and deterministic thread interleavings."""
import json,sqlite3,tempfile,threading,unittest
from pathlib import Path
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor,wait,FIRST_COMPLETED
from unittest.mock import patch
from datetime import datetime,timedelta,timezone
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.research_orchestrator.queue import ResearchJobQueue
from mycyberai.research_orchestrator.orchestrator import ResearchOrchestrator
from mycyberai.research_orchestrator.models import JobStatus,HumanReviewStatus,EvidenceConfidence
from mycyberai.research_orchestrator.provenance import compute_report_hash,hash_content
import test_phase12_integration as fixtures
import test_academy_integration as app_fixtures

class QueueRepairTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.db=str(Path(self.temp.name)/'jobs.sqlite');self.q=ResearchJobQueue(self.db);self.o=ResearchOrchestrator(self.q)
 def job(self):return self.q.submit_job('CVE-2024-38077')[0]
 def snapshot(self,j):
  ev=fixtures.evidence();r=fixtures.report(ev);r.job_id=j.job_id;return ev,r
 def test_stale_worker_cannot_commit_after_pause_and_new_claim(self):
  j=self.job();old=self.q.claim(j.job_id);self.o.pause_job(j.job_id);new=self.q.claim(j.job_id);ev,r=self.snapshot(j);self.assertTrue(self.q.save_evidence(j.job_id,{ev.content_hash:ev},new));self.assertFalse(self.q.save_report(j.job_id,r,old));self.assertTrue(self.q.save_report(j.job_id,r,new));self.assertEqual(self.q.get_job(j.job_id).status,JobStatus.COMPLETED)
 def test_expired_lease_recovery_never_auto_executes(self):
  j=self.job();old=self.q.claim(j.job_id)
  with closing(sqlite3.connect(self.db)) as c:c.execute('UPDATE jobs SET lease_until=?',((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),));c.commit()
  fresh=ResearchJobQueue(self.db);self.assertEqual(fresh.get_job(j.job_id).status,JobStatus.FAILED);self.assertFalse(self.q.guard(j.job_id,old));self.assertIsNone(fresh.get_job(j.job_id).report)
 def test_healthy_second_instance_does_not_steal_lease(self):
  j=self.job();token=self.q.claim(j.job_id);other=ResearchJobQueue(self.db);ResearchOrchestrator(other);self.assertIsNone(other.claim(j.job_id));self.assertTrue(self.q.guard(j.job_id,token))
 def test_two_workers_complete_once_without_artificial_stage_failure(self):
  j=self.job();entered=threading.Event();release=threading.Event();original=self.o.planner.plan
  def plan(*a,**kw):entered.set();release.wait(3);return original(*a,**kw)
  with patch.object(self.o.planner,'plan',side_effect=plan) as planner,ThreadPoolExecutor(max_workers=2) as pool:
   first=pool.submit(self.o.execute_job,j.job_id);self.assertTrue(entered.wait(2));second=pool.submit(self.o.execute_job,j.job_id);done,_=wait([second],timeout=2);release.set();first.result();second.result()
  self.assertEqual(planner.call_count,1);self.assertEqual(self.q.get_job(j.job_id).status,JobStatus.COMPLETED)
 def test_tokenless_draft_write_cannot_bypass_running_job(self):
  j=self.job();self.q.claim(j.job_id);_,r=self.snapshot(j)
  with self.assertRaises(ValueError):self.q.save_report(j.job_id,r)
 def test_worker_cannot_commit_against_a_different_evidence_snapshot(self):
  j=self.job();token=self.q.claim(j.job_id);ev,r=self.snapshot(j);self.q.save_evidence(j.job_id,{ev.content_hash:ev},token);r.source_references[0]=ev.model_copy(update={'original_doc_ref':'fabricated-authority'})
  with self.assertRaises(ValueError):self.q.save_report(j.job_id,r,token)
  self.assertIsNone(self.q.get_job(j.job_id).report)
 def test_audit_failure_rolls_back_report_and_completion_together(self):
  j=self.job();token=self.q.claim(j.job_id);ev,r=self.snapshot(j);self.q.save_evidence(j.job_id,{ev.content_hash:ev},token)
  with patch.object(self.q,'_record_audit_raw',side_effect=ValueError('fixture journal failure')),self.assertRaises(ValueError):self.q.save_report(j.job_id,r,token)
  saved=self.q.get_job(j.job_id);self.assertIsNone(saved.report);self.assertEqual(saved.status,JobStatus.RUNNING)
 def test_repeated_migration_preserves_current_review_and_evidence(self):
  j=self.o.submit_and_execute('CVE-2024-38077');j=self.o.approve_report(j.job_id,'local-owner',expected_hash=j.report.report_hash);before=j.report.model_dump()
  for _ in range(3):self.assertEqual(ResearchJobQueue(self.db).get_job(j.job_id).report.model_dump(),before)
 def test_cancelled_completed_report_has_no_current_approval(self):
  j=self.o.submit_and_execute('CVE-2024-38077');self.o.approve_report(j.job_id,'owner',expected_hash=j.report.report_hash);j=self.o.cancel_job(j.job_id);self.assertEqual(j.status,JobStatus.CANCELLED);self.assertNotEqual(j.report.review_status,HumanReviewStatus.APPROVED)
  with self.assertRaises(ValueError):self.o.approve_report(j.job_id,'owner',expected_hash=j.report.report_hash)
 def test_empty_report_can_be_rejected_but_never_approved(self):
  j=self.o.submit_and_execute('CVE-2099-95001');self.assertEqual(j.report.findings,[])
  with self.assertRaises(ValueError):self.o.approve_report(j.job_id,'owner',expected_hash=j.report.report_hash)
  self.assertEqual(self.o.reject_report(j.job_id,'owner','No evidence').report.review_status,HumanReviewStatus.REJECTED)
 def test_queue_storage_quota_is_enforced(self):
  with patch('mycyberai.research_orchestrator.queue.MAX_QUEUE_JOBS',1):
   self.q.submit_job('first fixture')
   with self.assertRaises(ValueError):self.q.submit_job('second fixture')
 def test_event_quota_failure_does_not_mutate_state(self):
  j=self.job()
  with patch('mycyberai.research_orchestrator.queue.MAX_JOB_EVENTS',1),self.assertRaises(ValueError):self.q.request_cancel(j.job_id)
  self.assertEqual(self.q.get_job(j.job_id).status,JobStatus.QUEUED)
 def test_malformed_report_is_quarantined_without_losing_raw_data(self):
  j=self.o.submit_and_execute('CVE-2024-38077')
  with closing(sqlite3.connect(self.db)) as c:c.execute('UPDATE jobs SET report_json=? WHERE job_id=?',('{not-json',j.job_id));c.commit()
  saved=self.q.get_job(j.job_id);self.assertEqual(saved.status,JobStatus.FAILED);self.assertIsNone(saved.report);self.assertIn('retained',saved.error_message)
  with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('SELECT report_json FROM jobs WHERE job_id=?',(j.job_id,)).fetchone()[0],'{not-json')
 def test_legacy_audit_is_preserved_but_not_authenticated(self):
  path=str(Path(self.temp.name)/'legacy.sqlite')
  with closing(sqlite3.connect(path)) as c:c.execute('CREATE TABLE audit_log(event_id TEXT PRIMARY KEY,job_id TEXT,actor TEXT NOT NULL,action TEXT NOT NULL,details_json TEXT,timestamp TEXT NOT NULL)');c.execute("INSERT INTO audit_log VALUES('old','old-job','reviewed-name','review','{}','2020')");c.commit()
  q=ResearchJobQueue(path);event=q.get_audit_trail()[0];self.assertEqual(event.actor,'reviewed-name');self.assertEqual(event.details['integrity_scope'],'LEGACY_UNVERIFIED')
  with closing(sqlite3.connect(path)) as c:c.execute("UPDATE audit_log SET actor='changed'");c.commit()
  with self.assertRaises(ValueError):ResearchJobQueue(path)
 def test_raw_whitespace_changes_evidence_digest(self):self.assertNotEqual(hash_content('a'),hash_content(' a '))

 def test_cancel_malformed_data_preserves_denial_state(self):
  j=self.o.submit_and_execute('CVE-2024-38077')
  with closing(sqlite3.connect(self.db)) as c:c.execute('UPDATE jobs SET report_json=? WHERE job_id=?',('{bad',j.job_id));c.commit()
  result=self.o.cancel_job(j.job_id);self.assertEqual(result.status,JobStatus.CANCELLED);self.assertTrue(result.cancel_requested)

 def test_conflict_claims_must_match_cited_text_not_just_source_ids(self):
  from mycyberai.research_orchestrator.models import ContradictionRecord
  from mycyberai.research_orchestrator.provenance import validate_report_citations
  ev=fixtures.evidence();r=fixtures.report(ev);r.conflicting_evidence=[ContradictionRecord(topic='fake',claim_a='Invented fact',claim_b='Another invented fact',source_a_ref=ev.source_id,source_b_ref=ev.source_id,resolution_or_uncertainty='unknown')]
  self.assertTrue(validate_report_citations(r,{ev.content_hash:ev}))
 def test_shared_cve_timeline_is_not_an_exposure_contradiction(self):
  from mycyberai.research_orchestrator.agents import ContradictionDetectorAgent
  a=fixtures.evidence(source_id='timeline',excerpt='CVE-2099-95001 was entered on a local timeline.')
  b=fixtures.evidence(source_id='scope',excerpt='CVE-2099-95001: By default the role is NOT enabled.')
  self.assertEqual(ContradictionDetectorAgent().detect([a,b]),[])

 def test_known_local_cve_queries_complete_with_unverified_or_simulated_findings(self):
  for question in ['CVE-2024-38077','CVE-2023-38606','CVE-2024-21413','CVE-2023-4863','CVE-2021-44228']:
   with self.subTest(question=question):
    j=self.o.submit_and_execute(question);self.assertEqual(j.status,JobStatus.COMPLETED,j.error_message);self.assertTrue(j.report.findings);self.assertTrue(all(f.confidence!=EvidenceConfidence.CONFIRMED_FACT for f in j.report.findings))

class ApiRepairTests(unittest.TestCase):
 setUp=app_fixtures.AcademyIntegrationTests.setUp
 def create(self):return self.c.post('/api/research/jobs',json={'research_question':'CVE-2024-38077'}).json()
 def test_http_approval_requires_exact_displayed_digest(self):
  j=self.create();path='/api/research/jobs/'+j['job_id']+'/approve';self.assertEqual(self.c.post(path,json={'reviewer_id':'owner'}).status_code,409)
  self.assertEqual(self.c.post(path,json={'reviewer_id':'owner','expected_report_hash':'0'*64}).status_code,409)
  r=self.c.post(path,json={'reviewer_id':'owner','expected_report_hash':j['report']['report_hash'],'expected_review_version':j['report']['review_version']});self.assertEqual(r.status_code,200,r.text);self.assertEqual(r.json()['report']['review_status'],'APPROVED')
 def test_old_approval_cannot_reactivate_a_rejected_report(self):
  j=self.create();path='/api/research/jobs/'+j['job_id'];body={'reviewer_id':'owner','expected_report_hash':j['report']['report_hash'],'expected_review_version':j['report']['review_version']}
  self.assertEqual(self.c.post(path+'/approve',json=body).status_code,200);self.assertEqual(self.c.post(path+'/reject',json={'reviewer_id':'owner','notes':'Revoke local review'}).status_code,200)
  self.assertEqual(self.c.post(path+'/approve',json=body).status_code,409);self.assertEqual(self.c.get(path).json()['report']['review_status'],'REJECTED')
 def test_catalog_declared_labels_do_not_become_current_confirmation(self):
  records=self.c.get('/api/research/evidence').json();self.assertTrue(all(r['confidence']!='CONFIRMED_FACT' for r in records));self.assertTrue(any(r['declared_confidence']=='CONFIRMED_FACT' for r in records))
  findings=self.create()['report']['findings'];self.assertTrue(all(f['claim_kind']=='LOCAL_SOURCE_QUOTATION' and f['confidence']=='UNVERIFIED_HYPOTHESIS' for f in findings))
 def test_report_restart_preserves_exact_content_and_review(self):
  j=self.create();path='/api/research/jobs/'+j['job_id'];self.c.post(path+'/approve',json={'reviewer_id':'owner','expected_report_hash':j['report']['report_hash'],'expected_review_version':j['report']['review_version']});before=self.c.get(path).json()['report']
  with TestClient(create_app(self.settings,self.model)) as c:self.assertEqual(c.get(path).json()['report'],before)
 def test_missing_jobs_and_bad_json_fail_without_server_error(self):
  self.assertEqual(self.c.post('/api/research/jobs',content='{not-json',headers={'Content-Type':'application/json'}).status_code,422)
  self.assertEqual(self.c.get('/api/research/jobs/not-there').status_code,404)
 def test_publication_and_model_execution_remain_absent(self):
  for path in ['/api/research/publish','/api/research/execute','/api/research/scrape']:self.assertEqual(self.c.post(path,json={}).status_code,404)
  self.assertEqual(self.model.calls,[])
