"""Real SQLite / synthetic attestation tests; no inference or human-identity verification."""
import json,sqlite3,tempfile,threading,unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.model_training.registry import ModelRegistry,evaluation_digest
from mycyberai.model_training.models import ModelRegistryRecord,ApprovalStatus
from mycyberai.model_training.adapter import attach_training_to_app
from mycyberai.model_training import routes
from phase13_evidence_fixtures import ARTIFACT,receipt,verify_fixture,evaluated

class GovernanceRepairTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.db=str(Path(self.tmp.name)/'registry.sqlite');self.r=ModelRegistry(self.db,evaluation_verifier=verify_fixture);self.m=self.r.register_model(ModelRegistryRecord(model_id='fixture',base_model='synthetic',version='1',artifact_sha256=ARTIFACT))
 def approve(self,registry=None):
  r=registry or self.r;m=r.get_model(self.m.model_id);r.approve_model(m.model_id,'local-label','Synthetic governance fixture only',m.revision,m.evaluation_digest)
 def test_valid_bound_review_and_restart(self):
  evaluated(self.r,self.m.model_id);self.approve();fresh=ModelRegistry(self.db,evaluation_verifier=verify_fixture);self.assertEqual(fresh.get_model(self.m.model_id).approval_status,ApprovalStatus.APPROVED);self.assertIn('NOT MODEL ACTIVATION',fresh.get_model(self.m.model_id).approval_scope)
 def test_missing_verifier_fails_closed_on_reload(self):
  evaluated(self.r,self.m.model_id);self.approve();self.assertEqual(ModelRegistry(self.db).get_model(self.m.model_id).approval_status,ApprovalStatus.DRAFT)
 def test_untrusted_attestation_is_rejected(self):
  report=receipt(self.m);report.attestation='source-label-NVD-is-not-proof'
  with self.assertRaises(ValueError):self.r.attach_evaluation(self.m.model_id,report)
  self.assertEqual(self.r.get_model(self.m.model_id).approval_status,ApprovalStatus.DRAFT)
 def test_wrong_identity_version_artifact_and_lineage_are_rejected(self):
  for key,value in [('model_id','other'),('model_version','2'),('artifact_sha256','f'*64),('identity_digest','a'*64)]:
   with self.subTest(key=key):
    report=receipt(self.m);setattr(report,key,value)
    with self.assertRaises(ValueError):self.r.attach_evaluation(self.m.model_id,report)
 def test_changed_receipt_digest_and_scores_are_rejected(self):
  for change in ['digest','aggregate','samples']:
   with self.subTest(change=change):
    report=receipt(self.m)
    if change=='digest':report.evidence_digest='0'*64
    elif change=='aggregate':report.overall_score=0
    else:report.sample_results=[]
    with self.assertRaises(ValueError):self.r.attach_evaluation(self.m.model_id,report)
 def test_mock_cannot_authorize_even_with_digest_and_reviewer(self):
  report=receipt(self.m);report.evaluation_mode='MOCK_REFERENCE';report.actual_inference=False;report.attestation=None;report.evidence_digest=evaluation_digest(report);self.r.attach_evaluation(self.m.model_id,report)
  with self.assertRaises(ValueError):self.approve()
 def test_old_evaluation_revision_cannot_replace_newer_receipt(self):
  report=receipt(self.m);self.r.attach_evaluation(self.m.model_id,report)
  with self.assertRaises(ValueError):self.r.attach_evaluation(self.m.model_id,report)
 def test_replacement_invalidates_prior_review(self):
  evaluated(self.r,self.m.model_id);old=self.r.get_model(self.m.model_id);self.approve();evaluated(self.r,self.m.model_id);new=self.r.get_model(self.m.model_id);self.assertEqual(new.approval_status,ApprovalStatus.EVALUATED);self.assertIsNone(new.reviewed_by)
  with self.assertRaises(ValueError):self.r.approve_model(new.model_id,'label','old snapshot',old.revision,old.evaluation_digest)
 def test_rejection_and_old_approval_cannot_replay(self):
  evaluated(self.r,self.m.model_id);old=self.r.get_model(self.m.model_id);self.approve();self.r.reject_model(old.model_id,'label','Revoke')
  with self.assertRaises(ValueError):self.r.approve_model(old.model_id,'label','Replay',old.revision,old.evaluation_digest)
  self.assertEqual(self.r.get_model(old.model_id).approval_status,ApprovalStatus.REJECTED)
 def test_concurrent_approvals_use_one_revision(self):
  evaluated(self.r,self.m.model_id);m=self.r.get_model(self.m.model_id);barrier=threading.Barrier(2)
  def approve(name):
   r=ModelRegistry(self.db,evaluation_verifier=verify_fixture);barrier.wait(3)
   try:r.approve_model(m.model_id,name,'synthetic fixture',m.revision,m.evaluation_digest);return True
   except ValueError:return False
  with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(approve,['A','B']))
  self.assertEqual(sorted(results),[False,True]);self.assertEqual(len([e for e in self.r.audit_trail() if e['action']=='review']),1)
 def test_audit_write_failure_rolls_back_approval(self):
  evaluated(self.r,self.m.model_id)
  with patch.object(self.r,'_audit',side_effect=ValueError('unavailable')),self.assertRaises(ValueError):self.approve()
  self.assertEqual(self.r.get_model(self.m.model_id).approval_status,ApprovalStatus.EVALUATED)
 def test_raw_reviewer_tamper_invalidates_display_and_preserves_forensic_bytes(self):
  evaluated(self.r,self.m.model_id);self.approve()
  with closing(sqlite3.connect(self.db)) as c:c.execute("UPDATE models SET reviewed_by='forged'");c.commit()
  self.assertEqual(ModelRegistry(self.db,evaluation_verifier=verify_fixture).get_model(self.m.model_id).approval_status,ApprovalStatus.DRAFT)
  with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('SELECT reviewed_by FROM models').fetchone()[0],'forged')
 def test_audit_tamper_is_detected(self):
  evaluated(self.r,self.m.model_id);self.approve()
  with closing(sqlite3.connect(self.db)) as c:c.execute("UPDATE model_audit SET payload='{}' WHERE action='review'");c.commit()
  with self.assertRaises(ValueError):self.r.get_model(self.m.model_id)
 def test_repeated_initialization_preserves_approved_binding(self):
  evaluated(self.r,self.m.model_id);self.approve();before=self.r.audit_trail()
  for _ in range(3):self.assertEqual(ModelRegistry(self.db,evaluation_verifier=verify_fixture).get_model(self.m.model_id).approval_status,ApprovalStatus.APPROVED)
  self.assertEqual(self.r.audit_trail(),before)
 def test_untrusted_rollback_target_is_not_returned(self):
  other=self.r.register_model(ModelRegistryRecord(model_id='other',base_model='fixture',version='2',rollback_reference=self.m.model_id));self.assertIsNone(self.r.rollback_model(other.model_id))
 def test_legacy_approved_record_is_not_silently_trusted_or_destroyed(self):
  with closing(sqlite3.connect(self.db)) as c:c.execute("UPDATE models SET approval_status='APPROVED',reviewed_by='legacy-label'");c.commit()
  fresh=ModelRegistry(self.db);self.assertEqual(fresh.get_model(self.m.model_id).approval_status,ApprovalStatus.DRAFT)
  with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('SELECT approval_status FROM models').fetchone()[0],'APPROVED')
 def test_invalid_labels_never_authorize(self):
  evaluated(self.r,self.m.model_id)
  for label in [None,'','  ','a\nb','x'*129]:
   with self.subTest(label=label),self.assertRaises(ValueError):self.r.approve_model(self.m.model_id,label,'notes')
 def test_api_uses_current_digest_and_revision_and_does_not_cache(self):
  evaluated(self.r,self.m.model_id);m=self.r.get_model(self.m.model_id)
  with patch.object(routes,'model_registry',self.r):
   app=FastAPI();attach_training_to_app(app)
  with TestClient(app) as c:
   path=f'/api/training/models/{m.model_id}';body={'reviewer':'label','notes':'Synthetic fixture','expected_revision':m.revision,'expected_evaluation_digest':m.evaluation_digest};first=c.post(path+'/approve',json=body);self.assertEqual(first.status_code,200,first.text);self.assertEqual(first.headers['cache-control'],'no-store');self.assertEqual(c.post(path+'/approve',json=body).status_code,409)

 def test_persisted_evaluated_snapshot_cannot_replay_after_rejection(self):
  evaluated(self.r,self.m.model_id);old=self.r.get_model(self.m.model_id)
  with closing(sqlite3.connect(self.db)) as c:
   c.row_factory=sqlite3.Row;snapshot=dict(c.execute('SELECT * FROM models').fetchone())
  self.approve();self.r.reject_model(self.m.model_id,'label','Revoke')
  with closing(sqlite3.connect(self.db)) as c:
   fields=[k for k in snapshot if k!='model_id'];c.execute('UPDATE models SET '+','.join(k+'=?' for k in fields)+' WHERE model_id=?',[snapshot[k] for k in fields]+[snapshot['model_id']]);c.commit()
  self.assertEqual(self.r.get_model(self.m.model_id).approval_status,ApprovalStatus.DRAFT)
  with self.assertRaises(ValueError):self.r.approve_model(old.model_id,'label','replay',old.revision,old.evaluation_digest)

 def test_independently_valid_other_identity_receipts_cannot_attach(self):
  for change in [{'model_id':'other'}, {'version':'2'}, {'artifact_sha256':'f'*64}, {'dataset_lineage':{'dataset':'other'}}]:
   with self.subTest(change=change):
    other=self.m.model_copy(update=change);report=receipt(other);self.assertTrue(verify_fixture(report))
    with self.assertRaises(ValueError):self.r.attach_evaluation(self.m.model_id,report)
 def test_expired_and_future_signed_evidence_fails_closed(self):
  import datetime,hashlib,hmac
  from phase13_evidence_fixtures import KEY
  for days in [-2,2]:
   with self.subTest(days=days):
    report=receipt(self.m);report.evaluated_at=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=days)).isoformat();report.evidence_digest=evaluation_digest(report);report.attestation=hmac.new(KEY,report.evidence_digest.encode(),hashlib.sha256).hexdigest();self.assertTrue(verify_fixture(report))
    with self.assertRaises(ValueError):self.r.attach_evaluation(self.m.model_id,report)
