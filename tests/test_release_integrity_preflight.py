"""Independent Phase15 preflight. Synthetic data only; no subprocess/model/service activation."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.release_engineering.routes import router
from mycyberai.release_engineering.manifest import ReleaseManifestBuilder
from mycyberai.release_engineering.rollback import RollbackManager

class ReleaseIntegrity(unittest.TestCase):
    def observed(self,case,**data):print('OBSERVATION '+json.dumps(dict(case=case,**data)))
    def test_fresh_checklist_cannot_claim_pass_without_receipts(self):
        app=FastAPI();app.include_router(router)
        with TestClient(app) as client:result=client.get('/api/release/checklist').json()
        passed=[item['item_id'] for item in result['items'] if item['status']=='PASS']
        self.observed('unsupported-checklist-pass',passed_items=passed,summary=result['summary'])
        self.assertEqual(passed,[], 'A fresh release checklist needs current evidence before PASS')
    def test_phase_counts_and_artifacts_require_actual_evidence(self):
        builder=ReleaseManifestBuilder();self.assertEqual(builder.orchestrator.run_history,[])
        phases=builder.build_phase_records();artifacts=builder.build_build_artifacts()
        count=sum(p.pass_count for p in phases.values());verified=[a['artifact_id'] for a in artifacts if a.get('verified')]
        self.observed('unsupported-release-evidence',actual_test_runs=0,claimed_passes=count,verified_artifacts=verified)
        self.assertEqual(count,0,'No receipts must not produce invented passing test counts')
        self.assertEqual(verified,[],'Artifact verification needs attributable validation evidence')
    def test_rejected_progress_backup_cannot_destroy_current_progress(self):
        current={'profile_id':'synthetic-learner','progress_map':{'kali-001':{'quiz_score':91,'is_bookmarked':True}}}
        before=copy.deepcopy(current);error=None
        try:RollbackManager().rollback_learning_progress(current,{'profile_id':'synthetic-learner','progress_map':{'invalid':object()}})
        except Exception as failure:error=type(failure).__name__
        self.observed('destructive-progress-rollback',error=error,before=before,after=current)
        self.assertIsNotNone(error);self.assertEqual(current,before,'Invalid backup must leave original progress intact')
    def test_rejected_config_backup_cannot_truncate_current_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'synthetic-config.txt';original='OFFLINE_ONLY=true\n';path.write_text(original)
            error=None
            try:RollbackManager().rollback_application_config(str(path),{'invalid':'not text'})
            except Exception as failure:error=type(failure).__name__
            actual=path.read_text();self.observed('destructive-config-rollback',error=error,before=original,after=actual)
            self.assertIsNotNone(error);self.assertEqual(actual,original,'Invalid snapshot must not truncate current configuration')
