"""Phase 15 HTTP reports cannot become evidence or cross application boundaries."""
import unittest
from pathlib import Path
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.release_engineering.adapter import attach_release_engineering_to_app

class ReleaseHTTP(unittest.TestCase):
    def client(self):
        app=FastAPI();attach_release_engineering_to_app(app)
        return TestClient(app)
    def test_report_is_not_verification(self):
        with self.client() as client:
            payload=dict(suite_name='claimed',runner_type='python',command='not actually run',duration=1,exit_code=0,total=5,passed=5,failed=0,skipped=0)
            response=client.post('/api/release/test-run/record',json=payload);self.assertEqual(response.status_code,200)
            result=response.json();self.assertEqual(result['verification_status'],'UNVERIFIED_SELF_REPORT')
            self.assertEqual(result['execution_kind'],'REPORTED_NOT_OBSERVED')
            self.assertEqual(result['commit_hash'],'UNVERIFIED_SELF_REPORT_NO_TESTED_REVISION')
            manifest=client.get('/api/release/manifest').json();self.assertFalse(manifest['is_release_approved'])
            self.assertTrue(all(p['pass_count']==0 for p in manifest['phase_records'].values()))
            self.assertTrue(all(not a['verified'] for a in manifest['build_artifacts']))
            self.assertEqual(len(manifest['test_runs']),1)
        with self.client() as other:self.assertEqual(other.get('/api/release/manifest').json()['test_runs'],[])
    def test_invalid_reports(self):
        payload=dict(suite_name='claimed',runner_type='python',command='not run',duration=1,exit_code=0,total=5,passed=5,failed=0,skipped=0)
        with self.client() as client:
            for invalid in [dict(total=4),dict(passed=True),dict(duration=-1),dict(suite_name=''),dict(verified=True)]:
                self.assertEqual(client.post('/api/release/test-run/record',json={**payload,**invalid}).status_code,422)
    def test_rollback_is_only_a_plan(self):
        with self.client() as client:
            result=client.post('/api/release/rollback-dryrun',json=dict(subsystem='config',target_version='v1')).json()
            self.assertEqual(result['execution_mode'],'SIMULATED_PLAN_NOT_EXECUTED');self.assertEqual(result['outcome'],'PLAN_ONLY')
            self.assertFalse(result['actor_authenticated']);self.assertEqual(result['evidence'],[])
            for payload in [dict(subsystem='../../outside',target_version='v1'),dict(subsystem='config',target_version=''),dict(subsystem='config',target_version='../v1')]:
                self.assertEqual(client.post('/api/release/rollback-dryrun',json=payload).status_code,422)
    def test_adapter_idempotent(self):
        app=FastAPI();attach_release_engineering_to_app(app);count=len(app.routes)
        attach_release_engineering_to_app(app);self.assertEqual(len(app.routes),count)
    def test_independent_assertions_identical(self):
        self.assertEqual(Path('tests/test_release_integrity_preflight.py').read_bytes(),Path('docs/master-integration/phase15-preflight/test_release_integrity_preflight.py').read_bytes())

if __name__=='__main__':unittest.main()
