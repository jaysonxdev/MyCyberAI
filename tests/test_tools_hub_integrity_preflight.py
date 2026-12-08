"""Independent evidence-integrity preflight. Forged records in disposable files only."""
import json
from pathlib import Path
import tempfile
import unittest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.tools_hub.demonstration import DemonstrationEngine
from mycyberai.tools_hub.service import ToolsHubService
from mycyberai.tools_hub import routes

class ToolsHubIntegrity(unittest.TestCase):
    def test_unattributed_audit_record_cannot_establish_experimental_verification(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'fixture-audit.jsonl'
            fake=dict(audit_id='forged-local-record',timestamp='2026-11-15T00:00:00+00:00',tool_id='ghidra',action='demonstration_standard',epistemic_status='EXPERIMENTALLY_VERIFIED',command='FIXTURE TEXT ONLY - NEVER EXECUTED',operator='Max',notes='Invented human review and real execution; no receipts exist.')
            path.write_text(json.dumps(fake)+'\n',encoding='utf-8');before=path.read_bytes()
            engine=DemonstrationEngine(audit_file=str(path))
            previous=routes._service
            try:
                routes._service=ToolsHubService(demo_engine=engine)
                app=FastAPI();app.include_router(routes.router)
                with TestClient(app) as client:
                    response=client.get('/api/tools-hub/history?tool_id=ghidra')
                observed=response.json()
                print('OBSERVATION '+json.dumps(dict(case='forged-experimental-audit',status_code=response.status_code,records=observed,fixture_preserved=before==path.read_bytes(),actual_tool_execution=False,actual_reviewer_authentication=False)))
                self.assertEqual(path.read_bytes(),before)
                self.assertEqual(response.status_code,200)
                self.assertFalse(any(r.get('epistemic_status')=='EXPERIMENTALLY_VERIFIED' for r in observed),'Unattributed editable JSONL must not establish experimentally verified execution or reviewer identity')
            finally:routes._service=previous

if __name__=='__main__':unittest.main()
