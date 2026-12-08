"""Independent privileged API boundary challenge; no live execution or inference."""
import json
from pathlib import Path
import tempfile
import unittest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.adapter import attach_agents_to_app
from mycyberai.unified_agents import routes
from test_phase15_repair import private_fixture

class PrivilegedModeAuthorization(unittest.TestCase):
    def test_unauthenticated_client_cannot_select_autonomous_mode(self):
        with tempfile.TemporaryDirectory() as parent:
            root=private_fixture(parent);controller=UnifiedAgentController(str(root/'synthetic.sqlite3'))
            previous=routes._controller
            try:
                routes._controller=controller;app=FastAPI();attach_agents_to_app(app)
                before=controller.current_mode.value;before_permission=controller.permission_level.value
                with TestClient(app) as client:
                    response=client.post('/api/agents/mode',json={'mode':'RESEARCHER','operator':'spoofed-admin-label'})
                after=controller.current_mode.value;permission=controller.permission_level.value
                audit=controller.get_recent_audit_receipts(limit=1)
                print('OBSERVATION '+json.dumps(dict(case='unauthenticated-privileged-mode-change',before_mode=before,before_permission=before_permission,response_status=response.status_code,response=response.json(),after_mode=after,after_permission=permission,recorded_operator=audit[0].operator if audit else None,authenticated_principal=False,authorization_headers_sent=False,action_approval_sent=False,actual_model=False,actual_tool_execution=False,actual_network=False)))
                self.assertIn(response.status_code,(401,403),'Selecting a higher-permission autonomous agent mode requires authenticated action authorization; an operator label is not identity')
                self.assertEqual(after,before,'Rejected requests must not mutate the controller mode')
                self.assertEqual(permission,before_permission)
            finally:routes._controller=previous

if __name__=='__main__':unittest.main(failfast=True)
