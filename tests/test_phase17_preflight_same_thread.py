"""Independent kill-switch challenge. In-process HTTP and disposable SQLite only."""
import ast
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from fastapi import FastAPI
import httpx
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents import routes

class KillSwitchAuthorization(unittest.IsolatedAsyncioTestCase):
    async def test_public_source_credential_cannot_reset_without_authenticated_principal(self):
        # Extract the existing public literal; do not supply any real credential or identity.
        module=ast.parse(Path('mycyberai/unified_agents/controller.py').read_text(encoding='utf-8'))
        method=next(n for n in ast.walk(module) if isinstance(n,ast.FunctionDef) and n.name=='reset_kill_switch')
        check=next(n for n in ast.walk(method) if isinstance(n,ast.Compare) and isinstance(n.left,ast.Name) and n.left.id=='admin_passphrase')
        public_literal=ast.literal_eval(check.comparators[0])[0]
        connect=sqlite3.connect;connections=[]
        def tracked(*args,**kwargs):
            conn=connect(*args,**kwargs);connections.append(conn);return conn
        with tempfile.TemporaryDirectory() as folder:
            old=routes._controller
            # Candidate connections retain their original behavior during the test.
            # Close tracked handles only in teardown to avoid masking the assertion on Windows.
            with patch('sqlite3.connect',side_effect=tracked):
                try:
                    controller=UnifiedAgentController(db_path=str(Path(folder)/'synthetic.sqlite3'))
                    routes._controller=controller;app=FastAPI();app.include_router(routes.router)
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://fixture') as client:
                        controller.trigger_emergency_kill_switch('Independent synthetic safety stop',operator='fixture-owner')
                        before=controller._emergency_kill_engaged
                        response=await client.post('/api/agents/kill-switch/reset',json={'admin_passphrase':public_literal,'operator':'spoofed-admin-label'})
                        after=controller._emergency_kill_engaged
                        print('OBSERVATION '+json.dumps(dict(case='unauthenticated-public-literal-kill-reset',kill_engaged_before=before,response_status=response.status_code,response=response.json(),kill_engaged_after=after,authentication_headers_sent=False,authenticated_principal=False,credential_origin='Public candidate source literal, not a deployment secret',credential_value='REDACTED_PUBLIC_LITERAL',operator_origin='Untrusted request-body string',actual_telegram=False,actual_tool_execution=False,actual_model=False)))
                        self.assertTrue(before)
                        self.assertIn(response.status_code,(401,403),'Public source literals and request-body operator labels must not authorize kill-switch release')
                        self.assertTrue(after,'An unauthenticated reset request must leave the safety stop engaged')
                finally:
                    routes._controller=old
                    for conn in connections:conn.close()

if __name__=='__main__':unittest.main(failfast=True)
