"""In-process application/gateway/queue integration; no sockets or native execution."""
import asyncio
import json
import os
from pathlib import Path
import ssl
import tempfile
import time
import unittest
from unittest.mock import patch
import httpx
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.inference.connection import GatewayConnection
from mycyberai.inference.gateway import GatewayServerConfig,create_gateway
from mycyberai.kali_framework.authority import SimulationAuthority
from mycyberai.kali_framework.inventory import import_status
from mycyberai.kali_framework.service import ToolLearning
from test_kali_learning_framework import SNAPSHOT,SCOPE,KEY

TOKEN='SYNTHETIC_GATEWAY_ONLY_'+'x'*40
DIGEST='a'*64

class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.settings=Settings(database=str(Path(self.tmp.name)/'chat.sqlite3'),archb_gateway_enabled=True)
        self.auth=SimulationAuthority(KEY)
        self.learning=ToolLearning(self.settings.database,authority=self.auth)
        self.connection=GatewayConnection('https://127.0.0.1:44999',TOKEN,DIGEST,ssl.create_default_context())
        self.calls=[];self.real_client=httpx.AsyncClient
        def upstream(req):
            self.calls.append(req)
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            return httpx.Response(200,json={'model':'qwen2.5:7b','done':True,'done_reason':'stop','message':{'role':'assistant','content':'SYNTHETIC weak references do not keep an object alive.'}})
        self.gateway=create_gateway(GatewayServerConfig('127.0.0.1',TOKEN,DIGEST),upstream_transport=httpx.MockTransport(upstream))
        def client(**kw):
            kw.setdefault('transport',httpx.ASGITransport(app=self.gateway))
            return self.real_client(**kw)
        self.addCleanup(patch.stopall)
        patch('mycyberai.inference.connection.httpx.AsyncClient',side_effect=client).start()
    def app(self,learning=None):
        return create_app(self.settings,inference_gateway=self.connection,tool_framework=learning or self.learning)
    def provision(self):import_status(self.learning.knowledge,SNAPSHOT)
    def test_teaching_gateway_and_simulation_share_persistent_application(self):
        with patch('subprocess.Popen') as execute:
            app=self.app()
            with TestClient(app,base_url='http://127.0.0.1') as client:
                self.provision()
                ident=client.post('/api/conversations',json={'mode':'serious'}).json()['id']
                answer=client.post('/api/conversations/'+ident+'/messages',json={'message':'Explain Python weak references with an example.'})
                self.assertEqual(answer.status_code,200);self.assertIn('SYNTHETIC weak references',answer.text)
                history=client.get('/api/conversations/'+ident).json()['messages']
                self.assertEqual(client.get('/kali-learning').status_code,200)
                lesson=client.get('/api/kali-learning/tools/coreutils').json()
                self.assertEqual(lesson['lesson']['package'],'coreutils')
                proposed=client.post('/api/kali-learning/proposals',json={'profile_id':'simulation.identity.v1','scope':SCOPE}).json()
                ticket=self.auth.issue(proposed,time.time())
                self.assertEqual(client.post('/api/kali-learning/tasks/'+proposed['id']+'/start',json={'ticket':ticket}).status_code,200)
                for _ in range(100):
                    result=client.get('/api/kali-learning/tasks/'+proposed['id']).json()
                    if result['status']=='COMPLETED':break
                    client.portal.call(asyncio.sleep,0.01)
                self.assertEqual(result['status'],'COMPLETED');self.assertEqual(result['evidence_kind'],'SYNTHETIC')
                self.assertEqual(client.get('/api/conversations/'+ident).json()['messages'],history)
                self.assertNotIn('mac',json.dumps(result));self.assertFalse(app.state.tool_learning.active)
            restored=ToolLearning(self.settings.database,authority=self.auth)
            with TestClient(self.app(restored),base_url='http://127.0.0.1') as client:
                self.assertEqual(client.get('/api/conversations/'+ident).json()['messages'],history)
                self.assertEqual(client.get('/api/kali-learning/tasks/'+proposed['id']).json()['status'],'COMPLETED')
                self.assertEqual(client.post('/api/kali-learning/tasks/'+proposed['id']+'/start',json={'ticket':ticket}).status_code,403)
            execute.assert_not_called()
        self.assertTrue(self.calls)
    def test_default_gate_exposes_no_new_routes(self):
        app=create_app(self.settings,inference_gateway=self.connection)
        self.assertFalse(any(path.startswith('/api/kali-learning') for path in app.openapi()['paths']))
    def test_mixed_database_or_execution_flags_rejected(self):
        bad=ToolLearning(Path(self.tmp.name)/'other.sqlite3')
        with self.assertRaises(ValueError):self.app(bad)
        with self.assertRaises(ValueError):
            create_app(Settings(database=self.settings.database,lab_enabled=True),tool_framework=self.learning)
    def test_unsigned_native_and_extra_commands_rejected_without_mutation(self):
        app=self.app()
        with TestClient(app,base_url='http://127.0.0.1') as client:
            self.provision()
            bad=client.post('/api/kali-learning/proposals',json={'profile_id':'simulation.identity.v1','scope':SCOPE,'argv':['sh','-c','anything']})
            self.assertEqual(bad.status_code,422)
            item=client.post('/api/kali-learning/proposals',json={'profile_id':'native.whoami.v1','scope':{'kind':'local_lab_unverified','id':'lab'}}).json()
            self.assertEqual(client.post('/api/kali-learning/tasks/'+item['id']+'/start',json={'ticket':{}}).status_code,403)
            self.assertEqual(client.get('/api/kali-learning/tasks/'+item['id']).json()['status'],'PROPOSED')
            self.assertEqual(client.get('/api/kali-learning/tools/coreutils?confusion=4').status_code,422)
        self.assertFalse(self.calls)
    def test_existing_emergency_stop_still_engages_if_queue_storage_fails(self):
        app=self.app()
        with TestClient(app,base_url='http://127.0.0.1') as client:
            with patch.object(self.learning.tasks,'engage_stop',side_effect=OSError('synthetic disk fault')):
                client.portal.call(app.state.intelligence.engine.kill,True)
            self.assertTrue(app.state.intelligence.repository.killed());self.assertTrue(self.learning.faulted)
    def test_emergency_stop_survives_application_recreation(self):
        app=self.app()
        with TestClient(app,base_url='http://127.0.0.1') as client:
            client.portal.call(app.state.intelligence.engine.kill,True)
        restored=ToolLearning(self.settings.database,authority=self.auth)
        with TestClient(self.app(restored),base_url='http://127.0.0.1') as client:
            self.assertTrue(restored.tasks.stopped());self.assertTrue(client.app.state.intelligence.repository.killed())
        self.assertFalse(self.calls)
    def test_inventory_and_model_output_do_not_register_native_authority(self):
        self.learning.initialize();self.provision()
        proposed=self.learning.propose('native.whoami.v1',{'kind':'local_lab_unverified','id':'owned-label'})
        with self.assertRaises(PermissionError):self.learning.submit(proposed['id'],{'owner':'admin','verified':True})
        # The unmodified supervisor's dedicated regression suite covers every token shape.
        self.assertFalse(self.learning.result(proposed['id'])['plan']['native_execution_enabled'])
    def test_stop_route_engages_global_stop_and_denies_new_proposals(self):
        app=self.app()
        with TestClient(app,base_url='http://127.0.0.1') as client:
            self.provision()
            response=client.post('/api/kali-learning/emergency-stop',json={})
            self.assertEqual(response.status_code,200);self.assertTrue(response.json()['stopped'])
            self.assertTrue(app.state.intelligence.repository.killed())
            self.assertEqual(client.post('/api/kali-learning/proposals',json={'profile_id':'simulation.identity.v1','scope':SCOPE}).status_code,403)
    def test_unprovisioned_start_route_is_denied_before_queue_mutation(self):
        unprovisioned=ToolLearning(self.settings.database)
        app=self.app(unprovisioned)
        with TestClient(app,base_url='http://127.0.0.1') as client:
            import_status(unprovisioned.knowledge,SNAPSHOT)
            item=client.post('/api/kali-learning/proposals',json={'profile_id':'simulation.identity.v1','scope':SCOPE}).json()
            ticket=self.auth.issue(item,time.time())
            self.assertEqual(client.post('/api/kali-learning/tasks/'+item['id']+'/start',json={'ticket':ticket}).status_code,403)
            self.assertEqual(unprovisioned.result(item['id'])['status'],'PROPOSED')
    def test_safe_text_rendering_and_no_credential_issuer_endpoint(self):
        root=Path(__file__).resolve().parents[1]
        script=(root/'static/kali_learning.js').read_text()
        self.assertNotIn('innerHTML',script);self.assertIn('textContent',script)
        app=self.app();paths=set(app.openapi()['paths'])
        self.assertFalse(any('/api/kali-learning/' in p and any(x in p for x in ('issue','reset','enable')) for p in paths))

class NativeStartupTests(unittest.TestCase):
    def test_platform_and_root_are_rejected_before_connection(self):
        from mycyberai.kali_backend import validate_state
        with patch('sys.platform','win32'),self.assertRaises(PermissionError):validate_state('/state',1001)
        with patch('sys.platform','linux'),patch('os.getuid',return_value=0,create=True),patch('os.geteuid',return_value=0,create=True),self.assertRaises(PermissionError):validate_state('/state',0)
    def test_qualification_never_enables_native_execution(self):
        from mycyberai.kali_backend import qualification_status
        status=qualification_status()
        self.assertFalse(status['native_execution_enabled']);self.assertEqual(status['owner_authority'],'UNAVAILABLE')
    def test_native_factory_passes_reviewed_gateway_and_disabled_authority(self):
        from mycyberai.kali_backend import create_native_app
        with tempfile.TemporaryDirectory() as tmp:
            connection=GatewayConnection('https://127.0.0.1:44999',TOKEN,DIGEST,ssl.create_default_context())
            with patch('mycyberai.kali_backend.validate_state',return_value=Path(tmp)),patch('mycyberai.kali_backend.create_app') as factory,patch('os.umask') as private:
                create_native_app(tmp,1001,connection)
            private.assert_called_once_with(0o077)
            kw=factory.call_args.kwargs
            self.assertIs(kw['inference_gateway'],connection)
            self.assertIsInstance(kw['tool_framework'],ToolLearning)
            self.assertTrue(factory.call_args.args[0].archb_gateway_enabled)
            self.assertEqual(type(kw['tool_framework'].authority).__name__,'UnavailableAuthority')
