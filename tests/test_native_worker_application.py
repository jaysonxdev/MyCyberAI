"""Application lifecycle/kill integration with a fake native driver and synthetic inference."""
import asyncio
from fastapi.testclient import TestClient
from pathlib import Path
import unittest
from unittest.mock import patch
from mycyberai.api import create_app
from mycyberai.kali_framework.native_authority import NativeSyntheticAuthority
from mycyberai.kali_framework.native_service import NativeSyntheticService
from mycyberai.kali_framework.inventory import import_status
import test_kali_learning_application as fixture
from test_native_synthetic_worker import FakeDriver,SNAPSHOT,KEY

class NativeApplicationTests(unittest.TestCase):
    setUp=fixture.ApplicationTests.setUp
    def worker(self):return NativeSyntheticService(self.settings.database+'.native-synthetic.sqlite3',FakeDriver(),authority=NativeSyntheticAuthority(KEY))
    def test_existing_application_chat_and_global_stop_with_native_fixture(self):
        workers=self.worker();workers.driver.mode='wait'
        app=create_app(self.settings,inference_gateway=self.connection,synthetic_workers=workers)
        with TestClient(app,base_url='http://127.0.0.1') as client:
            import_status(workers.knowledge,SNAPSHOT)
            item=workers.propose('tree');workers.submit(item['id'],workers.authority.issue(item,workers.tasks.clock()))
            client.portal.call(workers.driver.started.wait)
            ident=client.post('/api/conversations',json={'mode':'serious'}).json()['id']
            answer=client.post('/api/conversations/'+ident+'/messages',json={'message':'Explain Python weak references.'})
            self.assertEqual(answer.status_code,200);self.assertIn('SYNTHETIC',answer.text)
            client.portal.call(app.state.intelligence.engine.kill,True)
        self.assertEqual(workers.result(item['id'])['status'],'CANCELLED');self.assertEqual(workers.driver.descendants,0)
        self.assertTrue(app.state.intelligence.repository.killed());self.assertFalse(workers.driver.locked)
    def test_mixed_worker_database_is_rejected(self):
        workers=NativeSyntheticService(str(Path(self.tmp.name)/'wrong.sqlite3'),FakeDriver())
        with self.assertRaises(ValueError):create_app(self.settings,inference_gateway=self.connection,synthetic_workers=workers)
    def test_default_application_does_not_enable_synthetic_workers(self):
        app=create_app(self.settings,inference_gateway=self.connection)
        self.assertIsNone(app.state.synthetic_workers)
        self.assertFalse(any('native-synthetic' in p for p in app.openapi()['paths']))
    def test_failed_worker_startup_closes_previously_started_learning_scheduler(self):
        from mycyberai.kali_framework.service import ToolLearning
        workers=self.worker();learning=ToolLearning(self.settings.database)
        app=create_app(self.settings,inference_gateway=self.connection,synthetic_workers=workers,tool_framework=learning)
        with patch.object(workers.driver,'lock',side_effect=PermissionError('Synthetic native authority unavailable')):
            with self.assertRaises(PermissionError):
                with TestClient(app,base_url='http://127.0.0.1'):pass
        self.assertIsNone(learning.runner);self.assertFalse(workers.locked)
