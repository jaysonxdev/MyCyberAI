import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from mycyberai.storage import Store
from mycyberai.supervised import Supervised,Action,build_plan,plan_hash,DisabledLiveAdapter,natural_plan_answer

class SupervisedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.store=Store(str(Path(self.tmp.name)/'test.db'));self.store.initialize();self.now=100.
        self.s=Supervised(self.store,lambda:self.now);self.s.initialize();self.row=self.s.create('Please demonstrate Linux file permissions.');self.ident=self.row['id']
    def control(self,a,**kw):return self.s.control(self.ident,Action(action=a,**kw))
    def approve(self):
        for _ in range(4):self.control('advance')
        return self.control('approve',digest=self.row['digest'],consent=True)
    def test_requests_and_schema(self):
        for request in ('Show me how HTTP requests work.','Demonstrate SQL injection using our isolated training website.','Show me how Wireshark captures traffic.','Demonstrate Python scripts.'):
            p=build_plan(request);self.assertEqual(p['label'],'SIMULATED');self.assertEqual(p['destination'],'in-memory-training-fixture')
            self.assertTrue(p['cleanup']);self.assertIn('not execution authorization',natural_plan_answer(request))
        with self.assertRaises(ValueError):build_plan('run arbitrary shell on 192.168.1.1')
        # A Kali request is no longer silently downgraded to a fictional lesson.
        with self.assertRaises(ValueError):build_plan('Demonstrate Python scripts in Kali.')
        self.assertIn('Live Kali execution is unavailable',natural_plan_answer('Demonstrate Python scripts in Kali.'))
    def test_lifecycle_pause_resume_complete_cleanup(self):
        self.approve();self.control('start');self.control('pause')
        with self.assertRaises(ValueError):self.control('step')
        self.control('resume')
        for _ in range(4):r=self.control('step')
        self.assertEqual(r['state'],'COMPLETED');self.assertEqual(r['approved'],'');self.assertFalse(r['execution_enabled'])
        with self.assertRaises(ValueError):self.control('start')
    def test_binding_expiry_tamper_and_no_live_adapter(self):
        for _ in range(4):self.control('advance')
        with self.assertRaises(ValueError):self.control('approve',digest='x'*64,consent=True)
        self.control('approve',digest=self.row['digest'],consent=True);self.now=221
        with self.assertRaises(ValueError):self.control('start')
        self.now=100
        with self.store.connect() as db:db.execute('UPDATE supervised_sessions SET digest=? WHERE id=?',('x'*64,self.ident))
        with self.assertRaises(ValueError):self.control('start')
        for operation in ('navigate','screenshot','input','launch','terminate'):
            with self.assertRaises(PermissionError):getattr(DisabledLiveAdapter(),operation)()
    def test_take_control_revokes_then_handback_requires_approval(self):
        self.approve();self.control('start');r=self.control('take_control');self.assertEqual(r['owner'],'HUMAN')
        with self.assertRaises(ValueError):self.control('resume')
        self.assertEqual(self.control('handback')['state'],'AWAITING_APPROVAL')
        with self.assertRaises(ValueError):self.control('start')
        self.control('approve',digest=self.row['digest'],consent=True);self.control('start')
        self.control('stop');self.control('take_control')
        with self.assertRaises(ValueError):self.control('handback')
    def test_audit_failure_and_stop_fail_closed(self):
        self.approve();self.control('start')
        with patch.object(self.s,'audit',side_effect=ValueError('audit unavailable')):
            with self.assertRaises(ValueError):self.control('step')
            self.assertEqual(self.s.get(self.ident)['cursor'],0)
            with self.assertRaises(ValueError):self.control('stop')
        r=self.s.get(self.ident);self.assertEqual(r['state'],'STOPPED');self.assertEqual(r['approved'],'')
    def test_connection_loss_restart_and_clock_rollback(self):
        self.approve();self.control('start');self.now=99
        with self.assertRaises(ValueError):self.control('step')
        self.now=100;self.assertEqual(self.control('connection_loss')['state'],'FAILED')
        new=self.s.create('Show me how HTTP requests work.');self.s.initialize()
        self.assertEqual(self.s.get(new['id'])['state'],'STOPPED')
        self.assertEqual(self.s.get(new['id'])['approved'],'')
    def test_concurrent_stop_prevents_later_steps(self):
        from concurrent.futures import ThreadPoolExecutor
        self.approve();self.control('start')
        def step():
            try:self.control('step')
            except ValueError:pass
        with ThreadPoolExecutor(2) as pool:
            job=pool.submit(step);self.control('stop');job.result()
        self.assertEqual(self.s.get(self.ident)['state'],'STOPPED')
        with self.assertRaises(ValueError):self.control('step')

    def test_api_plan_is_not_live_authorization(self):
        from fastapi.testclient import TestClient
        from mycyberai.api import create_app
        from mycyberai.config import Settings
        with TestClient(create_app(Settings(database=self.store.path))) as client:
            row=client.post('/api/supervised/plans',json={'request':'Show me how HTTP requests work.'}).json()
            self.assertFalse(row['execution_enabled']);self.assertEqual(row['label'],'SIMULATED')
            self.assertEqual(client.post('/api/supervised/sessions/'+row['id']+'/live').status_code,403)
            self.assertEqual(client.post('/api/supervised/sessions/'+row['id']+'/control',json={'action':'start'}).status_code,422)
