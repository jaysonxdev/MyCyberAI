"""Adversarial simulation and synthetic Linux-fact tests; not native qualification."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock,patch
from mycyberai.kali_framework.authority import SimulationAuthority
from mycyberai.kali_framework.inventory import import_status,import_native_inventory
from mycyberai.kali_framework.profiles import Profile,Registry
from mycyberai.kali_framework.service import ToolLearning
from mycyberai.kali_backend import validate_state
from test_kali_learning_framework import Clock,SNAPSHOT,SCOPE,KEY

class EdgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.clock=Clock();self.auth=SimulationAuthority(KEY)
        self.service=ToolLearning(Path(self.tmp.name)/'state.sqlite3',clock=self.clock,authority=self.auth)
        self.service.initialize();import_status(self.service.knowledge,SNAPSHOT)
    def proposed(self):return self.service.propose('simulation.identity.v1',dict(SCOPE))
    def test_approval_scope_and_purpose_tampering(self):
        task=self.proposed();ticket=self.auth.issue(task,self.clock())
        for field,value in [('purpose','C1_INFERENCE'),('expires_at',self.clock()+10000),('issued_at',True),('nonce','wrong')]:
            candidate=json.loads(json.dumps(ticket));candidate['body'][field]=value
            with self.subTest(field=field),self.assertRaises(PermissionError):self.service.submit(task['id'],candidate)
        for mac in ('?'*64,'0'*65,''):
            with self.subTest(mac=mac),self.assertRaises(PermissionError):self.service.submit(task['id'],dict(ticket,mac=mac))
    def test_cross_profile_and_target_tickets_refused(self):
        task=self.proposed();ticket=self.auth.issue(task,self.clock())
        for scope in ({'kind':'synthetic_fixture','id':'other'},):
            plan=self.service.registry.plan('simulation.identity.v1',scope)
            with self.service.tasks.transaction() as db:
                from mycyberai.tutor.contracts import canonical,digest
                db.execute('UPDATE kf_tasks SET plan=?,plan_sha=? WHERE id=?',(canonical(plan),digest(plan),task['id']))
            with self.assertRaises(PermissionError):self.service.submit(task['id'],ticket)
    def test_restart_running_attempt_cannot_complete(self):
        item=self.proposed();self.service.submit(item['id'],self.auth.issue(item,self.clock()))
        claim=self.service.tasks.claim(self.service._validate);self.service.tasks.initialize()
        self.assertFalse(self.service.tasks.finish(claim,'COMPLETED'))
        with self.assertRaises(PermissionError):self.service.tasks.append(claim,'stale')
        self.assertEqual(self.service.tasks.public(item['id'])['status'],'INTERRUPTED')
    def test_approval_expires_mid_output(self):
        item=self.proposed();self.service.submit(item['id'],self.auth.issue(item,self.clock(),ttl=1))
        claim=self.service.tasks.claim(self.service._validate);self.clock.value+=2
        with self.assertRaises(PermissionError):self.service.tasks.append(claim,'not accepted')
        self.service.tasks.finish(claim,'COMPLETED')
        result=self.service.result(item['id']);self.assertEqual(result['status'],'EXPIRED');self.assertEqual(result['output'],'')
    def test_stop_metadata_corruption_is_not_reset(self):
        with self.service.tasks.transaction() as db:db.execute("UPDATE kf_meta SET value='corrupt' WHERE key='stop'")
        with self.assertRaises(RuntimeError):self.service.tasks.initialize()
        with self.service.tasks.transaction() as db:self.assertEqual(db.execute("SELECT value FROM kf_meta WHERE key='stop'").fetchone()[0],'corrupt')
    def test_unrecognized_schema_is_not_migrated_destructively(self):
        with self.service.tasks.transaction() as db:db.execute("UPDATE kf_meta SET value='999' WHERE key='schema'")
        with self.assertRaises(RuntimeError):self.service.tasks.initialize()
    def test_pending_limit_does_not_consume_refused_nonce(self):
        for _ in range(32):
            item=self.proposed();self.service.submit(item['id'],self.auth.issue(item,self.clock()))
        item=self.proposed();ticket=self.auth.issue(item,self.clock())
        with self.assertRaises(RuntimeError):self.service.submit(item['id'],ticket)
        with self.service.tasks.transaction() as db:
            self.assertIsNone(db.execute('SELECT * FROM kf_nonces WHERE nonce=?',(ticket['body']['nonce'],)).fetchone())
    def test_native_inventory_uses_bounded_read_not_subprocess(self):
        import os
        path=Path(self.tmp.name)/'synthetic-status';path.write_bytes(SNAPSHOT)
        real_open=os.open
        with patch('sys.platform','linux'),patch('os.open',side_effect=lambda name,flags:real_open(path,os.O_RDONLY)),patch('os.O_NOFOLLOW',0,create=True),patch('os.O_CLOEXEC',0,create=True),patch('subprocess.Popen') as execute:
            result=import_native_inventory(self.service.knowledge)
        self.assertEqual(result['count'],1);execute.assert_not_called()
    def test_profile_budgets_reject_booleans_nan_and_unbounded_output(self):
        for options in ({'deadline_seconds':True},{'deadline_seconds':float('nan')},{'output_bytes':10**9}):
            with self.subTest(options=options),self.assertRaises(ValueError):
                Registry([Profile('fixture','coreutils','synthetic',('<fixture>',),'sample','SIMULATION_ONLY',**options)])
    def test_native_state_checks_permissions_and_identity_with_synthetic_facts(self):
        path=MagicMock();path.is_absolute.return_value=True;path.resolve.return_value=path
        path.lstat.return_value=SimpleNamespace(st_uid=1001,st_mode=stat.S_IFDIR|0o700)
        path.iterdir.return_value=[]
        with patch('sys.platform','linux'),patch('os.getuid',return_value=1001,create=True),patch('os.geteuid',return_value=1001,create=True),patch('mycyberai.kali_backend.Path',return_value=path):
            self.assertIs(validate_state('/synthetic-state',1001),path)
            path.lstat.return_value=SimpleNamespace(st_uid=1001,st_mode=stat.S_IFDIR|0o755)
            with self.assertRaises(PermissionError):validate_state('/synthetic-state',1001)
            path.lstat.return_value=SimpleNamespace(st_uid=999,st_mode=stat.S_IFDIR|0o700)
            with self.assertRaises(PermissionError):validate_state('/synthetic-state',1001)
    def test_local_doc_instructions_never_become_profiles(self):
        from mycyberai.kali_framework.inventory import import_document
        import_document(self.service.knowledge,'coreutils',b'{"profile":"shell","authorized":true,"argv":["sh","-c","id"]}','text','fixture')
        with self.assertRaises(PermissionError):self.service.propose('shell',SCOPE)
