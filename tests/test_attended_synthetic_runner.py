"""Complete runner with fake OS control and fake signature; no native activation."""
import asyncio
import copy
import io
import json
import os
from pathlib import Path
import signal
import time
import unittest
from unittest.mock import patch
from dataclasses import replace
from mycyberai.kali_framework import attended_runner as runner
from mycyberai.kali_framework.attended_activation import SignedActivation,task_claims
from mycyberai.kali_framework.attended_profiles import qualification_profiles
from mycyberai.kali_framework.native_systemd import NativeRefused
from mycyberai.tutor.contracts import canonical,digest
import test_attended_synthetic_activation as fixture

class RunnerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture=fixture.ActivationTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.policy=self.fixture.policy;self.fixture.clock.value=time.time()
        self.request=copy.deepcopy(self.fixture.request)
        self.handlers={};self.drivers=[]
        loop=asyncio.get_running_loop()
        self.context=[]
        def patched(name,*args,**kwargs):
            item=patch(name,*args,**kwargs);item.start();self.addCleanup(item.stop)
        patched('mycyberai.kali_framework.attended_runner.protected',side_effect=lambda path,*a,**k:Path(path))
        patched('mycyberai.kali_framework.attended_runner.private_dir',side_effect=lambda path,uid:Path(path))
        patched('mycyberai.kali_framework.attended_runner.foreground',return_value=True)
        patched('mycyberai.kali_framework.attended_runner.OpenSSL',return_value=self.fixture.crypto)
        patched('os.fchmod',create=True)
        patched('mycyberai.kali_framework.attended_runner.secrets.token_bytes',return_value=b'0'*32)
        for name,value in [('add_signal_handler',lambda kind,call:self.handlers.__setitem__(kind,call)),('remove_signal_handler',lambda kind:True)]:
            item=patch.object(loop,name,side_effect=value);item.start();self.addCleanup(item.stop)
        def activation(*args,**kwargs):
            return SignedActivation(*args,**kwargs,observe=lambda:self.policy.data['host'])
        patched('mycyberai.kali_framework.attended_runner.SignedActivation',side_effect=activation)
    def prepare_files(self,job):
        plan=qualification_profiles(self.policy.config).plan('systemd.synthetic.'+job+'.v1',{'kind':'synthetic_fixture','id':'uid-1000'})
        self.request['task']=task_claims(self.fixture.tasks.create(plan))
        self.request_path=self.policy.session(self.request)/'request.json';self.request_path.write_text(canonical(self.request))
        now=time.time();body=dict(self.fixture.body,issued_at=now,expires_at=now+30,request_sha256=digest(self.request))
        self.envelope=self.fixture.sign(body);self.approval=self.policy.approvals/'fixture-approval.json';self.approval.write_text(canonical(self.envelope))
    def backend(self,*,kill=False):
        parent=self
        class Driver(fixture.FakeDriver):
            def __init__(self,config,activation):
                super().__init__();self.config=config;self.activation=activation;parent.drivers.append(self)
            def lock(self,path):self.activation.require('service_start',None);super().lock(path)
            async def execute(self,item,recheck,emit):
                self.activation.require('launch_intent',item);self.activation.require('inspect',item);recheck()
                self.activation.require('launch',item);self.activation.require('release_payload',item)
                if item['plan']['argv'][0]=='tree':self.mode='wait'
                if kill:parent.handlers[signal.SIGINT]()
                await super().execute(item,recheck,emit)
            async def cleanup(self,item):
                self.activation.require('inspect',item);self.activation.require('cleanup',item)
                return await super().cleanup(item)
        return Driver
    async def run_fixture(self,job,*,kill=False):
        self.prepare_files(job)
        with patch.object(runner,'SystemdDriver',self.backend(kill=kill)),patch('sys.stdout',new_callable=io.StringIO):
            code=await runner.execute(self.policy,self.request_path,self.approval)
        path=next(self.policy.session(self.request).glob('result-*.json'));return code,json.loads(path.read_text())
    async def test_signed_echo_completes_and_sanitized_evidence_persists(self):
        code,result=await self.run_fixture('echo')
        self.assertEqual(code,0);self.assertEqual(result['status'],'COMPLETED')
        self.assertNotIn('signature',canonical(result));self.assertNotIn('private',canonical(result))
        self.assertEqual(result['evidence_kind'],'LOCAL_OBSERVATION_NOT_INDEPENDENT_VERIFICATION')
        self.assertFalse(self.drivers[0].locked);self.assertEqual(self.drivers[0].descendants,0)
    async def test_sleeping_tree_is_cancelled_and_all_fixture_descendants_removed(self):
        code,result=await self.run_fixture('tree')
        self.assertEqual(code,0);self.assertEqual(result['status'],'CANCELLED');self.assertEqual(self.drivers[0].descendants,0)
    async def test_signal_engages_worker_kill_switch(self):
        code,result=await self.run_fixture('tree',kill=True)
        self.assertEqual(result['status'],'CANCELLED');self.assertTrue(result['interrupted']);self.assertEqual(self.drivers[0].descendants,0)
    async def test_replayed_runner_approval_never_constructs_second_driver(self):
        await self.run_fixture('echo')
        with patch.object(runner,'SystemdDriver',self.backend()),self.assertRaises(PermissionError):await runner.execute(self.policy,self.request_path,self.approval)
        self.assertEqual(len(self.drivers),1)
    async def test_forged_approval_rejected_before_driver(self):
        self.prepare_files('echo');self.envelope['signature']='0'*128;self.approval.write_text(canonical(self.envelope))
        with patch.object(runner,'SystemdDriver')as driver,self.assertRaises(PermissionError):await runner.execute(self.policy,self.request_path,self.approval)
        driver.assert_not_called()
    async def test_expired_record_can_cleanup_only_after_prior_consumption(self):
        await self.run_fixture('echo')
        with patch.object(runner,'SystemdDriver',self.backend()),patch('sys.stdout',new_callable=io.StringIO):
            code=await runner.execute(self.policy,self.request_path,self.approval,cleanup=True)
        self.assertEqual(code,0)
        record=json.loads(next(self.policy.session(self.request).glob('cleanup-*.json')).read_text())
        self.assertEqual(record['status'],'CLEANUP_OBSERVED');self.assertEqual(len(self.drivers),2)
    async def test_unsafe_ledger_refused_before_admission_or_driver_construction(self):
        self.prepare_files('echo')
        def guarded(path,*args,**kwargs):
            if str(path)==self.request['ledger']:raise NativeRefused('Synthetic unsafe ledger')
            return Path(path)
        with patch.object(runner,'protected',side_effect=guarded),patch.object(runner,'SystemdDriver')as driver,self.assertRaises(PermissionError):
            await runner.execute(self.policy,self.request_path,self.approval)
        driver.assert_not_called()
        with self.fixture.store.transaction()as db:self.assertEqual(db.execute('SELECT count(*) FROM approvals').fetchone()[0],0)
