"""Execute the real driver against fake pipes/kernel observations; no OS worker starts."""
import asyncio
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock,patch
from mycyberai.kali_framework.native_systemd import SystemdDriver,NativeRefused,launch_argv
import test_native_synthetic_worker as fixture
CONFIG=fixture.CONFIG

class FixtureAuthority:
    """Fixture only, not a shipped or provisioned native authority."""
    def require(self,action,item):pass

class Input:
    def __init__(self):self.data=b'';self.closed=False
    def write(self,data):self.data+=data
    async def drain(self):pass
    def close(self):self.closed=True

class Process:
    def __init__(self,ready,output=b'SYNTHETIC result\n'):
        self.stdin=Input();self.stdout=asyncio.StreamReader(limit=4096);self.stderr=asyncio.StreamReader(limit=4096)
        self.stdout.feed_data(ready+output);self.stdout.feed_eof();self.stderr.feed_eof();self.returncode=None;self.killed=False
    async def wait(self):self.returncode=0;return 0
    def kill(self):self.killed=True;self.returncode=-9

class DriverTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.contract=fixture.SystemdContractTests();self.item=self.contract.item();self.state=self.contract.state()
        self.process=Process((json.dumps(self.contract.ready())+'\n').encode())
        self.driver=SystemdDriver(CONFIG,activation=FixtureAuthority())
        self.show=patch.object(self.driver,'_show',new_callable=AsyncMock).start();self.show.side_effect=[None,self.state]
        patch.object(self.driver,'_empty',return_value=True).start()
        patch.object(type(CONFIG),'validate_deployment',return_value=None).start()
        patch.object(self.driver,'_verify_ready',return_value=None).start()
        self.spawn=patch('asyncio.create_subprocess_exec',new_callable=AsyncMock).start();self.spawn.return_value=self.process
        real_stat=os.stat
        def native_stat(path,*args,**kwargs):
            if str(path)=='/proc/self/ns/net':return SimpleNamespace(st_ino=1)
            return real_stat(path,*args,**kwargs)
        patch('os.stat',side_effect=native_stat).start()
        self.addCleanup(patch.stopall)
    async def test_successful_real_driver_handshake_and_output(self):
        out=[];await self.driver.execute(self.item,lambda:None,out.append)
        self.assertEqual(self.process.stdin.data,('GO '+self.item['plan_sha256']+'\n').encode())
        self.assertIn('SYNTHETIC result',''.join(out));self.assertTrue(self.process.stdin.closed)
        self.assertNotIn('shell',self.spawn.call_args.kwargs)
    async def test_scope_launch_failure_does_not_release_payload(self):
        self.spawn.side_effect=OSError('Synthetic systemd failure')
        with self.assertRaises(OSError):await self.driver.execute(self.item,lambda:None,lambda x:None)
        self.assertEqual(self.process.stdin.data,b'')
    async def test_missing_unit_at_readiness_refuses_go(self):
        self.show.side_effect=[None,None]
        with self.assertRaises(PermissionError):await self.driver.execute(self.item,lambda:None,lambda x:None)
        self.assertEqual(self.process.stdin.data,b'')
    async def test_malformed_readiness_refuses_go(self):
        self.process=Process(b'not JSON\n');self.spawn.return_value=self.process
        with self.assertRaises(ValueError):await self.driver.execute(self.item,lambda:None,lambda x:None)
        self.assertEqual(self.process.stdin.data,b'')
    async def test_failed_limit_check_refuses_go(self):
        self.driver._verify_ready.side_effect=NativeRefused('Wrong limits')
        with self.assertRaises(PermissionError):await self.driver.execute(self.item,lambda:None,lambda x:None)
        self.assertEqual(self.process.stdin.data,b'')
    async def test_expiry_after_containment_before_release_refuses_go(self):
        count=0
        def recheck():
            nonlocal count
            count+=1
            if count==3:raise NativeRefused('Approval expired at final barrier')
        with self.assertRaises(PermissionError):await self.driver.execute(self.item,recheck,lambda x:None)
        self.assertEqual(self.process.stdin.data,b'')
    async def test_output_overflow_refuses_further_output(self):
        self.process=Process((json.dumps(self.contract.ready())+'\n').encode(),b'x'*5000);self.spawn.return_value=self.process
        with self.assertRaises(PermissionError):await self.driver.execute(self.item,lambda:None,lambda x:None)
    async def test_direct_spawn_cannot_dispatch_shell_or_misbind_cleanup(self):
        for action,argv in [('launch',['/bin/sh','-c','id']),('inspect',['/usr/bin/systemctl','--user','stop','other.service']),('cleanup',launch_argv(CONFIG,self.item))]:
            with self.subTest(action=action),self.assertRaises(PermissionError):await self.driver._spawn(action,self.item,*argv)
        self.spawn.assert_not_called()
    async def test_cancellation_during_subprocess_creation_retains_cleanup_handle(self):
        entered=asyncio.Event();release=asyncio.Event()
        async def slow(*args,**kwargs):entered.set();await release.wait();return self.process
        self.spawn.side_effect=slow
        pending=asyncio.create_task(self.driver._spawn('launch',self.item,*launch_argv(CONFIG,self.item)))
        await entered.wait();pending.cancel();release.set()
        with self.assertRaises(asyncio.CancelledError):await pending
        self.assertIs(self.driver.processes[self.item['id']],self.process)
    async def test_cleanup_survives_payload_tampering_but_requires_trusted_controls(self):
        self.show.side_effect=None;self.show.return_value=self.state
        self.driver.config.validate_deployment.side_effect=NativeRefused('Payload changed')
        with patch.object(type(CONFIG),'validate_controls',return_value=None) as controls:
            self.assertTrue(await self.driver.cleanup(self.item))
            controls.assert_called();self.driver.config.validate_deployment.assert_not_called()
        with patch.object(type(CONFIG),'validate_controls',side_effect=NativeRefused('Control binary changed')):
            with self.assertRaises(PermissionError):await self.driver.cleanup(self.item)
    async def test_foreign_unit_is_not_stopped(self):
        self.show.side_effect=None;self.show.return_value=dict(self.state,Description='Foreign')
        with patch.object(self.driver,'_control',new_callable=AsyncMock) as control:
            with self.assertRaises(PermissionError):await self.driver.cleanup(self.item)
            control.assert_not_called()
    async def test_cleanup_uses_control_group_stop_and_confirms_empty(self):
        self.show.side_effect=None;self.show.return_value=self.state
        with patch.object(self.driver,'_control',new_callable=AsyncMock,return_value=(0,'')) as control:
            self.assertTrue(await self.driver.cleanup(self.item))
            self.assertEqual(control.call_args.args[2:][0],'stop')
    async def test_nonempty_descendants_never_report_cleanup_success(self):
        self.show.side_effect=None;self.show.return_value=self.state;self.driver._empty.return_value=False
        with patch.object(self.driver,'_control',new_callable=AsyncMock,return_value=(0,'')),patch('asyncio.sleep',new_callable=AsyncMock):
            with self.assertRaises(PermissionError):await self.driver.cleanup(self.item)
    async def test_failed_stop_does_not_report_cleanup_success(self):
        self.show.side_effect=None;self.show.return_value=self.state
        with patch.object(self.driver,'_control',new_callable=AsyncMock,return_value=(1,'')):
            with self.assertRaises(PermissionError):await self.driver.cleanup(self.item)
