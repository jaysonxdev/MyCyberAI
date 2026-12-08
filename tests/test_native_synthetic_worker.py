"""Mocks only: no systemd, native child, network, owner credential or live authority."""
import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock,MagicMock,patch
from mycyberai.kali_framework.native_authority import NativeSyntheticAuthority
from mycyberai.kali_framework.authority import SimulationAuthority
from mycyberai.kali_framework.native_service import NativeSyntheticService
from mycyberai.kali_framework.native_systemd import SystemdConfig,SystemdDriver,NativeRefused,launch_argv,unit_name,AUDITED_HELPER_SHA256
from mycyberai.kali_framework.inventory import import_status
from mycyberai.tutor.contracts import digest

CONFIG=SystemdConfig(1000,'/usr/bin/python3.14','/opt/mycyberai/native_payload.py','a'*64,AUDITED_HELPER_SHA256)
SNAPSHOT=b'Package: python3\nStatus: install ok installed\nVersion: 3.14.7\nDescription: Python interpreter\n'
KEY=b'0'*32 # Public synthetic fixture, never owner authority.
IDENT='e2222222-2222-4222-8222-222222222222'

class FakeDriver:
    """Simulated process tree; not OS containment evidence."""
    def __init__(self):
        self.config=CONFIG;self.mode='success';self.descendants=0;self.go=0;self.cleanups=0;self.locked=False;self.events=[]
        self.started=asyncio.Event();self.cleaning=asyncio.Event();self.release_cleanup=asyncio.Event();self.delay_cleanup=False
    def lock(self,path):
        if self.locked:raise NativeRefused('Coordinator busy')
        self.locked=True
    def release(self):self.locked=False
    async def execute(self,item,recheck,emit):
        self.events.append('containment_created')
        if self.mode=='scope_failure':raise NativeRefused('Synthetic scope allocation failure')
        recheck();self.events.append('limits_verified');self.go+=1;self.descendants=3;self.started.set()
        if self.mode=='crash':raise RuntimeError('Synthetic crash')
        if self.mode in {'wait','timeout'}:await asyncio.Event().wait()
        emit('SYNTHETIC fixture output\n')
        if self.mode=='flood':emit('x'*5000)
    async def cleanup(self,item):
        self.cleanups+=1;self.cleaning.set()
        if self.delay_cleanup:await self.release_cleanup.wait()
        if self.mode=='cleanup_failure':raise NativeRefused('Synthetic descendants remain')
        self.descendants=0;self.events.append('all_descendants_empty');return True

class NativeServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.driver=FakeDriver();self.authority=NativeSyntheticAuthority(KEY)
        self.service=NativeSyntheticService(Path(self.tmp.name)/'jobs.sqlite3',self.driver,authority=self.authority)
        self.service.initialize();import_status(self.service.knowledge,SNAPSHOT)
        await self.service.start();self.addAsyncCleanup(self.service.close)
    def queue(self,job='echo',ttl=30):
        item=self.service.propose(job);self.service.submit(item['id'],self.authority.issue(item,self.service.tasks.clock(),ttl=ttl));return item
    async def terminal(self,item):
        for _ in range(150):
            result=self.service.result(item['id'])
            if result['status'] not in {'QUEUED','RUNNING','CANCEL_REQUESTED'}:return result
            await asyncio.sleep(0.01)
        self.fail('No bounded terminal state')
    async def test_success_requires_descendant_cleanup_before_completed(self):
        item=self.queue();result=await self.terminal(item)
        self.assertEqual(result['status'],'COMPLETED');self.assertEqual(self.driver.descendants,0)
        self.assertEqual(self.driver.events[:3],['containment_created','limits_verified','all_descendants_empty'])
        self.assertFalse(result['native_tools_enabled']);self.assertIn('SYNTHETIC',result['output'])
        self.assertTrue(any(e['event']=='NATIVE_COMPLETED' for e in result['events']))
    async def test_scope_failure_never_releases_payload(self):
        self.driver.mode='scope_failure';result=await self.terminal(self.queue())
        self.assertEqual(result['status'],'FAILED');self.assertEqual(self.driver.go,0)
    async def test_worker_crash_is_not_success(self):
        self.driver.mode='crash';result=await self.terminal(self.queue('crash'))
        self.assertEqual(result['status'],'FAILED');self.assertEqual(self.driver.descendants,0)
    async def test_output_flood_fails_and_cleans(self):
        self.driver.mode='flood';result=await self.terminal(self.queue('flood'))
        self.assertEqual(result['status'],'FAILED');self.assertLessEqual(len(result['output'].encode()),4096);self.assertEqual(self.driver.descendants,0)
    async def test_timeout_via_expiring_approval_cleans(self):
        self.driver.mode='timeout';result=await self.terminal(self.queue('wait',ttl=0.1))
        self.assertEqual(result['status'],'EXPIRED');self.assertEqual(self.driver.descendants,0)
    async def test_cancel_running_kills_parent_and_all_synthetic_descendants(self):
        self.driver.mode='wait';item=self.queue('tree');await self.driver.started.wait()
        self.service.tasks.cancel(item['id'])
        # Execution driver polls recheck during output; manager cancellation also stops quiet jobs.
        self.service.engage_stop();result=await self.terminal(item)
        self.assertEqual(result['status'],'CANCELLED');self.assertEqual(self.driver.descendants,0)
    async def test_quiet_job_cancellation_without_global_stop(self):
        self.driver.mode='wait';item=self.queue('wait');await self.driver.started.wait()
        self.service.tasks.cancel(item['id']);result=await self.terminal(item)
        self.assertEqual(result['status'],'CANCELLED');self.assertEqual(self.driver.descendants,0)
        self.assertFalse(self.service.tasks.stopped())
    async def test_global_stop_is_persistent_and_blocks_admission(self):
        self.driver.mode='wait';item=self.queue();await self.driver.started.wait();self.service.engage_stop()
        result=await self.terminal(item);self.assertEqual(result['status'],'CANCELLED');self.assertTrue(self.service.tasks.stopped())
        with self.assertRaises(PermissionError):self.queue()
    async def test_cleanup_failure_stops_future_jobs_and_never_claims_success(self):
        self.driver.mode='cleanup_failure';result=await self.terminal(self.queue())
        self.assertEqual(result['status'],'FAILED');self.assertIn('CLEANUP_UNVERIFIED',result['error'])
        self.assertTrue(self.service.faulted);self.assertTrue(self.service.tasks.stopped())
    async def test_repeated_cancellation_does_not_interrupt_cleanup(self):
        self.driver.mode='wait';self.driver.delay_cleanup=True;item=self.queue('tree');await self.driver.started.wait()
        self.service.engage_stop();await self.driver.cleaning.wait();self.service.engage_stop()
        self.driver.release_cleanup.set();await self.service.close()
        self.assertEqual(self.service.result(item['id'])['status'],'CANCELLED');self.assertFalse(self.driver.locked);self.assertEqual(self.driver.descendants,0)
    async def test_unauthorized_and_wrong_purpose_never_execute(self):
        item=self.service.propose('echo')
        wrong=SimulationAuthority(KEY).issue(item,self.service.tasks.clock())
        for ticket in ({},wrong,NativeSyntheticAuthority(b'z'*32).issue(item,self.service.tasks.clock())):
            with self.subTest(ticket=ticket),self.assertRaises(PermissionError):self.service.submit(item['id'],ticket)
        self.assertEqual(self.driver.go,0);self.assertEqual(self.service.result(item['id'])['status'],'PROPOSED')
    async def test_replay_rejected_after_completion_and_recreation(self):
        item=self.service.propose('echo');ticket=self.authority.issue(item,self.service.tasks.clock());self.service.submit(item['id'],ticket)
        await self.terminal(item);await self.service.close()
        other=NativeSyntheticService(self.service.database,FakeDriver(),authority=self.authority);other.initialize()
        try:
            await other.start()
            with self.assertRaises(PermissionError):other.submit(item['id'],ticket)
        finally:await other.close()
    async def test_interrupted_attempt_reconciles_without_rerunning(self):
        await self.service.close();item=self.service.propose('echo')
        self.service.submit(item['id'],self.authority.issue(item,self.service.tasks.clock()))
        claimed=self.service.tasks.claim(self.service._validate)
        other_driver=FakeDriver();other=NativeSyntheticService(self.service.database,other_driver,authority=self.authority);other.initialize()
        try:
            await other.start();self.assertEqual(other.result(item['id'])['status'],'INTERRUPTED')
            self.assertEqual(other_driver.go,0);self.assertEqual(other_driver.cleanups,1)
        finally:await other.close()
    async def test_queued_expiry_does_not_start(self):
        await self.service.close();item=self.queue(ttl=0.01);await asyncio.sleep(0.02)
        self.service.driver.lock(self.service.database);self.service.locked=True;await self.service.start()
        result=await self.terminal(item);self.assertEqual(result['status'],'EXPIRED');self.assertEqual(self.driver.go,0)
    async def test_no_discovered_tool_or_shell_profile(self):
        for job in ('nmap','whoami','sh -c id','echo; id','/bin/sh'):
            with self.subTest(job=job),self.assertRaises(PermissionError):self.service.propose(job)
    async def test_second_start_refused_before_stopping_active_unit(self):
        self.driver.mode='wait';item=self.queue();await self.driver.started.wait();before=self.driver.cleanups
        with self.assertRaises(RuntimeError):await self.service.start()
        self.assertEqual(self.driver.cleanups,before);self.service.engage_stop();await self.terminal(item)
    async def test_cancelled_cleanup_is_unverified_not_an_infinite_wait(self):
        self.driver.cleanup=AsyncMock(side_effect=asyncio.CancelledError)
        result=await self.terminal(self.queue())
        self.assertEqual(result['status'],'FAILED');self.assertIn('CLEANUP_UNVERIFIED',result['error']);self.assertTrue(self.service.tasks.stopped())
    async def test_bad_default_native_activation_fails_before_any_process(self):
        driver=SystemdDriver(CONFIG)
        with patch('asyncio.create_subprocess_exec',new_callable=AsyncMock) as spawn:
            with self.assertRaises(PermissionError):driver.lock(self.service.database)
            item=self.service.propose('echo')
            with self.assertRaises(PermissionError):await driver.execute(item,lambda:None,lambda x:None)
            spawn.assert_not_called()

class SystemdContractTests(unittest.TestCase):
    def item(self,job='echo'):
        return {'id':IDENT,'plan_sha256':'c'*64,'plan':{'argv':[job,CONFIG.sha256],'deadline_seconds':5.0,'output_bytes':4096}}
    def state(self):
        return {'LoadState':'loaded','Description':'MyCyberAI synthetic '+IDENT+' '+'c'*64,
            'ControlGroup':'/'+CONFIG.cgroup(IDENT).relative_to('/sys/fs/cgroup').as_posix(),'MainPID':'1234','ActiveState':'active'}
    def ready(self):return {'ready':True,'pid':1234,'uid':1000,'unit':unit_name(IDENT),'network_denied':True}
    def test_service_creation_has_fixed_containment_properties_before_exec(self):
        argv=launch_argv(CONFIG,self.item());self.assertIn('--service-type=exec',argv);self.assertNotIn('--scope',argv)
        for property in ['MemoryMax=134217728','TasksMax=16','CPUQuota=25%','CPUQuotaPeriodSec=100ms','KillMode=control-group','ExitType=cgroup','PrivateNetwork=yes','ProtectControlGroups=yes','SystemCallFilter=~@network-io','NoNewPrivileges=yes']:
            self.assertIn('--property='+property,argv)
        command=argv[argv.index('--')+1:];self.assertEqual(command[:4],[CONFIG.python,'-I','-S','-B']);self.assertNotIn('sh',command)
    def test_unknown_jobs_modified_pins_and_unbounded_deadlines_rejected(self):
        for item in (self.item('nmap'),self.item('sh -c id'),dict(self.item(),plan=dict(self.item()['plan'],deadline_seconds=999)),dict(self.item(),plan=dict(self.item()['plan'],argv=['echo','x'*64]))):
            with self.subTest(item=item),self.assertRaises(PermissionError):launch_argv(CONFIG,item)
    def test_cgroup_and_unit_scope_prevent_path_or_option_injection(self):
        for ident in ('../../victim','--unit=ssh.service',IDENT.upper(),IDENT+';id'):
            with self.subTest(ident=ident),self.assertRaises((ValueError,PermissionError)):unit_name(ident)
    def test_only_exact_audited_helper_and_safe_python_paths_are_accepted(self):
        from mycyberai.kali_framework import native_payload
        self.assertEqual(hashlib.sha256(Path(native_payload.__file__).read_bytes()).hexdigest(),AUDITED_HELPER_SHA256)
        for config in (replace(CONFIG,helper_sha256='0'*64),replace(CONFIG,python='/bin/sh'),replace(CONFIG,helper='/opt/$EVIL/helper.py')):
            with self.subTest(config=config),self.assertRaises(PermissionError):config.validate()
    def test_environment_never_inherits_proxy_or_untrusted_python_flags(self):
        env=SystemdDriver(CONFIG)._environment();self.assertEqual(set(env),{'PATH','LANG','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS'})
    def test_resource_and_membership_readbacks_gate_readiness(self):
        driver=SystemdDriver(CONFIG);state=self.state();ready=self.ready()
        values={'memory.max':'134217728','memory.swap.max':'0','pids.max':'16','cpu.max':'25000 100000','cgroup':'0::'+state['ControlGroup']}
        with patch.object(driver,'_read',side_effect=lambda path:values[Path(path).name]),patch('os.stat',return_value=SimpleNamespace(st_ino=2)):
            driver._verify_ready(self.item(),ready,state,1)
            for name in ('memory.max','pids.max','cpu.max','cgroup'):
                old=values[name];values[name]='wrong'
                with self.subTest(name=name),self.assertRaises(PermissionError):driver._verify_ready(self.item(),ready,state,1)
                values[name]=old
    def test_shared_network_namespace_and_missing_network_denial_are_refused(self):
        driver=SystemdDriver(CONFIG);state=self.state()
        values={'memory.max':'134217728','memory.swap.max':'0','pids.max':'16','cpu.max':'25000 100000','cgroup':'0::'+state['ControlGroup']}
        with patch.object(driver,'_read',side_effect=lambda path:values[Path(path).name]),patch('os.stat',return_value=SimpleNamespace(st_ino=1)):
            with self.assertRaises(PermissionError):driver._verify_ready(self.item(),self.ready(),state,1)
        with self.assertRaises(PermissionError):driver._verify_ready(self.item(),dict(self.ready(),network_denied=False),state,1)
    def test_foreign_unit_never_matches_cleanup_authority(self):
        with self.assertRaises(PermissionError):SystemdDriver(CONFIG)._owned(self.item(),dict(self.state(),Description='Foreign service'))
    def test_helper_import_runs_nothing_and_only_fixed_jobs_exist(self):
        from mycyberai.kali_framework import native_payload
        self.assertEqual(native_payload.JOBS,{'echo','wait','tree','crash','flood'})
        source=Path(native_payload.__file__).read_text();self.assertNotIn('subprocess',source);self.assertNotIn('os.system',source)
