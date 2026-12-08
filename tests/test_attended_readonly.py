"""Offline read-only boundary checks. Systemd is mocked; no native commands run."""
import asyncio
from contextlib import ExitStack, nullcontext
import copy
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch,AsyncMock
from uuid import uuid4
from mycyberai.kali_framework import attended_readonly as ro
from mycyberai.kali_framework import attended_readonly_runner as rr
from mycyberai.kali_framework import attended_evidence as ev
from mycyberai.kali_framework import attended_payload as payload
from mycyberai.kali_framework import attended_policy
from mycyberai.kali_framework.attended_activation import SignedActivation,check_request,task_claims
from mycyberai.kali_framework.attended_policy import OPTIONAL_READONLY_BINARIES,Policy,UNPINNED_BINARY
from mycyberai.kali_framework.native_systemd import SystemdDriver,NativeRefused,unit_name
from mycyberai.kali_framework.store import TaskStore
from mycyberai.tutor.contracts import canonical,digest
import test_attended_synthetic_activation as fixture
import test_attended_synthetic_policy as policy_fixture

class Profiles(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.binary=Path(self.temp.name)/'binary';self.binary.write_bytes(b'OFFLINE FIXTURE')
        self.sha=hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.policy=SimpleNamespace(config=fixture.CONFIG,root=Path('/opt/reviewed'),data={'readonly':{'binaries':{v[0]:self.sha for v in ro.PROFILES.values()}}})
        p=patch.object(ro,'protected',return_value=self.binary);p.start();self.addCleanup(p.stop)
        # Keep exercising the fixed arguments and limits of parked profiles.
        p=patch.object(ro,'DISABLED_PROFILES',{});p.start();self.addCleanup(p.stop)
    def item(self,ident='attended.readonly.uname.v1'):
        plan=ro.plan(self.policy,ident);return {'id':str(uuid4()),'plan':plan,'plan_sha256':digest(plan)}
    def test_exact_eight_profiles_and_no_catalog_expansion(self):
        expected={
            'attended.readonly.uname.v1',
            'attended.readonly.nmap_version.v1',
            'attended.readonly.strings.v1',
            'attended.readonly.file.v1',
            'attended.readonly.sha256sum.v1',
            'attended.readonly.binwalk.v1',
            'attended.readonly.yara.v1',
            'attended.readonly.exiftool.v1',
        }
        self.assertEqual(set(ro.PROFILES),expected)
        self.assertEqual(set(payload.PROFILES),expected)
        for ident,argv in ro.PROFILES.items():self.assertEqual(ro.validate_plan(self.policy,self.item(ident))['argv'],list(argv))
        with self.assertRaises(PermissionError):ro.plan(self.policy,'nmap.scan')
        with self.assertRaises(PermissionError):ro.plan(self.policy,'strings.arbitrary')

    def test_all_profiles_plan_structure_and_limits(self):
        for ident,argv in ro.PROFILES.items():
            item=self.item(ident);plan=item['plan']
            self.assertEqual(plan['profile'],ident)
            self.assertEqual(plan['kind'],'native_readonly')
            self.assertEqual(plan['deadline_seconds'],5.0)
            self.assertEqual(plan['output_bytes'],4096)
            self.assertEqual(plan['argv'],list(argv))
            self.assertTrue(plan['argv'][0].startswith('/usr/bin/'))
            self.assertEqual(plan['binary_sha256'],self.sha)
            validated=ro.validate_plan(self.policy,item)
            self.assertEqual(validated['argv'],list(argv))

    def test_each_fixture_profile_accepts_only_reviewed_arguments(self):
        root='/opt/mycyberai-readonly/mycyberai/kali_framework/fixtures/'
        cases={
            'strings':('-a',root+'harmless.txt'),
            'file':('-b',root+'harmless.txt'),
            'sha256sum':(root+'harmless.txt',),
            'binwalk':('-B',root+'harmless.bin'),
            'yara':(root+'harmless.yar',root+'harmless.txt'),
            'exiftool':(root+'harmless.jpg',),
        }
        for tool,args in cases.items():
            ident=f'attended.readonly.{tool}.v1'
            executable='x86_64-linux-gnu-strings' if tool=='strings' else tool
            argv=['/usr/bin/'+executable,*args]
            with self.subTest(tool=tool):
                self.assertEqual(ro.validate_plan(self.policy,self.item(ident))['argv'],argv)
                self.assertEqual(payload.PROFILES[ident],tuple(argv))
            rejected=[argv+['--help']]
            for index,arg in enumerate(args,1):
                replacements=(root+'other.txt','/etc/shadow','harmless.txt') if arg.startswith(root) else ('--help',)
                for replacement in replacements:
                    changed=argv.copy();changed[index]=replacement;rejected.append(changed)
            for changed in rejected:
                item=self.item(ident);item['plan']['argv']=changed;item['plan_sha256']=digest(item['plan'])
                with self.subTest(tool=tool,argv=changed),self.assertRaises(NativeRefused):ro.validate_plan(self.policy,item)

    def policy_v2_data(self):
        fixture_policy=policy_fixture.PolicyTests();fixture_policy.setUp();self.addCleanup(fixture_policy.doCleanups)
        data=fixture_policy.data;data['version']=2
        for name in ('attended_readonly','attended_readonly_runner','attended_payload','attended_evidence'):
            source=f'mycyberai/kali_framework/{name}.py'
            (fixture_policy.root/source).write_bytes(b'pass\n')
            data['sources'][source]=hashlib.sha256(b'pass\n').hexdigest()
        return data

    def test_placeholder_and_missing_pins_refuse_before_launch(self):
        data=self.policy_v2_data()
        binaries={argv[0]:UNPINNED_BINARY if argv[0] in OPTIONAL_READONLY_BINARIES else self.sha
                  for argv in ro.PROFILES.values()}
        data['readonly']={'binaries':binaries}
        policy=Policy(data,self.sha)
        declared=dict(data,readonly={'binaries':dict(binaries,**{'/usr/bin/perl':UNPINNED_BINARY}),
                                     'scripts':{'/usr/bin/exiftool':'/usr/bin/perl'}})
        with self.assertRaisesRegex(NativeRefused,'verified SHA256'):
            ro.plan(Policy(declared,self.sha),'attended.readonly.exiftool.v1')
        declared['readonly']['scripts']['/usr/bin/exiftool']='/bin/sh'
        with self.assertRaisesRegex(NativeRefused,'Unreviewed'):Policy(declared,self.sha)
        with patch('os.getuid',return_value=0,create=True),patch('os.geteuid',return_value=0,create=True),patch.object(attended_policy,'host',return_value=data['host']),patch.object(attended_policy,'private_dir'),patch.object(policy,'_admin_artifacts'),patch.object(attended_policy,'protected',side_effect=lambda p:self.binary if p in binaries else Path(p)) as check:
            policy.check()
            checked={call.args[0] for call in check.call_args_list}
            self.assertEqual(checked & binaries.keys(),{'/usr/bin/uname','/usr/bin/nmap'})
        driver=ro.ReadonlyDriver(policy,SimpleNamespace())
        for ident,argv in ro.PROFILES.items():
            if binaries[argv[0]]!=UNPINNED_BINARY:continue
            item=self.item(ident)
            with self.subTest(ident=ident),patch.object(ro,'protected') as check,patch.object(ro,'launch_argv') as launch:
                with self.assertRaisesRegex(NativeRefused,'verified SHA256'):driver._launch_argv(item)
                with patch('sys.argv',['helper',ident,UNPINNED_BINARY,'fixture.service','b'*64]),patch.object(payload.os,'execve') as execute:
                    with self.assertRaises(SystemExit) as error:payload.main()
                    self.assertEqual(error.exception.code,2);execute.assert_not_called()
                del policy.data['readonly']['binaries'][argv[0]]
                with self.assertRaisesRegex(NativeRefused,'verified SHA256'):driver._launch_argv(item)
                check.assert_not_called();launch.assert_not_called()

    def test_install_pins_pass_policy_check_and_bind_each_profile(self):
        data=self.policy_v2_data()
        template=Path(__file__).resolve().parents[1]/'docs/arch-b-attended-readonly/readonly-kali-pins.json'
        data['readonly']=json.loads(template.read_text(encoding='utf-8'))
        binaries=data['readonly']['binaries']
        binaries['/usr/bin/nmap']=self.sha
        policy=Policy(data,self.sha)
        sha256=hashlib.sha256
        # Model owner-verified Kali bytes by supplying their measured digests.
        measured={path.encode():sha for path,sha in binaries.items()}
        def artifact(path):
            if path not in binaries:return Path(path)
            return SimpleNamespace(stat=lambda:SimpleNamespace(st_size=len(path)),read_bytes=path.encode)
        def measured_sha(raw):
            return SimpleNamespace(hexdigest=lambda:measured[raw]) if raw in measured else sha256(raw)
        with patch('os.getuid',return_value=0,create=True),patch('os.geteuid',return_value=0,create=True),patch.object(attended_policy,'host',return_value=data['host']),patch.object(attended_policy,'private_dir'),patch.object(policy,'_admin_artifacts'),patch.object(attended_policy,'protected',side_effect=artifact),patch.object(ro,'protected',side_effect=artifact),patch.object(hashlib,'sha256',side_effect=measured_sha):
            policy.check()
            for tool,paths in {
                'uname':('/usr/bin/uname',),
                'strings':('/usr/bin/x86_64-linux-gnu-strings',),
                'file':('/usr/bin/file',),
                'sha256sum':('/usr/bin/sha256sum',),
                'exiftool':('/usr/bin/perl','/usr/bin/exiftool'),
            }.items():
                ident=f'attended.readonly.{tool}.v1'
                for index,path in enumerate(paths):
                    with self.subTest(tool=tool,path=path):
                        value=ro.plan(policy,ident)
                        self.assertEqual(value['argv'][index],path)
                        key=('binary_sha256','script_sha256')[index]
                        original=binaries[path]
                        self.assertEqual(value[key],original)
                        ro.validate_plan(policy,{'plan':value,'plan_sha256':digest(value)})
                        policy.data['readonly']['binaries'][path]='0'*64
                        wrong=ro.plan(policy,ident)
                        with self.assertRaisesRegex(NativeRefused,'digest mismatch'):
                            ro.validate_plan(policy,{'plan':wrong,'plan_sha256':digest(wrong)})
                        with self.assertRaisesRegex(NativeRefused,'integrity mismatch'):policy.check()
                        policy.data['readonly']['binaries'][path]=original

    def test_disabled_profiles_refuse_even_with_pins(self):
        with patch.object(ro,'DISABLED_PROFILES',payload.DISABLED_PROFILES):
            for tool,reason in (('binwalk','Python script'),('yara','absent')):
                ident=f'attended.readonly.{tool}.v1'
                with self.subTest(tool=tool):
                    with self.assertRaisesRegex(NativeRefused,reason):self.item(ident)
                    with patch('sys.argv',['helper',ident,self.sha,'fixture.service','b'*64]),patch('sys.stderr',new_callable=io.StringIO) as stderr,patch.object(payload,'open_pinned') as opened,patch.object(payload.os,'execve') as execute:
                        with self.assertRaises(SystemExit) as error:payload.main()
                        self.assertEqual(error.exception.code,2)
                        self.assertIn(reason,stderr.getvalue())
                        opened.assert_not_called();execute.assert_not_called()

    def test_untrusted_fixture_refused_before_launch(self):
        item=self.item('attended.readonly.yara.v1')
        with patch.object(ro,'protected',side_effect=[self.binary,NativeRefused('Untrusted fixture')]) as check:
            with self.assertRaisesRegex(NativeRefused,'Untrusted fixture'):ro.validate_plan(self.policy,item)
            self.assertEqual(check.call_args.args,(item['plan']['argv'][1],))

    def test_script_plan_and_launch_bind_both_pins(self):
        ident='attended.readonly.exiftool.v1'
        script,*args=ro.PROFILES[ident]
        interpreter='/usr/bin/perl'
        script_file=self.binary.with_name('script')
        script_file.write_bytes(b'#!/usr/bin/perl\n')
        script_sha=hashlib.sha256(script_file.read_bytes()).hexdigest()
        self.policy.data['readonly']={'binaries':{interpreter:self.sha,script:script_sha},
                                      'scripts':{script:interpreter}}
        item=self.item(ident)
        with patch.object(ro,'protected',side_effect=lambda path:script_file if path==script else self.binary):
            value=ro.validate_plan(self.policy,item)
            self.assertEqual(value['argv'],[interpreter,script,*args])
            self.assertEqual(value['binary_sha256'],self.sha)
            self.assertEqual(value['script_sha256'],script_sha)
            command=ro.ReadonlyDriver(self.policy,SimpleNamespace())._launch_argv(item)
            self.assertEqual(command[-6:],[ident,self.sha,unit_name(item['id']),item['plan_sha256'],interpreter,script_sha])
            for path in (self.binary,script_file):
                with self.subTest(path=path):
                    original=path.read_bytes()
                    path.write_bytes(b'changed')
                    with self.assertRaisesRegex(NativeRefused,'digest mismatch'):ro.validate_plan(self.policy,item)
                    path.write_bytes(original)
        binaries=self.policy.data['readonly']['binaries']
        for path in (interpreter,script):
            original=binaries.pop(path)
            for missing in (True,False):
                if not missing:binaries[path]=UNPINNED_BINARY
                with self.subTest(path=path,missing=missing),self.assertRaisesRegex(NativeRefused,'verified SHA256'):
                    self.item(ident)
            binaries[path]=original
        self.policy.data['readonly']['scripts'][script]='/bin/sh'
        with self.assertRaisesRegex(NativeRefused,'Unreviewed'):self.item(ident)

    def test_readonly_rejects_extra_arguments_even_with_rehashed_plan(self):
        for ident in ro.PROFILES:
            item=self.item(ident);item['plan']['argv'].append('--help');item['plan_sha256']=digest(item['plan'])
            with self.subTest(ident=ident),self.assertRaises(PermissionError):ro.validate_plan(self.policy,item)

    def test_readonly_rejects_modified_argument_value(self):
        for ident in ro.PROFILES:
            item=self.item(ident);item['plan']['argv'][-1]='/etc/shadow';item['plan_sha256']=digest(item['plan'])
            with self.subTest(ident=ident),self.assertRaises(PermissionError):ro.validate_plan(self.policy,item)

    def test_readonly_rejects_changed_binary_path(self):
        for ident in ro.PROFILES:
            for bad in ('/bin/sh','/usr/bin/python3','/usr/bin/other'):
                item=self.item(ident);item['plan']['argv'][0]=bad;item['plan_sha256']=digest(item['plan'])
                with self.subTest(ident=ident,bad=bad),self.assertRaises(PermissionError):ro.validate_plan(self.policy,item)

    def test_fixture_files_exist_and_are_safe(self):
        fixtures_dir=Path('mycyberai/kali_framework/fixtures')
        self.assertTrue(fixtures_dir.is_dir())
        expected_files={'harmless.txt','harmless.yar','harmless.bin','harmless.jpg'}
        found={p.name for p in fixtures_dir.iterdir()}
        self.assertTrue(expected_files.issubset(found))
        for name in expected_files:
            file_path=fixtures_dir/name
            self.assertTrue(file_path.is_file())
            self.assertFalse(name.endswith('.py'))
            size=file_path.stat().st_size
            self.assertGreater(size,0)
            self.assertLessEqual(size,4096)
    def test_binary_hash_mismatch_fails_before_spawn(self):
        item=self.item();self.binary.write_bytes(b'TAMPERED')
        with patch('asyncio.create_subprocess_exec')as spawn,self.assertRaises(PermissionError):ro.ReadonlyDriver(self.policy,SimpleNamespace())._launch_argv(item)
        spawn.assert_not_called()
    def test_service_properties_uid_and_command_are_fixed(self):
        argv=ro.ReadonlyDriver(self.policy,SimpleNamespace())._launch_argv(self.item())
        for value in ('PrivateNetwork=yes','RestrictAddressFamilies=AF_UNIX','CapabilityBoundingSet=','NoNewPrivileges=yes','ProtectSystem=strict','ProtectHome=yes','PrivateTmp=yes','PrivateDevices=yes','MemoryMax=134217728','TasksMax=16','CPUQuota=25%','RuntimeMaxSec=5.0s','KillMode=control-group','User=1000','Group=1000','SupplementaryGroups='):
            self.assertIn('--property='+value,argv)
        self.assertNotIn('--user',argv);self.assertIn('--system',argv);self.assertNotIn('/bin/sh',argv)
        self.assertEqual(argv[-4],'attended.readonly.uname.v1')
    def test_worker_uid_zero_rejected(self):
        self.policy.config=replace(self.policy.config,uid=0)
        with self.assertRaises(PermissionError):ro.ReadonlyDriver(self.policy,SimpleNamespace())
    def test_untrusted_binary_ancestry_refused(self):
        with patch.object(ro,'protected',side_effect=PermissionError('Writable ancestor')),self.assertRaises(PermissionError):ro.validate_plan(self.policy,self.item())
    def test_modified_limits_and_profile_digest_rejected(self):
        for key,value in [('deadline_seconds',6),('output_bytes',8192),('profile_sha256','f'*64)]:
            item=self.item();item['plan'][key]=value;item['plan_sha256']=digest(item['plan'])
            with self.subTest(key=key),self.assertRaises(PermissionError):ro.validate_plan(self.policy,item)

class Evidence(unittest.TestCase):
    def row(self,previous='0'*64):
        row=dict(prev_hash=previous,request_digest='a'*64,approval_digest='b'*64,unit='fixture.service',uid=1000,exit_code=0,
            stdout_sha256=hashlib.sha256(b'fixture').hexdigest(),stdout_bytes=7,started=1,ended=2,host={'machine':'c'*64,'boot':str(uuid4())},status='COMPLETED')
        return dict(row,hash=digest(row))
    def test_valid_chain_and_tamper_detection(self):
        first=self.row();second=self.row(first['hash']);raw=(canonical(first)+'\n'+canonical(second)+'\n').encode()
        self.assertEqual(ev.verify_bytes(raw),(2,second['hash']))
        for changed in (raw.replace(b'COMPLETED',b'FORGED'),raw[:-1],(canonical(second)+'\n').encode()):
            with self.subTest(),self.assertRaises(PermissionError):ev.verify_bytes(changed)
    def test_malformed_and_extra_fields_refused(self):
        for raw in (b'[]\n',b'{}\n',b'bad\n',(canonical(dict(self.row(),secret='no'))+'\n').encode()):
            with self.subTest(),self.assertRaises((PermissionError,ValueError)):ev.verify_bytes(raw)
    def test_chain_is_not_falsely_claimed_to_be_authenticated(self):
        self.assertIn('not independently authenticated',ev.__doc__)

class Payload(unittest.TestCase):
    def test_script_command_keeps_verified_descriptors_and_rejects_shebang_flags(self):
        interpreter='/usr/bin/perl'
        script='/usr/bin/exiftool'
        argv=[interpreter,script,'fixed-image.jpg']
        for flags in (b'',b' -w',b' -e',b' -E',b' -M',b' -I',b' -x',b' -d',b' -we'):
            with self.subTest(flags=flags),ExitStack() as stack,patch.object(payload,'open_pinned',side_effect=[10,11]) as verify:
                with patch.object(payload.os,'read',side_effect=[b'\x7fELF',b'#!/usr/bin/perl'+flags+b'\n']),patch.object(payload.os,'lseek'),patch.object(payload.os,'set_inheritable') as inherit:
                    if flags in (b'',b' -w'):
                        result=payload.pinned_command(stack,argv,'a'*64,'b'*64)
                        self.assertEqual(result,(10,[interpreter,'/proc/self/fd/11','fixed-image.jpg']))
                        self.assertEqual([call.args[1:] for call in verify.call_args_list],[(interpreter,'a'*64),(script,'b'*64)])
                        inherit.assert_called_once_with(11,True)
                    else:
                        with self.assertRaises(SystemExit):payload.pinned_command(stack,argv,'a'*64,'b'*64)
                        inherit.assert_not_called()

    def test_payload_rejects_missing_interpreter_declaration_and_non_elf_interpreter(self):
        for script_pin in (None,'b'*64):
            with self.subTest(script_pin=script_pin),ExitStack() as stack,patch.object(payload,'open_pinned',return_value=10),patch.object(payload.os,'read',return_value=b'#!/usr/bin/perl\n'):
                with self.assertRaises(SystemExit):payload.pinned_command(stack,['/usr/bin/exiftool'],'a'*64,script_pin)

    def test_payload_rejects_interpreter_flags_and_placeholders_before_sandbox_checks(self):
        base=['helper','attended.readonly.exiftool.v1','a'*64,'fixture.service','b'*64]
        for args in (base+['/usr/bin/perl -e','c'*64],base+['/usr/bin/perl',UNPINNED_BINARY],
                     [*base[:2],UNPINNED_BINARY,*base[3:],'/usr/bin/perl','c'*64]):
            with self.subTest(args=args),patch('sys.argv',args),patch.object(payload.os,'execve') as execute:
                with self.assertRaises(SystemExit) as failure:payload.main()
                self.assertEqual(failure.exception.code,2)
                execute.assert_not_called()

    def test_network_family_available_refuses_before_exec(self):
        import io
        unit=unit_name(str(uuid4()))
        def fakeopen(path,**kwargs):return io.StringIO('0::/system.slice/'+unit)
        with patch('sys.argv',['helper','attended.readonly.uname.v1','a'*64,unit,'b'*64]),patch.object(payload.os,'getuid',return_value=1000,create=True),patch.object(payload.os,'geteuid',return_value=1000,create=True),patch('builtins.open',side_effect=fakeopen),patch.object(payload.socket,'AF_UNIX',1,create=True),patch.object(payload.socket,'socket')as socket,patch.object(payload.os,'execve')as execute:
            with self.assertRaises(SystemExit)as error:payload.main()
            self.assertEqual(error.exception.code,4);socket.assert_called_once();execute.assert_not_called()
    def test_extra_helper_argument_refused_before_any_exec(self):
        with patch('sys.argv',['helper']*6),patch.object(payload.os,'execve')as execute,self.assertRaises(SystemExit):payload.main()
        execute.assert_not_called()

class Runner(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        f=fixture.ActivationTests();f.setUp();self.addCleanup(f.doCleanups);self.f=f
        self.policy=f.policy;self.policy.data['version']=2
        self.binary=self.policy.state/'test-binary';self.binary.write_bytes(b'FIXTURE')
        self.policy.root=self.policy.state/'source';self.policy.data['readonly']={'binaries':{v[0]:hashlib.sha256(b'FIXTURE').hexdigest() for v in ro.PROFILES.values()}}
        self.handlers={};self.evidence=[];self.drivers=[]
        def patched(target,*args,**kwargs):
            p=patch(target,*args,**kwargs);p.start();self.addCleanup(p.stop)
        for module in (ro,rr):patched(module.__name__+'.protected',side_effect=lambda p,*a,**k:Path(p))
        patched(ro.__name__+'.protected',return_value=self.binary)
        patched(rr.__name__+'.private_dir',side_effect=lambda p,*a:p)
        patched(rr.__name__+'.foreground',return_value=True)
        patched(rr.__name__+'.coordinator',side_effect=lambda p:nullcontext())
        patched(rr.__name__+'.OpenSSL',return_value=f.crypto)
        patched(rr.__name__+'.append',side_effect=lambda p,row:self.evidence.append(row))
        patched('os.fchmod',create=True)
        loop=asyncio.get_running_loop()
        p=patch.object(loop,'add_signal_handler',side_effect=lambda kind,call:self.handlers.__setitem__(kind,call));p.start();self.addCleanup(p.stop)
        p=patch.object(loop,'remove_signal_handler');p.start();self.addCleanup(p.stop)
        def activation(*args,**kwargs):return SignedActivation(*args,**kwargs,observe=lambda:self.policy.data['host'])
        patched(rr.__name__+'.SignedActivation',side_effect=activation)
        self.setup_request()
    def setup_request(self):
        now=time.time();self.f.clock.value=now
        folder=self.policy.state/('session-'+str(uuid4()));folder.mkdir()
        tasks=TaskStore(folder/'tasks.sqlite3');tasks.initialize();task=task_claims(tasks.create(ro.plan(self.policy,'attended.readonly.uname.v1')))
        self.request=dict(self.f.request,session_id=folder.name[8:],ledger=str(folder/'tasks.sqlite3'),task=task)
        self.path=folder/'request.json';self.path.write_text(canonical(self.request))
        now=time.time()
        body=dict(self.f.body,purpose='ATTENDED_READONLY_V1',request_sha256=digest(self.request),issued_at=now,expires_at=now+30,nonce=str(uuid4()))
        self.approval=self.policy.approvals/(str(uuid4())+'.json');self.approval.write_text(canonical(self.f.sign(body)))
    def driver(self,mode='success'):
        outer=self
        class Driver:
            def __init__(self,policy,activation):
                self.activation=activation;self.exit_code=None;self.stdout_hash=hashlib.sha256();self.stdout_bytes=0;self.cleanups=0;outer.drivers.append(self)
            async def execute(self,item,recheck,emit):
                self.activation.require('launch',item);recheck();self.activation.require('release_payload',item)
                if mode=='wait':
                    outer.handlers[__import__('signal').SIGINT]();await asyncio.Event().wait()
                if mode=='overflow':raise NativeRefused('Worker output limit')
                self.stdout_hash.update(b'fixture');self.stdout_bytes=7;self.exit_code=0
            async def cleanup(self,item):self.cleanups+=1;return True
        return Driver
    async def test_readonly_approval_tampering_expiry_host_boot_and_configuration_refuse_before_driver(self):
        original=json.loads(self.approval.read_text())
        for kind in ('digest','expired','host','boot','config','signature'):
            request=copy.deepcopy(self.request);envelope=copy.deepcopy(original)
            if kind=='digest':envelope['body']['request_sha256']='f'*64
            elif kind=='expired':envelope['body']['expires_at']=time.time()-1
            elif kind=='host':request['host']=dict(request['host'],machine='f'*64)
            elif kind=='boot':request['host']=dict(request['host'],boot=str(uuid4()))
            elif kind=='config':request['config_sha256']='f'*64
            else:envelope['signature']='0'*128
            if kind!='signature':envelope=self.f.sign(envelope['body'])
            self.path.write_text(canonical(request));self.approval.write_text(canonical(envelope))
            with self.subTest(kind=kind),patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):
                await rr.run(self.policy,self.path,self.approval)
            driver.assert_not_called()
    async def test_existing_launch_intent_cannot_be_overwritten(self):
        active=self.policy.state/'active.json';active.write_text('ORIGINAL INTERRUPTED INTENT')
        with patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):await rr.run(self.policy,self.path,self.approval)
        driver.assert_not_called();self.assertEqual(active.read_text(),'ORIGINAL INTERRUPTED INTENT')
    async def test_malformed_stop_state_fails_closed(self):
        (self.policy.state/'stop-corrupt.json').write_text('{}')
        with patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):await rr.run(self.policy,self.path,self.approval)
        driver.assert_not_called()
    async def test_stop_survives_changed_binary_for_restrictive_cleanup(self):
        (self.policy.state/'active.json').write_text(canonical({'request':self.request}));self.binary.write_bytes(b'CHANGED')
        with patch.object(rr,'ReadonlyDriver',self.driver()):await rr.stop(self.policy,self.path)
        self.assertEqual(self.drivers[-1].cleanups,1)
    async def test_valid_first_run_evidence_and_replay_refused(self):
        with patch.object(rr,'ReadonlyDriver',self.driver()):self.assertEqual(await rr.run(self.policy,self.path,self.approval),0)
        self.assertEqual(self.evidence[0]['stdout_sha256'],hashlib.sha256(b'fixture').hexdigest());self.assertEqual(self.evidence[0]['stdout_bytes'],7)
        self.assertEqual(self.evidence[0]['exit_code'],0)
        with patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):await rr.run(self.policy,self.path,self.approval)
        driver.assert_not_called()
    async def test_signal_stop_persists_and_old_approval_cannot_restart(self):
        with patch.object(rr,'ReadonlyDriver',self.driver('wait')):self.assertEqual(await rr.run(self.policy,self.path,self.approval),1)
        self.assertTrue(list(self.policy.state.glob('stop-*.json')));self.assertEqual(self.evidence[-1]['status'],'CANCELLED')
        with patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):await rr.run(self.policy,self.path,self.approval)
        driver.assert_not_called()
        self.setup_request()
        with patch.object(rr,'ReadonlyDriver',self.driver()):self.assertEqual(await rr.run(self.policy,self.path,self.approval),0)
    async def test_output_overflow_is_nonpassing_and_cleanup_runs(self):
        with patch.object(rr,'ReadonlyDriver',self.driver('overflow')):self.assertEqual(await rr.run(self.policy,self.path,self.approval),1)
        self.assertEqual(self.evidence[-1]['status'],'REFUSED_OR_FAILED');self.assertEqual(self.drivers[-1].cleanups,1)
    async def test_nonforeground_refuses_before_driver(self):
        with patch.object(rr,'foreground',return_value=False),patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):await rr.run(self.policy,self.path,self.approval)
        driver.assert_not_called()
    async def test_stop_subcommand_exact_recorded_unit_only(self):
        (self.policy.state/'active.json').write_text(canonical({'request':self.request}))
        with patch.object(rr,'ReadonlyDriver',self.driver()):await rr.stop(self.policy,self.path)
        self.assertEqual(self.drivers[-1].cleanups,1);self.assertFalse((self.policy.state/'active.json').exists())
        self.assertTrue(TaskStore(self.request['ledger']).stopped())
    async def test_stop_wrong_request_never_constructs_driver(self):
        (self.policy.state/'active.json').write_text(canonical({'request':{}}))
        with patch.object(rr,'ReadonlyDriver')as driver,self.assertRaises(PermissionError):await rr.stop(self.policy,self.path)
        driver.assert_not_called()

class Ownership(unittest.TestCase):
    def test_root_owned_file_with_writable_ancestor_is_rejected(self):
        from mycyberai.kali_framework import attended_policy
        import stat
        parent=SimpleNamespace(stat=lambda:SimpleNamespace(st_uid=0,st_mode=stat.S_IFDIR|0o777))
        class File:
            parents=[parent]
            def is_absolute(self):return True
            def resolve(self):return self
            def lstat(self):return SimpleNamespace(st_uid=0,st_mode=stat.S_IFREG|0o644)
        with patch.object(attended_policy,'Path',return_value=File()),self.assertRaises(PermissionError):attended_policy.protected('/opt/reviewed/binary')
    def test_openssl_absence_is_a_failure_not_a_skip(self):
        from attended_openssl_fixture import fixture_openssl
        with patch('pathlib.Path.is_file',return_value=False),self.assertRaises(AssertionError):fixture_openssl()
    def test_openssl_tamper_is_refused(self):
        from attended_openssl_fixture import fixture_openssl
        with patch('pathlib.Path.is_file',return_value=True),patch('pathlib.Path.read_bytes',return_value=b'wrong provider'),self.assertRaises(AssertionError):fixture_openssl()

class EvidenceAppend(unittest.TestCase):
    def setUp(self):
        import os
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.path=Path(self.temp.name)/'evidence.jsonl'
        def patched(target,*args,**kwargs):
            p=patch(target,*args,**kwargs);p.start();self.addCleanup(p.stop)
        import sys
        p=patch.dict(sys.modules,{'fcntl':SimpleNamespace(LOCK_EX=1,flock=lambda *args:None)});p.start();self.addCleanup(p.stop)
        patched('mycyberai.kali_framework.attended_policy.private_dir',side_effect=lambda p,u:p)
        for name in ('O_NOFOLLOW','O_CLOEXEC'):patched('os.'+name,0,create=True)
        real=os.fstat
        def rootstat(fd):
            item=real(fd);return SimpleNamespace(st_uid=0,st_mode=0o100600,st_nlink=1,st_size=item.st_size)
        patched('os.fstat',side_effect=rootstat)
    def record(self):
        row=Evidence().row();row.pop('hash');row.pop('prev_hash');return row
    def test_append_preserves_prior_bytes_and_chains(self):
        ev.append(self.path,self.record());first=self.path.read_bytes();ev.append(self.path,self.record())
        self.assertTrue(self.path.read_bytes().startswith(first));self.assertEqual(ev.verify_bytes(self.path.read_bytes())[0],2)
    def test_tampered_chain_is_not_overwritten(self):
        self.path.write_bytes(b'COMPROMISED ORIGINAL')
        with self.assertRaises(PermissionError):ev.append(self.path,self.record())
        self.assertEqual(self.path.read_bytes(),b'COMPROMISED ORIGINAL')
    def test_partial_append_is_nonpassing_and_preserved(self):
        import os
        write=os.write
        with patch('os.write',side_effect=lambda fd,raw:write(fd,raw[:-1])),self.assertRaises(PermissionError):ev.append(self.path,self.record())
        damaged=self.path.read_bytes()
        with self.assertRaises(PermissionError):ev.append(self.path,self.record())
        self.assertEqual(self.path.read_bytes(),damaged)
    def test_nonroot_evidence_file_is_refused(self):
        with patch('os.fstat',return_value=SimpleNamespace(st_uid=1000,st_mode=0o100600,st_nlink=1,st_size=0)),self.assertRaises(PermissionError):ev.append(self.path,self.record())

class OutputCapture(unittest.IsolatedAsyncioTestCase):
    async def test_real_driver_wrapper_hashes_stdout_and_refuses_overflow(self):
        p=Profiles();p.setUp();self.addCleanup(p.doCleanups)
        process=SimpleNamespace(stdout=SimpleNamespace(readline=AsyncMock(return_value=b'READY'),read=AsyncMock(side_effect=[b'hello',b'x'*4096])))
        driver=ro.ReadonlyDriver(p.policy,SimpleNamespace())
        with patch.object(SystemdDriver,'_spawn',new=AsyncMock(return_value=process)):
            result=await driver._spawn('launch',p.item(),'MOCK')
            self.assertEqual(await result.stdout.readline(),b'READY');self.assertEqual(await result.stdout.read(1024),b'hello')
            self.assertEqual(driver.stdout_hash.hexdigest(),hashlib.sha256(b'hello').hexdigest())
            with self.assertRaises(PermissionError):await result.stdout.read(4096)

    async def test_all_profiles_reject_oversized_output(self):
        p=Profiles();p.setUp();self.addCleanup(p.doCleanups)
        for ident in ro.PROFILES:
            process=SimpleNamespace(stdout=SimpleNamespace(readline=AsyncMock(return_value=b'READY'),read=AsyncMock(return_value=b'A'*4097)))
            driver=ro.ReadonlyDriver(p.policy,SimpleNamespace())
            with patch.object(SystemdDriver,'_spawn',new=AsyncMock(return_value=process)):
                result=await driver._spawn('launch',p.item(ident),'MOCK')
                with self.subTest(ident=ident),self.assertRaises(PermissionError):
                    await result.stdout.read(4097)

class DedicatedIdentity(unittest.TestCase):
    def test_normal_login_identity_cannot_be_used_as_worker(self):
        p=Profiles();p.setUp();self.addCleanup(p.doCleanups)
        account=SimpleNamespace(pw_name='normal-user',pw_gid=1000,pw_shell='/bin/bash',pw_dir='/home/user')
        import sys
        with patch.dict(sys.modules,{'pwd':SimpleNamespace(getpwuid=lambda uid:account)}),patch('os.getuid',return_value=0,create=True),patch('os.geteuid',return_value=0,create=True),self.assertRaises(PermissionError):ro.ReadonlyDriver(p.policy,SimpleNamespace())._validate_controls()
    def test_dedicated_nonlogin_account_passes_control_identity_check(self):
        p=Profiles();p.setUp();self.addCleanup(p.doCleanups)
        account=SimpleNamespace(pw_name='mycyberai-readonly-worker',pw_gid=1000,pw_shell='/usr/sbin/nologin',pw_dir='/nonexistent')
        import sys
        with patch.dict(sys.modules,{'pwd':SimpleNamespace(getpwuid=lambda uid:account)}),patch('os.getuid',return_value=0,create=True),patch('os.geteuid',return_value=0,create=True):ro.ReadonlyDriver(p.policy,SimpleNamespace())._validate_controls()

class LocalConsole(unittest.TestCase):
    def test_remote_pty_is_not_local_owner_presence(self):
        from mycyberai.kali_framework import attended_runner as runner
        with patch.object(runner,'foreground',return_value=True),patch.object(runner.sys,'stdin',SimpleNamespace(fileno=lambda:0)),patch('os.isatty',return_value=True),patch('os.ttyname',return_value='/dev/pts/3',create=True):self.assertFalse(runner.local_foreground())
    def test_only_foreground_local_vt_is_accepted(self):
        from mycyberai.kali_framework import attended_runner as runner
        with patch.object(runner,'foreground',return_value=True),patch.object(runner.sys,'stdin',SimpleNamespace(fileno=lambda:0)),patch('os.isatty',return_value=True),patch('os.ttyname',return_value='/dev/tty3',create=True),patch('os.tcgetpgrp',return_value=99,create=True),patch('os.getpgrp',return_value=99,create=True):self.assertTrue(runner.local_foreground())
