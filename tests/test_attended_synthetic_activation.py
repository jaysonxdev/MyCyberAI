"""Offline signed-activation fixtures; no real credentials or worker processes."""
import asyncio
import copy
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch,MagicMock
from uuid import uuid4
from mycyberai.kali_framework.attended_activation import ReplayStore,SignedActivation,check_request,task_claims
from mycyberai.kali_framework.attended_policy import DOMAIN,SPKI,PKCS8,Policy,OpenSSL,strict
from mycyberai.kali_framework.attended_runner import confirm_owner,write_new
from mycyberai.kali_framework.attended_profiles import qualification_profiles
from mycyberai.kali_framework.store import TaskStore
from mycyberai.tutor.contracts import canonical,digest
from test_native_synthetic_worker import CONFIG,FakeDriver

# Published disposable Ed25519 pair; NEVER a deployment key.
SEED=bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
PUBLIC=SPKI+bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')

class Clock:
    def __init__(self):self.value=1000.0
    def __call__(self):return self.value

class FixtureCrypto:
    """Fake signature used for state-machine tests, not Ed25519 evidence."""
    def sign(self,message):return hmac.digest(b'fixture-only',message,'sha512')
    def verify(self,message,signature):return hmac.compare_digest(self.sign(message),signature)

class FixturePolicy:
    def __init__(self,root):
        self.state=Path(root);self.approvals=self.state/'owner-approvals';self.approvals.mkdir()
        self.config=CONFIG;self.sha='1'*64;self.public=PUBLIC;self.key_id=hashlib.sha256(PUBLIC).hexdigest()
        self.data={'host':{'machine':'a'*64,'boot':str(uuid4())},'store_id':str(uuid4())};self.bad_source=False
    def check(self,**kwargs):
        if self.bad_source:raise PermissionError('Synthetic source changed')
    def session(self,request):return self.state/('session-'+request['session_id'])

class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        for name in ('O_NOCTTY','O_NOFOLLOW','O_CLOEXEC'):
            fixture=patch('os.'+name,0,create=True);fixture.start();self.addCleanup(fixture.stop)
        self.clock=Clock();self.policy=FixturePolicy(self.temp.name);self.crypto=FixtureCrypto()
        self.patch=patch('mycyberai.kali_framework.attended_activation.protected',side_effect=lambda path,*a,**k:Path(path));self.patch.start();self.addCleanup(self.patch.stop)
        patcher=patch('os.getuid',return_value=1000,create=True);patcher.start();self.addCleanup(patcher.stop)
        self.store=ReplayStore(self.policy.state/'replay.sqlite3',self.policy.data['store_id'],clock=self.clock);self.store.provision()
        session=str(uuid4());folder=self.policy.state/('session-'+session);folder.mkdir()
        self.tasks=TaskStore(folder/'tasks.sqlite3',self.clock);self.tasks.initialize()
        plan=qualification_profiles(CONFIG).plan('systemd.synthetic.echo.v1',{'kind':'synthetic_fixture','id':'uid-1000'})
        task=task_claims(self.tasks.create(plan))
        self.request={'version':1,'policy_sha256':self.policy.sha,'host':self.policy.data['host'],'config_sha256':CONFIG.sha256,
            'store_id':self.policy.data['store_id'],'session_id':session,'ledger':str(folder/'tasks.sqlite3'),'task':task}
        self.body={'purpose':'ATTENDED_SYNTHETIC_V1','policy_sha256':self.policy.sha,'request_sha256':digest(self.request),'key_id':self.policy.key_id,'operator_uid':0,'issued_at':1000.0,'expires_at':1030.0,'nonce':str(uuid4())}
        self.envelope=self.sign(self.body)
    def sign(self,body):return {'body':copy.deepcopy(body),'signature':self.crypto.sign(DOMAIN+canonical(body).encode()).hex()}
    def provider(self,request=None,envelope=None,**kwargs):
        values=dict(observe=lambda:self.policy.data['host'],clock=self.clock,monotonic=self.clock,foreground=lambda:True);values.update(kwargs)
        return SignedActivation(self.policy,request or self.request,envelope or self.envelope,self.store,self.crypto,**values)
    def item(self):return dict(self.request['task'],attempt=str(uuid4()))
    def test_exact_signed_task_can_launch_and_release_once(self):
        provider=self.provider();provider.arm();item=self.item()
        provider.require('service_start',None);provider.require('launch_intent',item);provider.require('launch',item);provider.require('release_payload',item)
        with self.assertRaises(PermissionError):provider.require('release_payload',item)
        provider.require('cleanup',item);provider.finish()
    def test_missing_malformed_unsigned_and_forged_approvals_rejected(self):
        for envelope in ({},[],None,{'body':self.body,'signature':'0'*128},dict(self.envelope,unexpected=True)):
            with self.subTest(envelope=type(envelope).__name__):
                provider=SignedActivation(self.policy,self.request,envelope,self.store,self.crypto,observe=lambda:self.policy.data['host'],clock=self.clock,monotonic=self.clock,foreground=lambda:True)
                with self.assertRaises((PermissionError,ValueError,TypeError)):provider.arm()
    def test_wrong_operator_and_key_id_rejected_even_with_fixture_signature(self):
        for field,value in [('operator_uid',1000),('operator_uid','root'),('key_id','f'*64),('purpose','C1_APPROVAL')]:
            body=dict(self.body,**{field:value})
            with self.subTest(field=field),self.assertRaises(PermissionError):self.provider(envelope=self.sign(body)).arm()
    def test_expired_future_and_excessive_lifetime_refused(self):
        for start,end in [(900,999),(1001,1030),(1000,1100)]:
            body=dict(self.body,issued_at=start,expires_at=end)
            with self.subTest(start=start,end=end),self.assertRaises(PermissionError):self.provider(envelope=self.sign(body)).arm()
    def test_wrong_host_and_boot_refused(self):
        for observed in [dict(self.policy.data['host'],machine='b'*64),dict(self.policy.data['host'],boot=str(uuid4()))]:
            with self.subTest(observed=observed),self.assertRaises(PermissionError):self.provider(observe=lambda:observed).arm()
    def test_wrong_configuration_and_scope_refused(self):
        request=copy.deepcopy(self.request);request['config_sha256']='b'*64
        with self.assertRaises(PermissionError):self.provider(request=request)
        request=copy.deepcopy(self.request);request['task']['plan']['argv'][0]='nmap'
        with self.assertRaises(PermissionError):self.provider(request=request)
    def test_expiry_stops_launch_but_allows_exact_cleanup(self):
        provider=self.provider();provider.arm();item=self.item();provider.require('launch',item)
        self.clock.value+=31
        with self.assertRaises(PermissionError):provider.require('release_payload',item)
        provider.require('cleanup',item)
    def test_terminal_loss_stops_go_but_not_cleanup(self):
        present=[True];provider=self.provider(foreground=lambda:present[0]);provider.arm();item=self.item();provider.require('launch',item)
        present[0]=False
        with self.assertRaises(PermissionError):provider.require('release_payload',item)
        provider.require('cleanup',item)
    def test_replay_after_provider_recreation_is_refused(self):
        self.provider().arm()
        with self.assertRaises(PermissionError):self.provider().arm()
    def test_concurrent_reservation_has_one_winner(self):
        from concurrent.futures import ThreadPoolExecutor
        def reserve(_):
            try:self.provider().arm();return True
            except PermissionError:return False
        with ThreadPoolExecutor(max_workers=4)as pool:self.assertEqual(sum(pool.map(reserve,range(4))),1)
    def test_launch_replay_and_different_attempt_refused(self):
        provider=self.provider();provider.arm();item=self.item();provider.require('launch',item)
        with self.assertRaises(PermissionError):provider.require('launch',item)
        with self.assertRaises(PermissionError):provider.require('release_payload',dict(item,attempt=str(uuid4())))
    def test_cleanup_cannot_bootstrap_launch_or_different_task(self):
        self.provider().arm();self.clock.value+=31;provider=self.provider();provider.arm(cleanup=True)
        with self.assertRaises(PermissionError):provider.require('launch',self.item())
        with self.assertRaises(PermissionError):provider.require('cleanup',dict(self.item(),id=str(uuid4())))
    def test_unconsumed_approval_cannot_authorize_cleanup(self):
        with self.assertRaises(PermissionError):self.provider().arm(cleanup=True)
    def test_missing_and_corrupt_replay_store_fail_closed(self):
        self.store.path.unlink()
        with self.assertRaises(Exception):self.provider().arm()
        self.store.path.write_bytes(b'not sqlite')
        with self.assertRaises(Exception):self.provider().arm()
    def test_source_tampering_blocks_arm_and_launch(self):
        self.policy.bad_source=True
        with self.assertRaises(PermissionError):self.provider().arm()
        self.policy.bad_source=False;provider=self.provider();provider.arm();self.policy.bad_source=True
        with self.assertRaises(PermissionError):provider.require('launch',self.item())
        provider.require('cleanup',self.item())
    def test_caller_mutation_cannot_change_signed_scope(self):
        request=copy.deepcopy(self.request);provider=self.provider(request=request);request['task']['id']=str(uuid4())
        provider.arm()
        with self.assertRaises(PermissionError):provider.require('launch',dict(self.item(),id=request['task']['id']))
    def test_replay_clock_rollback_refuses_launch(self):
        provider=self.provider();provider.arm();self.clock.value-=1
        with self.assertRaises(PermissionError):provider.require('launch',self.item())
    def test_no_foreground_no_admission(self):
        with self.assertRaises(PermissionError):self.provider(foreground=lambda:False).arm()
    def test_request_paths_profiles_and_limits_are_fixed(self):
        for change in ('ledger','limits'):
            request=copy.deepcopy(self.request)
            if change=='ledger':request['ledger']=str(self.policy.state/'other.sqlite3')
            else:request['task']['plan']['output_bytes']=1000000
            with self.subTest(change=change),self.assertRaises(PermissionError):check_request(self.policy,request)
    def test_root_confirmation_is_not_a_client_role_flag(self):
        with patch('os.getuid',return_value=1000),self.assertRaises(PermissionError):confirm_owner(self.request)
    def test_explicit_confirmation_refusal_and_full_digest_acceptance(self):
        for answer,accepted in [('yes\n',False),('APPROVE '+digest(self.request)+'\n',True)]:
            values=iter(answer.encode());read=lambda fd,n:bytes([next(values)])
            with patch('os.getuid',return_value=0),patch('os.geteuid',return_value=0,create=True),patch('mycyberai.kali_framework.attended_runner.foreground',return_value=True),patch('os.open',return_value=99),patch('os.close'),patch('os.write'),patch('os.read',side_effect=read),patch('select.select',return_value=([99],[],[])):
                if accepted:confirm_owner(self.request)
                else:
                    with self.assertRaises(PermissionError):confirm_owner(self.request)
    def test_new_evidence_never_overwrites_existing_data(self):
        path=self.policy.state/'result.json';path.write_text('original')
        with self.assertRaises(FileExistsError):write_new(path,{'state':'new'})
        self.assertEqual(path.read_text(),'original')
    def test_duplicate_json_is_not_accepted(self):
        with self.assertRaises(PermissionError):strict(b'{"version":1,"version":2}')

class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        from attended_openssl_fixture import fixture_openssl
        self.binary=fixture_openssl()
        self.assertTrue(self.binary.is_file(),'Required offline fixture OpenSSL is missing; do not skip')
        self.policy=SimpleNamespace(state=self.root,public=PUBLIC,data={'openssl':{'path':str(self.binary),'sha256':hashlib.sha256(self.binary.read_bytes()).hexdigest()}})
        self.key=self.root/'published-fixture.der';self.key.write_bytes(PKCS8+SEED)
        def fixture_protected(path,*a,**k):
            path=Path(path)
            if path!=self.binary and not path.is_relative_to(self.root):raise AssertionError('Fixture path escape')
            return path
        patcher=patch('mycyberai.kali_framework.attended_policy.protected',side_effect=fixture_protected);patcher.start();self.addCleanup(patcher.stop)
    def test_standard_ed25519_signature_roundtrip(self):
        crypto=OpenSSL(self.policy);message=DOMAIN+b'PUBLIC DISPOSABLE TEST ONLY';signature=crypto.sign(message,self.key)
        self.assertEqual(len(signature),64);self.assertTrue(crypto.verify(message,signature));self.assertFalse(crypto.verify(message+b'tamper',signature))
    def test_altered_signature_and_wrong_public_key_refused(self):
        crypto=OpenSSL(self.policy);message=DOMAIN+b'fixture';signature=crypto.sign(message,self.key)
        self.assertFalse(crypto.verify(message,b'0'*64));self.policy.public=SPKI+b'0'*32
        self.assertFalse(crypto.verify(message,signature))
    def test_crypto_binary_pin_failure_prevents_process(self):
        self.policy.data['openssl']['sha256']='0'*64
        with patch('subprocess.run')as process:
            with self.assertRaises(PermissionError):OpenSSL(self.policy).sign(DOMAIN+b'fixture',self.key)
            process.assert_not_called()
    def test_wrong_key_shape_does_not_sign(self):
        self.key.write_bytes(b'not a signing key')
        with patch('subprocess.run')as process:
            with self.assertRaises(PermissionError):OpenSSL(self.policy).sign(DOMAIN+b'fixture',self.key)
            process.assert_not_called()
