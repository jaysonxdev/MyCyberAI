"""Policy/FIM checks with synthetic ownership facts; no native staging changes."""
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dataclasses import asdict
from uuid import uuid4
from mycyberai.kali_framework.attended_policy import Policy,strict
from mycyberai.tutor.contracts import canonical
from test_native_synthetic_worker import CONFIG
from test_attended_synthetic_activation import PUBLIC

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);root=Path(self.temp.name)
        self.root=root/'staged';self.root.mkdir();self.state=root/'state';self.state.mkdir();self.approvals=root/'approvals';self.approvals.mkdir()
        sources={}
        for name in ['attended_policy','attended_activation','attended_runner','attended_profiles','native_service','native_systemd','native_payload','native_authority','store','profiles','service']:
            path=self.root/'mycyberai/kali_framework'/(name+'.py');path.parent.mkdir(parents=True,exist_ok=True);path.write_text('pass\n');sources[str(path.relative_to(self.root)).replace('\\','/')]=hashlib.sha256(path.read_bytes()).hexdigest()
        path=self.root/'scripts/attended_synthetic.py';path.parent.mkdir();path.write_text('pass\n');sources['scripts/attended_synthetic.py']=hashlib.sha256(path.read_bytes()).hexdigest()
        self.data={'version':1,'config':asdict(CONFIG),'host':{'machine':'a'*64,'boot':str(uuid4())},'public_key':PUBLIC.hex(),
            'openssl':{'path':'/usr/bin/openssl','sha256':'a'*64},'source_root':str(self.root),'sources':sources,
            'state_root':str(self.state),'approvals_root':str(self.approvals),'store_id':str(uuid4())}
    def test_valid_explicit_policy_shape(self):self.assertEqual(Policy(self.data,'b'*64).config,CONFIG)
    def test_missing_critical_pin_unsafe_path_and_other_key_algorithm_refused(self):
        for change in ('missing','path','key'):
            data=copy.deepcopy(self.data)
            if change=='missing':data['sources'].pop('mycyberai/kali_framework/native_systemd.py')
            elif change=='path':data['sources']['../evil.py']='a'*64
            else:data['public_key']='00'*44
            with self.subTest(change=change),self.assertRaises(PermissionError):Policy(data,'b'*64)
    def test_state_cannot_be_inside_source_tree(self):
        data=dict(self.data,state_root=str(self.root/'runtime'))
        with self.assertRaises(PermissionError):Policy(data,'b'*64)
    def test_policy_file_digest_is_exact(self):
        path=Path(self.temp.name)/'policy.json';path.write_text('{}')
        with patch('mycyberai.kali_framework.attended_policy.protected',return_value=path),self.assertRaises(PermissionError):Policy.load(path,'0'*64)
    def check(self,policy):
        with patch('os.getuid',return_value=0,create=True),patch('os.geteuid',return_value=0,create=True),patch('mycyberai.kali_framework.attended_policy.host',return_value=self.data['host']),patch('mycyberai.kali_framework.attended_policy.private_dir',side_effect=lambda p,u:p),patch('mycyberai.kali_framework.attended_policy.protected',side_effect=lambda p,*a,**k:Path(p)):
            policy.check(admin=True,cleanup=True)
    def test_source_modification_added_file_and_bytecode_fail_closed(self):
        policy=Policy(self.data,'b'*64);self.check(policy)
        path=self.root/'mycyberai/kali_framework/attended_runner.py';path.write_text('changed\n')
        with self.assertRaises(PermissionError):self.check(policy)
        path.write_text('pass\n');added=self.root/'mycyberai/injected.py';added.write_text('pass\n')
        with self.assertRaises(PermissionError):self.check(policy)
        added.unlink();(self.root/'__pycache__').mkdir()
        with self.assertRaises(PermissionError):self.check(policy)
    def test_known_public_fixture_key_cannot_be_an_operational_trust_anchor(self):
        path=Path(self.temp.name)/'policy.json';raw=canonical(self.data).encode();path.write_bytes(raw)
        with patch('mycyberai.kali_framework.attended_policy.protected',return_value=path),self.assertRaises(PermissionError):Policy.load(path,hashlib.sha256(raw).hexdigest())
