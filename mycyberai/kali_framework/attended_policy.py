"""Root-pinned synthetic-test policy and OpenSSL Ed25519. No key generation."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from uuid import UUID
from ..tutor.contracts import canonical,digest
from .native_systemd import SystemdConfig,NativeRefused

DOMAIN=b'MyCyberAI-attended-synthetic-v1\0'
DISPOSABLE_KEY_ID='06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9'
SPKI=bytes.fromhex('302a300506032b6570032100')
PKCS8=bytes.fromhex('302e020100300506032b657004220420')


def strict(raw):
    if type(raw)is not bytes or len(raw)>262144:raise NativeRefused('JSON input bound')
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise NativeRefused('Duplicate JSON field')
            result[key]=value
        return result
    return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in()).throw(NativeRefused('Nonfinite JSON')))


def uuid(value):
    if type(value)is not str or str(UUID(value))!=value:raise NativeRefused('Canonical UUID required')
    return value


def pin(value):
    if type(value)is not str or not re.fullmatch('[a-f0-9]{64}',value):raise NativeRefused('Exact SHA256 required')
    return value


def protected(path,uid=0,private=False):
    p=Path(path)
    if not p.is_absolute() or p.resolve()!=p:raise NativeRefused('Absolute link-free path required')
    info=p.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_mode&(0o077 if private else 0o022):raise NativeRefused('Untrusted file ownership or mode')
    for parent in p.parents:
        item=parent.stat()
        if item.st_uid not in {0,uid} or item.st_mode&0o022:raise NativeRefused('Untrusted file ancestor')
    return p


def private_dir(path,uid):
    p=Path(path);info=p.lstat()
    if not p.is_absolute() or p.resolve()!=p or not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or stat.S_IMODE(info.st_mode)!=0o700:
        raise NativeRefused('Existing private state directory required')
    for parent in p.parents:
        item=parent.stat()
        if item.st_uid not in {0,uid} or item.st_mode&0o022:raise NativeRefused('Unsafe state ancestor')
    return p


def host():
    import sys
    if sys.platform!='linux':raise NativeRefused('Native Linux required')
    machine=protected('/etc/machine-id').read_text().strip()
    if not re.fullmatch('[a-f0-9]{32}',machine):raise NativeRefused('Invalid machine identity')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip();uuid(boot)
    return {'machine':hashlib.sha256(machine.encode()).hexdigest(),'boot':boot}


REQUIRED_READONLY_BINARIES={'/usr/bin/uname','/usr/bin/nmap'}
OPTIONAL_READONLY_BINARIES={'/usr/bin/x86_64-linux-gnu-strings','/usr/bin/file',
    '/usr/bin/sha256sum','/usr/bin/binwalk','/usr/bin/yara','/usr/bin/exiftool','/usr/bin/perl'}
UNPINNED_BINARY='REPLACE_WITH_VERIFIED_SHA256'


class Policy:
    def __init__(self,data,sha):
        expected={'version','config','host','public_key','openssl','source_root','sources','state_root','approvals_root','store_id'}
        if type(data)is not dict:raise NativeRefused('Unknown policy schema')
        if data.get('version')==2:expected=expected|{'readonly'}
        if set(data)!=expected or type(data['version'])is not int or data['version'] not in (1,2):raise NativeRefused('Unknown policy schema')
        self.data=strict(canonical(data).encode());self.sha=pin(sha);self.config=SystemdConfig(**data['config']);self.config.validate()
        if set(data['host'])!={'machine','boot'}:raise NativeRefused('Host scope required')
        pin(data['host']['machine']);uuid(data['host']['boot']);uuid(data['store_id'])
        if data['version']==2:
            from .attended_payload import INTERPRETERS,SCRIPT_PATHS
            item=data['readonly']
            if type(item)is not dict or set(item) not in ({'binaries'},{'binaries','scripts'}) or type(item['binaries'])is not dict:raise NativeRefused('Readonly binaries map required')
            scripts=item.get('scripts',{})
            if type(scripts)is not dict or any(path not in SCRIPT_PATHS or type(interpreter)is not str or interpreter not in INTERPRETERS for path,interpreter in scripts.items()):
                raise NativeRefused('Unreviewed script or interpreter')
            bin_set=set(item['binaries'])
            if not REQUIRED_READONLY_BINARIES<=bin_set<=REQUIRED_READONLY_BINARIES|OPTIONAL_READONLY_BINARIES:raise NativeRefused('Reviewed pinned readonly binaries required')
            for binary,value in item['binaries'].items():
                if binary in REQUIRED_READONLY_BINARIES or value!=UNPINNED_BINARY:pin(value)
        self.public=bytes.fromhex(data['public_key'])
        if len(self.public)!=44 or not self.public.startswith(SPKI):raise NativeRefused('Pinned Ed25519 public key required')
        self.key_id=hashlib.sha256(self.public).hexdigest()
        self.root=Path(data['source_root']);self.state=Path(data['state_root']);self.approvals=Path(data['approvals_root'])
        roots=(self.root,self.state,self.approvals)
        if not all(p.is_absolute()for p in roots)or any(a.is_relative_to(b)or b.is_relative_to(a)for i,a in enumerate(roots)for b in roots[i+1:])or Path(self.config.helper).is_relative_to(self.root):raise NativeRefused('Separated absolute source, state and approval roots required')
        if set(data['openssl'])!={'path','sha256'}:raise NativeRefused('Crypto provider pin required')
        pin(data['openssl']['sha256'])
        if type(data['sources'])is not dict or not 1<=len(data['sources'])<=1000:raise NativeRefused('Source pin map required')
        for name,value in data['sources'].items():
            if not re.fullmatch(r'(?:mycyberai/[A-Za-z0-9_/]+|scripts/attended_synthetic)\.py',name)or '..'in name:raise NativeRefused('Unsafe source pin path')
            pin(value)
        required={'mycyberai/kali_framework/'+n+'.py'for n in ['attended_policy','attended_activation','attended_runner','attended_profiles','native_service','native_systemd','native_payload','native_authority','store','profiles','service']}
        required.add('scripts/attended_synthetic.py')
        if data['version']==2:required|={'mycyberai/kali_framework/'+name+'.py'for name in ('attended_readonly','attended_readonly_runner','attended_payload','attended_evidence')}
        if not required<=data['sources'].keys():raise NativeRefused('Missing critical source pins')

    @classmethod
    def load(cls,path,sha):
        p=protected(path)
        with p.open('rb')as stream:raw=stream.read(262145)
        if len(raw)>262144:raise NativeRefused('Policy size bound')
        if hashlib.sha256(raw).hexdigest()!=pin(sha):raise NativeRefused('Policy digest mismatch')
        policy=cls(strict(raw),sha)
        if policy.key_id==DISPOSABLE_KEY_ID:raise NativeRefused('Published fixture key cannot authorize operational activation')
        return policy

    def check(self,*,admin=False,cleanup=False):
        if os.getuid()!=(0 if admin or self.data['version']==2 else self.config.uid) or os.geteuid()!=os.getuid():raise NativeRefused('Wrong OS principal')
        if host()!=self.data['host']:raise NativeRefused('Wrong machine or boot')
        private_dir(self.state,0 if self.data['version']==2 else self.config.uid)
        if any(self.root.rglob('*.pyc'))or any(self.root.rglob('__pycache__')):raise NativeRefused('Unapproved staged bytecode')
        actual={str(p.relative_to(self.root)).replace('\\','/')for p in(self.root/'mycyberai').rglob('*.py')}
        declared={n for n in self.data['sources']if n.startswith('mycyberai/')}
        if actual!=declared:raise NativeRefused('Source inventory changed')
        for name,sha in self.data['sources'].items():
            p=protected(self.root/name)
            if p.stat().st_size>2097152 or hashlib.sha256(p.read_bytes()).hexdigest()!=sha:raise NativeRefused('Source integrity mismatch')
        if not cleanup:
            if self.data['version']==2:
                self._admin_artifacts()
                for binary,sha in self.data['readonly']['binaries'].items():
                    if binary in OPTIONAL_READONLY_BINARIES and sha==UNPINNED_BINARY:continue
                    p=protected(binary)
                    if p.stat().st_size>67108864 or hashlib.sha256(p.read_bytes()).hexdigest()!=sha:raise NativeRefused('Readonly binary integrity mismatch')
            else:self.config.validate_deployment() if not admin else self._admin_artifacts()

    def _admin_artifacts(self):
        for path,sha in [(self.config.python,self.config.python_sha256),(self.config.helper,self.config.helper_sha256)]:
            p=protected(path)
            if p.stat().st_size>67108864 or hashlib.sha256(p.read_bytes()).hexdigest()!=sha:raise NativeRefused('Artifact mismatch')

    def session(self,request):
        uuid(request['session_id']);p=self.state/('session-'+request['session_id'])
        return p


class OpenSSL:
    def __init__(self,policy):self.policy=policy
    def _run(self,args):
        item=self.policy.data['openssl'];binary=protected(item['path'])
        if binary.stat().st_size>67108864 or hashlib.sha256(binary.read_bytes()).hexdigest()!=item['sha256']:raise NativeRefused('Crypto provider integrity mismatch')
        result=subprocess.run([str(binary),*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            timeout=5,env={'PATH':'/usr/bin:/bin','LANG':'C','OPENSSL_CONF':os.devnull},cwd=str(self.policy.state),shell=False)
        if len(result.stdout)>4096 or len(result.stderr)>4096:raise NativeRefused('Crypto provider output bound')
        return result
    def verify(self,message,signature):
        if type(message)is not bytes or len(message)>16384 or type(signature)is not bytes or len(signature)!=64:return False
        with tempfile.TemporaryDirectory(prefix='verify-',dir=self.policy.state)as temp:
            root=Path(temp)
            for name,raw in [('message',message),('public.der',self.policy.public),('signature',signature)]:(root/name).write_bytes(raw)
            result=self._run(['pkeyutl','-verify','-pubin','-inkey',str(root/'public.der'),'-keyform','DER','-rawin','-in',str(root/'message'),'-sigfile',str(root/'signature')])
        return result.returncode==0
    def sign(self,message,key):
        key=protected(key,private=True)
        with key.open('rb')as stream:header=stream.read(len(PKCS8))
        if key.stat().st_size!=48 or header!=PKCS8:raise NativeRefused('Existing unencrypted Ed25519 PKCS8 key required')
        public=self._run(['pkey','-inform','DER','-in',str(key),'-pubout','-outform','DER'])
        if public.returncode!=0 or public.stdout!=self.policy.public:raise NativeRefused('Signing key does not match owner public key')
        # Only the public request is copied; private key stays in the root-owned file.
        with tempfile.TemporaryDirectory(prefix='sign-',dir=key.parent)as temp:
            path=Path(temp)/'message';path.write_bytes(message)
            result=self._run(['pkeyutl','-sign','-inkey',str(key),'-keyform','DER','-rawin','-in',str(path)])
        if result.returncode!=0 or len(result.stdout)!=64:raise NativeRefused('Owner signing failed')
        return result.stdout


def read_json(path):
    with Path(path).open('rb')as stream:raw=stream.read(262145)
    return strict(raw)
