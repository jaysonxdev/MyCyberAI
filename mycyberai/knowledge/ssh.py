"""Explicit-key Windows OpenSSH transport. Only one constant remote command."""
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
from .protocol import ReadRequest

PROTOCOL='mycyberai-readonly-v1'
class SSHFailure(RuntimeError):
    def __init__(self,code):self.code=code;super().__init__(code)

class RestrictedSSH:
    def __init__(self, settings, policy, audit, spawn=None):
        self.settings,self.policy,self.audit=settings,policy,audit
        self.spawn=spawn or asyncio.create_subprocess_exec
        self.connected=False;self.process=None;self.generation=0;self.lock=asyncio.Lock()
        self.last_code='not_connected'

    def configuration(self):
        s=self.settings
        if not s.kali_ssh_enabled:raise SSHFailure('ssh_disabled')
        if s.kali_host!='192.168.236.131' or s.kali_port!=22:raise SSHFailure('unapproved_endpoint')
        if not re.fullmatch(r'mycyberai_[a-z0-9_]{1,24}',s.kali_user):raise SSHFailure('dedicated_account_required')
        key=Path(s.kali_key_file);known=Path(s.kali_known_hosts)
        if not key.is_absolute() or not known.is_absolute():raise SSHFailure('dedicated_files_required')
        if not key.is_file() or not known.is_file():raise SSHFailure('credential_files_missing')
        # Explicitly reject personal/default identity paths. Key material is never read here.
        if not key.name.startswith('mycyberai_kali_ro') or not known.name.startswith('mycyberai_kali_known_hosts'):
            raise SSHFailure('dedicated_files_required')
        if key.suffix in {'.pub','.crt'}:raise SSHFailure('private_identity_path_required')
        if not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',s.kali_host_fingerprint):raise SSHFailure('host_pin_required')
        entries=[]
        for line in known.read_text(encoding='utf-8-sig').splitlines():
            if not line.strip() or line.startswith('#'):continue
            parts=line.split()
            if len(parts)<3 or parts[0]!=s.kali_host:raise SSHFailure('dedicated_host_file_invalid')
            if parts[1] not in {'ssh-ed25519','ecdsa-sha2-nistp256','ssh-rsa'}:raise SSHFailure('unsupported_host_key')
            try:fingerprint='SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(parts[2],validate=True)).digest()).decode().rstrip('=')
            except ValueError:raise SSHFailure('host_key_invalid') from None
            if fingerprint!=s.kali_host_fingerprint:raise SSHFailure('host_key_mismatch')
            entries.append(parts[1])
        if len(entries)!=1:raise SSHFailure('exactly_one_pinned_host_key_required')
        return key,known

    def arguments(self):
        key,known=self.configuration();s=self.settings
        executable=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'/'OpenSSH'/'ssh.exe' if os.name=='nt' else Path('/usr/bin/ssh')
        # Ignore user config, agent, default keys, passwords, forwarding, proxies and multiplexing.
        options=['BatchMode=yes','IdentitiesOnly=yes','IdentityAgent=none','StrictHostKeyChecking=yes',
                 'UpdateHostKeys=no','CertificateFile=none','GlobalKnownHostsFile='+('NUL' if os.name=='nt' else '/dev/null'),
                 'UserKnownHostsFile='+str(known),'PasswordAuthentication=no','KbdInteractiveAuthentication=no',
                 'PreferredAuthentications=publickey','ForwardAgent=no','ForwardX11=no','ClearAllForwardings=yes',
                 'PermitLocalCommand=no','ProxyCommand=none','ProxyJump=none','ControlMaster=no','ControlPath=none',
                 'ConnectionAttempts=1','ConnectTimeout=5','ServerAliveInterval=5','ServerAliveCountMax=1','LogLevel=ERROR']
        args=[str(executable),'-F',('NUL' if os.name=='nt' else '/dev/null'),'-T','-i',str(key),'-p','22']
        for value in options:args.extend(['-o',value])
        return args+['-l',s.kali_user,s.kali_host,PROTOCOL]

    async def bounded(self, stream, limit):
        data=bytearray()
        while True:
            chunk=await stream.read(min(65536,limit+1-len(data)))
            if not chunk:return bytes(data)
            data.extend(chunk)
            if len(data)>limit:raise SSHFailure('output_limit')

    async def request(self, request: ReadRequest, connecting=False):
        wire=request.wire()  # Validate before spawning anything.
        self.policy.require('kali_read','operator')
        if not connecting and not self.connected:raise SSHFailure('not_connected')
        if self.lock.locked():raise SSHFailure('ssh_busy')
        async with self.lock:
            generation=self.generation;process=None;code='failed'
            try:
                args=self.arguments()
                async with asyncio.timeout(self.settings.kali_ssh_timeout):
                    process=await self.spawn(*args,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                    self.process=process
                    process.stdin.write(json.dumps(wire).encode());await process.stdin.drain();process.stdin.close()
                    out_task=asyncio.create_task(self.bounded(process.stdout,2_000_000))
                    err_task=asyncio.create_task(self.bounded(process.stderr,8192))
                    try:
                        out,err=await asyncio.gather(out_task,err_task)
                        await process.wait()
                    finally:
                        for task in (out_task,err_task):
                            if not task.done():task.cancel()
                        await asyncio.gather(out_task,err_task,return_exceptions=True)
                    if generation!=self.generation:raise SSHFailure('disconnected')
                    self.policy.require('kali_read','operator')
                    if process.returncode:
                        # Inspect only for a safe diagnostic category; never log stderr.
                        low=err.lower()
                        raise SSHFailure('host_key_mismatch' if b'host key' in low else 'authentication_failed' if b'permission denied' in low else 'ssh_failed')
                    result=json.loads(out)
                    if not isinstance(result,dict) or result.get('protocol')!=PROTOCOL:raise SSHFailure('protocol_mismatch')
                    code='ok';self.last_code=code
                    return result
            except TimeoutError:
                self.connected=False;code='timeout';raise SSHFailure(code) from None
            except asyncio.CancelledError:
                self.connected=False;code='cancelled';raise
            except SSHFailure as exc:
                self.connected=False;code=exc.code;raise
            except Exception:
                self.connected=False;code='ssh_failed';raise SSHFailure(code) from None
            finally:
                if process and process.returncode is None:
                    try:process.kill()
                    except ProcessLookupError:pass
                    await process.wait()
                self.process=None;self.last_code=code
                self.audit(request.operation,code)

    async def connect(self):
        self.connected=False
        result=await self.request(ReadRequest(operation='diagnostics'),connecting=True)
        if result.get('read_only') is not True or type(result.get('uid')) is not int or result['uid']<=0 or result.get('account')!=self.settings.kali_user:
            self.last_code='restricted_helper_required';self.audit('connect',self.last_code);raise SSHFailure(self.last_code)
        self.connected=True
        return self.status()

    def disconnect_now(self):
        self.generation+=1;self.connected=False;self.last_code='disconnected'
        if self.process and self.process.returncode is None:
            try:self.process.kill()
            except ProcessLookupError:pass

    async def disconnect(self):
        self.disconnect_now()
        self.audit('disconnect','ok')
        return self.status()

    def status(self):
        return {'enabled':self.settings.kali_ssh_enabled,'connected':self.connected,'mock':False,
                'host':self.settings.kali_host,'port':22,'diagnostic':self.last_code,
                'execution_enabled':False,'session_type':'one_request_per_process',
                'note':'Operator-approved read session; each request opens a new verified SSH process. No idle SSH socket is kept.'}
