"""Independent execution credentials and fixed forced-command SSH transport."""
import asyncio
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import time
import uuid
from lab_runner.protocol import PROTOCOL,canonical

class LabUnavailable(RuntimeError):pass
class Credentials:
    def __init__(self,settings):self.settings=settings
    def validate(self):
        s=self.settings
        if not s.lab_enabled:raise LabUnavailable('Dedicated laboratory execution is disabled')
        if s.lab_user!='mycyberai_lab':raise LabUnavailable('A separate mycyberai_lab identity is required')
        key,known,secret=map(Path,(s.lab_key_file,s.lab_known_hosts,s.lab_approval_key_file))
        if not all(p.is_absolute() and p.is_file() for p in (key,known,secret)):raise LabUnavailable('Dedicated lab credential files are not configured')
        if not key.name.startswith('mycyberai_lab_exec') or not known.name.startswith('mycyberai_lab_known_hosts') or secret.name!='mycyberai_lab_approval.key':raise LabUnavailable('Read-only/personal credentials cannot be used by the lab')
        if key.suffix in {'.pub','.crt'}:raise LabUnavailable('An independent private execution identity is required')
        ro=Path.home()/'.ssh'/'mycyberai_kali_ro'
        if key.resolve()==ro.resolve() or (s.kali_key_file and key.resolve()==Path(s.kali_key_file).resolve()):raise LabUnavailable('Execution and read-only identities must be separate')
        if known.resolve()==(Path.home()/'.ssh'/'mycyberai_kali_known_hosts').resolve():raise LabUnavailable('A separate lab trust file is required')
        if len({p.resolve() for p in (key,known,secret)})!=3:raise LabUnavailable('Credential files must be distinct')
        lines=[line.split() for line in known.read_text(encoding='utf-8-sig').splitlines() if line.strip() and not line.startswith('#')]
        if len(lines)!=1 or len(lines[0])<3 or lines[0][0]!='192.168.236.131':raise LabUnavailable('Exactly one independently pinned Kali host is required')
        blob=base64.b64decode(lines[0][2],validate=True)
        fingerprint='SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
        if fingerprint!=s.lab_host_fingerprint:raise LabUnavailable('Laboratory host-key mismatch')
        return key,known,secret
    def sign(self,payload):
        _,_,secret=self.validate()
        value=secret.read_bytes()
        if len(value)!=32:raise LabUnavailable('Dedicated approval secret must be 32 bytes')
        return {'payload':payload,'signature':hmac.new(value,canonical(payload),hashlib.sha256).hexdigest()}
    def arguments(self):
        key,known,_=self.validate()
        binary=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/OpenSSH/ssh.exe' if os.name=='nt' else Path('/usr/bin/ssh')
        options=['BatchMode=yes','IdentitiesOnly=yes','IdentityAgent=none','CertificateFile=none','StrictHostKeyChecking=yes','UpdateHostKeys=no',
            'UserKnownHostsFile='+str(known),'GlobalKnownHostsFile='+('NUL' if os.name=='nt' else '/dev/null'),
            'PasswordAuthentication=no','KbdInteractiveAuthentication=no','PreferredAuthentications=publickey',
            'ForwardAgent=no','ForwardX11=no','ClearAllForwardings=yes','PermitLocalCommand=no','ProxyCommand=none','ProxyJump=none',
            'ControlMaster=no','ControlPath=none','ConnectionAttempts=1','ConnectTimeout=5','ServerAliveInterval=2','ServerAliveCountMax=1','LogLevel=ERROR']
        args=[str(binary),'-F','NUL' if os.name=='nt' else '/dev/null','-T','-i',str(key),'-p','22']
        for option in options:args+=['-o',option]
        return args+['-l','mycyberai_lab','192.168.236.131',PROTOCOL]

class SSHRunner:
    evidence_kind='real_execution'
    def __init__(self,settings):self.credentials=Credentials(settings);self.settings=settings
    def ready(self):self.credentials.sign({'operation':'diagnostics'})
    async def _events(self,envelope,timeout):
        process=None;stderr_task=None
        try:
            args=self.credentials.arguments()
            async with asyncio.timeout(timeout):
                process=await asyncio.create_subprocess_exec(*args,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                async def stderr():
                    count=0
                    while chunk:=await process.stderr.read(2048):
                        count+=len(chunk)
                        if count>8192:raise LabUnavailable('SSH error output exceeded bound')
                stderr_task=asyncio.create_task(stderr())
                process.stdin.write(canonical(envelope));await process.stdin.drain();process.stdin.close()
                buffer=b'';total=0
                while chunk:=await process.stdout.read(8192):
                    buffer+=chunk;total+=len(chunk)
                    if total>8*1048576 or len(buffer)>262144:raise LabUnavailable('Runner transport output limit')
                    while b'\n' in buffer:
                        line,buffer=buffer.split(b'\n',1)
                        if not line:continue
                        event=json.loads(line)
                        if not isinstance(event,dict):raise LabUnavailable('Invalid runner event')
                        yield event
                if buffer.strip():raise LabUnavailable('Truncated runner stream')
                await process.wait();await stderr_task
                if process.returncode:raise LabUnavailable('SSH or restricted runner failed; no security checks bypassed')
        finally:
            if stderr_task:
                stderr_task.cancel();await asyncio.gather(stderr_task,return_exceptions=True)
            if process and process.returncode is None:
                process.kill();await process.wait()
    async def execute(self,plan,approval):
        envelope=self.credentials.sign({'operation':'execute','plan':plan,'approval':approval})
        async for event in self._events(envelope,max(1,min(70,approval['deadline']-time.time()+5))):yield event
    async def cancel(self,run_id):
        uuid.UUID(run_id)
        envelope=self.credentials.sign({'operation':'cancel','run_id':run_id,'expires_at':time.time()+30})
        result=None
        async for event in self._events(envelope,10):
            if event.get('type')=='cancel_ack':result=event
        return bool(result and result.get('confirmed') is True)
