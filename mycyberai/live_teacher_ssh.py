"""Disabled-by-default fixed-protocol SSH channel for the CLONE ONLY.

Independent readiness/authority providers are mandatory. No retries, discovery,
passwords, agent, user SSH config, arbitrary remote command or shell interpolation.
No credentials are generated or loaded at construction.
"""
import asyncio
import base64
import hashlib
import json
import os
import stat
from pathlib import Path
from .live_teacher_protocol import PROTOCOL, ARGV


class PinnedWhoamiSSH:
    evidence_kind='OBSERVED LIVE'
    def __init__(self,*,enabled=False,target=None,key_file=None,known_hosts=None,ready=None,spawn=None):
        self.enabled,self.target=enabled,target
        self.key_file,self.known_hosts=key_file,known_hosts
        self.ready=ready;self.spawn=spawn or asyncio.create_subprocess_exec
        self.lock=asyncio.Lock();self.process=None
        self.attempted=set()

    def arguments(self,*,control=False):
        if self.target is None or (not control and (not self.enabled or self.ready is None or self.ready(self.target) is not True)):
            raise PermissionError('Protected SSH readiness unavailable')
        self.target.validate()
        if not self.key_file or not self.known_hosts:raise PermissionError('Separate clone identity and trust paths missing')
        key,known=Path(self.key_file),Path(self.known_hosts)
        for file in (key,known):
            if (not file.is_absolute() or not file.is_file()
                    or any(p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0) for p in (file,*file.parents))):
                raise PermissionError('Protected credential path metadata rejected')
        if key.resolve()==known.resolve() or key.name in {'id_rsa','id_ed25519'} or 'kali_ro' in key.name:
            raise PermissionError('Separate clone execution identity required')
        lines=[line.split() for line in known.read_text(encoding='utf-8-sig').splitlines() if line.strip() and not line.startswith('#')]
        host=self.target.host if self.target.port==22 else f'[{self.target.host}]:{self.target.port}'
        if len(lines)!=1 or len(lines[0])!=3 or lines[0][0]!=host or lines[0][1]!='ssh-ed25519':
            raise PermissionError('Exactly one approved raw clone host key required')
        try:blob=base64.b64decode(lines[0][2],validate=True)
        except ValueError:raise PermissionError('Host key encoding rejected') from None
        if 'SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')!=self.target.fingerprint:
            raise PermissionError('Clone host key mismatch')
        binary=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/OpenSSH/ssh.exe' if os.name=='nt' else Path('/usr/bin/ssh')
        args=[str(binary),'-F','NUL' if os.name=='nt' else '/dev/null','-T','-i',str(key),'-p',str(self.target.port)]
        options=['BatchMode=yes','IdentitiesOnly=yes','IdentityAgent=none','CertificateFile=none',
                 'HostKeyAlgorithms=ssh-ed25519','VerifyHostKeyDNS=no','CanonicalizeHostname=no',
                 'StrictHostKeyChecking=yes','UpdateHostKeys=no','GlobalKnownHostsFile='+('NUL' if os.name=='nt' else '/dev/null'),
                 'UserKnownHostsFile='+str(known),'PasswordAuthentication=no','KbdInteractiveAuthentication=no',
                 'PreferredAuthentications=publickey','ForwardAgent=no','ForwardX11=no','ClearAllForwardings=yes',
                 'PermitLocalCommand=no','ProxyCommand=none','ProxyJump=none','ControlMaster=no','ControlPath=none',
                 'ConnectionAttempts=1','ConnectTimeout=3','ServerAliveInterval=1','ServerAliveCountMax=1','LogLevel=ERROR']
        for value in options:args.extend(['-o',value])
        return args+['-l',self.target.user,self.target.host,PROTOCOL]

    async def bounded(self,stream,limit):
        data=bytearray()
        while True:
            chunk=await stream.read(min(4096,limit+1-len(data)))
            if not chunk:return bytes(data)
            data.extend(chunk)
            if len(data)>limit:raise ValueError('Protected helper response size exceeded')

    async def conversation(self,process,raw):
        process.stdin.write(raw);await process.stdin.drain();process.stdin.close()
        stdout=await self.bounded(process.stdout,16384)
        response=json.loads(stdout)
        if type(response) is not dict:raise ValueError('Protected helper object required')
        return response

    async def exchange(self,operation,plan,ticket):
        if plan['target']!=self.target.__dict__ or plan['argv']!=ARGV or plan['protocol']!=PROTOCOL:
            raise PermissionError('Fixed clone command binding rejected')
        raw=json.dumps({'protocol':PROTOCOL,'operation':operation,'plan':plan,'ticket':ticket},allow_nan=False).encode()
        if len(raw)>16384:raise ValueError('Protected request bound')
        process=None
        try:
            async with asyncio.timeout(15):
                args=self.arguments(control=operation=='cancel')
                if operation=='execute':self.attempted.add(plan['session'])
                process=await self.spawn(*args,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                if operation=='execute':self.process=process
                out=asyncio.create_task(self.conversation(process,raw));err=asyncio.create_task(self.bounded(process.stderr,4096))
                try:
                    response,_=await asyncio.gather(out,err);await process.wait()
                finally:
                    for task in (out,err):
                        if not task.done():task.cancel()
                    await asyncio.gather(out,err,return_exceptions=True)
                if process.returncode!=0:raise PermissionError('SSH authentication/host identity or protected helper rejected request')
                return response
        finally:
            if process and process.returncode is None:
                process.kill();await process.wait()  # Local SSH only; NOT proof of remote termination.
            if self.process is process:self.process=None

    async def execute(self,plan,ticket):
        if self.lock.locked():raise PermissionError('One protected command at a time')
        async with self.lock:return await self.exchange('execute',plan,ticket)

    async def cancel(self,plan,ticket):
        # Separate authenticated, idempotent control request; never retries execute.
        if self.target is None or (not self.enabled and plan.get('session') not in self.attempted):return False
        receipt=await self.exchange('cancel',plan,ticket)
        # Receipt is authenticated by the same independent verifier on the caller;
        # an arbitrary JSON enforced flag is insufficient.
        return receipt

class DuplexWhoamiSSH(PinnedWhoamiSSH):
    """Explicit trusted bootstrap injection only; never enabled by configuration alone.
    sign/verify are protected, purpose-specific frame providers; dispatch must be
    independently authorized CAS/audit, never an app-controlled signing oracle.
    """
    def __init__(self, *, frame_sign=None, frame_verify=None, dispatch=None, **kwargs):
        super().__init__(**kwargs)
        self.frame_sign,self.frame_verify,self.dispatch=frame_sign,frame_verify,dispatch

    def arguments(self, *, control=False):
        from .live_teacher_duplex import WIRE
        if self.frame_sign is None or self.frame_verify is None or self.dispatch is None:
            raise PermissionError('Protected duplex authority unavailable')
        return super().arguments(control=control)[:-1]+[WIRE]

    async def conversation(self,process,raw):
        from .live_teacher_duplex import Channel,host_exchange,decode
        channel=Channel(process.stdout,process.stdin,self.frame_sign,self.frame_verify,'host')
        try:return await host_exchange(channel,decode(raw),self.dispatch)
        finally:process.stdin.close()
