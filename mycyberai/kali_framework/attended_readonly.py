"""Attended read-only profiles. No catalog, HTTP, model or shell dispatch."""
import hashlib
import os
from pathlib import Path
from .attended_policy import protected,pin,UNPINNED_BINARY
from .attended_payload import DISABLED_PROFILES,FIXTURES,PROFILES,script_argv
from .native_systemd import SystemdDriver,NativeRefused,launch_argv,unit_name
from ..tutor.contracts import digest

def plan(policy,ident):
    if ident not in PROFILES:raise NativeRefused('No reviewed readonly profile')
    if ident in DISABLED_PROFILES:raise NativeRefused(DISABLED_PROFILES[ident])
    readonly=policy.data['readonly']
    argv=list(PROFILES[ident])
    script=argv[0]
    pins={}
    if script in readonly.get('scripts',{}):
        try:argv=script_argv(argv,readonly['scripts'][script])
        except ValueError as exc:raise NativeRefused(str(exc)) from exc
        pins['script_sha256']=readonly['binaries'].get(script,UNPINNED_BINARY)
    pins['binary_sha256']=readonly['binaries'].get(argv[0],UNPINNED_BINARY)
    if UNPINNED_BINARY in pins.values():raise NativeRefused('Readonly executable and any script require a verified SHA256 pin')
    for value in pins.values():pin(value)
    return {'profile':ident,'kind':'native_readonly','argv':argv,**pins,
            'config_sha256':policy.config.sha256,'deadline_seconds':5.0,'output_bytes':4096,
            'profile_sha256':digest({'id':ident,'argv':argv,**pins})}

def validate_plan(policy,item,*,artifacts=True):
    actual=item['plan'];expected=plan(policy,actual.get('profile'))
    if actual!=expected or digest(actual)!=item['plan_sha256']:raise NativeRefused('Readonly profile or arguments changed')
    if not artifacts:return expected
    paths=[(expected['argv'][0],expected['binary_sha256'])]
    if 'script_sha256' in expected:paths.append((expected['argv'][1],expected['script_sha256']))
    for path,sha in paths:
        binary=protected(path)
        if binary.stat().st_size>67108864 or hashlib.sha256(binary.read_bytes()).hexdigest()!=sha:
            raise NativeRefused('Readonly executable or script digest mismatch')
    for arg in expected['argv'][1:]:
        if arg.startswith(FIXTURES):protected(arg)
    return expected

class ReadonlyDriver(SystemdDriver):
    """Attended root coordinator; system service runs under the dedicated nonroot UID."""
    def __init__(self,policy,activation):
        self.policy=policy
        super().__init__(policy.config,activation=activation)
        self.exit_code=None;self.stdout_hash=hashlib.sha256();self.stdout_bytes=0
    def _validate_controls(self):
        if os.getuid()!=0 or os.geteuid()!=0:raise NativeRefused('Root console coordinator required')
        import pwd
        account=pwd.getpwuid(self.config.uid)
        if (account.pw_name!='mycyberai-readonly-worker' or account.pw_gid!=self.config.uid
                or account.pw_shell not in ('/usr/sbin/nologin','/sbin/nologin','/bin/false') or account.pw_dir!='/nonexistent'):
            raise NativeRefused('Dedicated nonlogin readonly worker account required')
        for command in ('/usr/bin/systemd-run','/usr/bin/systemctl'):protected(command)
    def _validate_deployment(self):
        self._validate_controls();self.policy.check()
    def _cgroup(self,item):return Path('/sys/fs/cgroup/system.slice')/unit_name(item['id'])
    def _environment(self):return {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
    def _control_prefix(self):return ['/usr/bin/systemctl','--system','--no-pager','--no-ask-password']
    def _launch_argv(self,item):
        value=validate_plan(self.policy,item)
        # Reuse the audited property set, not a second sandbox definition.
        base=dict(item,plan={'argv':['echo',self.config.sha256],'deadline_seconds':5.0})
        argv=launch_argv(self.config,base);argv.remove('--user');argv.insert(1,'--system');end=argv.index('--')
        script=[value['argv'][0],value['script_sha256']] if 'script_sha256' in value else []
        return argv[:end]+['--property=User='+str(self.config.uid),'--property=Group='+str(self.config.uid),
            '--property=SupplementaryGroups=']+['--',self.config.python,'-I','-S','-B',
            str(self.policy.root/'mycyberai/kali_framework/attended_payload.py'),
            value['profile'],value['binary_sha256'],unit_name(item['id']),item['plan_sha256'],*script]
    async def _spawn(self,action,item,*argv):
        process=await super()._spawn(action,item,*argv)
        if action=='launch':
            parent=self
            class Observed:
                def __init__(self,stream):self.stream=stream
                async def readline(self):
                    return await self.stream.readline()
                async def read(self,n):
                    chunk=await self.stream.read(n)
                    if parent.stdout_bytes+len(chunk)>4096:raise NativeRefused('Readonly stdout overflow')
                    parent.stdout_bytes+=len(chunk);parent.stdout_hash.update(chunk);return chunk
            # asyncio subprocess stdout is writable as an attribute; stderr remains independently capped by base execute.
            process.stdout=Observed(process.stdout)
        return process
    async def cleanup(self,item):
        process=self.processes.get(item['id'])
        try:return await super().cleanup(item)
        finally:
            if process is not None:self.exit_code=process.returncode
    async def execute(self,item,recheck,emit):
        validate_plan(self.policy,item)
        try:await super().execute(item,recheck,emit)
        finally:
            process=self.processes.get(item['id'])
            if process is not None:self.exit_code=process.returncode
