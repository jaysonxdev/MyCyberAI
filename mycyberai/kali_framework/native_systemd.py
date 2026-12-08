"""Unarmed systemd transient-service driver for fixed synthetic Python jobs only."""
import asyncio
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import sys
from uuid import UUID
from ..tutor.contracts import digest
from .native_payload import JOBS

MEMORY=134217728
PIDS=16
CPU='25000 100000'
AUDITED_HELPER_SHA256='517316cdc0fdcbe1502fe3b91ac15bd3840248621ec42e89cfe1ad4be7436e3b'


class NativeRefused(PermissionError):pass


class UnavailableNativeActivation:
    def require(self,action,task):
        raise NativeRefused('Qualified attended native activation authority is unavailable')


def unit_name(ident):
    if type(ident) is not str or str(UUID(ident))!=ident:raise ValueError('Canonical task UUID required')
    return 'mycyberai-synthetic-'+ident+'.service'


@dataclass(frozen=True)
class SystemdConfig:
    uid:int
    python:str
    helper:str
    python_sha256:str
    helper_sha256:str

    @property
    def sha256(self):return digest(vars(self))

    def validate(self):
        if type(self.uid) is not int or self.uid<=0:raise NativeRefused('Explicit nonroot service UID required')
        if self.helper_sha256!=AUDITED_HELPER_SHA256 or not re.fullmatch(r'python3(?:\.[0-9]+)?',PurePosixPath(self.python).name):raise NativeRefused('Only the audited synthetic helper and an explicit Python 3 interpreter are supported')
        for path,pin in ((self.python,self.python_sha256),(self.helper,self.helper_sha256)):
            if type(path) is not str or not re.fullmatch(r'/[A-Za-z0-9_./+-]+',path) or str(PurePosixPath(path))!=path or '..' in PurePosixPath(path).parts:raise NativeRefused('Unsafe deployment path')
            p=PurePosixPath(path)
            if not p.is_absolute() or len(pin)!=64 or not re.fullmatch('[a-f0-9]{64}',pin):raise NativeRefused('Pinned absolute deployment artifacts required')

    def validate_controls(self):
        self.validate()
        if sys.platform!='linux' or os.getuid()!=self.uid or os.geteuid()!=self.uid:raise NativeRefused('Dedicated native Linux identity unavailable')
        for command in ('/usr/bin/systemd-run','/usr/bin/systemctl'):
            p=Path(command);info=p.lstat()
            if p.resolve()!=p or not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise NativeRefused('Untrusted systemd executable')
            for parent in p.parents:
                ancestor=parent.stat()
                if ancestor.st_uid!=0 or ancestor.st_mode&0o022:raise NativeRefused('Writable control ancestor')

    def validate_deployment(self):
        self.validate_controls()
        for path,pin in ((self.python,self.python_sha256),(self.helper,self.helper_sha256)):
            p=Path(path);info=p.lstat()
            if p.resolve()!=p or not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
                raise NativeRefused('Root-owned immutable-to-worker deployment artifacts required')
            for parent in p.parents:
                ancestor=parent.stat()
                if ancestor.st_uid!=0 or ancestor.st_mode&0o022:raise NativeRefused('Writable deployment ancestor')
            if p.stat().st_size>64*1024*1024 or hashlib.sha256(p.read_bytes()).hexdigest()!=pin:raise NativeRefused('Deployment digest mismatch')

    def cgroup(self,ident):
        return Path('/sys/fs/cgroup')/f'user.slice/user-{self.uid}.slice/user@{self.uid}.service/app.slice'/unit_name(ident)


def launch_argv(config,item):
    config.validate();job=item['plan']['argv'][0]
    if job not in JOBS or item['plan']['argv']!=[job,config.sha256]:raise NativeRefused('Fixed synthetic job/configuration mismatch')
    unit=unit_name(item['id']);seconds=item['plan']['deadline_seconds']
    if type(seconds) not in (int,float) or not 0.1<=seconds<=5:raise NativeRefused('Invalid synthetic runtime budget')
    properties={
        'Description':'MyCyberAI synthetic '+item['id']+' '+item['plan_sha256'],
        'MemoryMax':str(MEMORY),'MemorySwapMax':'0','TasksMax':str(PIDS),
        'CPUQuota':'25%','CPUQuotaPeriodSec':'100ms','RuntimeMaxSec':str(seconds)+'s',
        'TimeoutStartSec':'3s','TimeoutStopSec':'2s','KillMode':'control-group','SendSIGKILL':'yes','ExitType':'cgroup',
        'NoNewPrivileges':'yes','CapabilityBoundingSet':'','AmbientCapabilities':'',
        'PrivateNetwork':'yes','RestrictAddressFamilies':'AF_UNIX','SystemCallFilter':'~@network-io',
        'SystemCallErrorNumber':'EPERM',
        'ProtectSystem':'strict','ProtectHome':'yes','PrivateTmp':'yes','PrivateDevices':'yes',
        'ProtectControlGroups':'yes','RestrictNamespaces':'yes','InaccessiblePaths':'/run/user',
        'LimitCORE':'0','UMask':'0077'}
    return ['/usr/bin/systemd-run','--user','--quiet','--pipe','--wait','--collect','--service-type=exec','--unit='+unit,
            *['--property='+key+'='+value for key,value in properties.items()],
            '--',config.python,'-I','-S','-B',config.helper,job,unit,item['plan_sha256']]


class SystemdDriver:
    """No authority or app wiring enables this by default. No process-group fallback."""
    def __init__(self,config,*,activation=None):
        if type(config) is not SystemdConfig:raise ValueError('Explicit systemd configuration required')
        config.validate();self.config=config;self.activation=activation or UnavailableNativeActivation()
        self.processes={};self.lease=None

    def _launch_argv(self,item):return launch_argv(self.config,item)
    def _control_prefix(self):return ['/usr/bin/systemctl','--user','--no-pager','--no-ask-password']
    def _validate_controls(self):self.config.validate_controls()
    def _validate_deployment(self):self.config.validate_deployment()
    def _cgroup(self,item):return self.config.cgroup(item['id'])

    def lock(self,database):
        self.activation.require('service_start',None);self._validate_controls()
        import fcntl
        path=Path(str(database)+'.native-lock')
        parent=path.parent
        if parent.resolve()!=parent or parent.stat().st_uid!=self.config.uid or stat.S_IMODE(parent.stat().st_mode)!=0o700:
            raise NativeRefused('Private pre-provisioned state directory required')
        fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=self.config.uid or stat.S_IMODE(info.st_mode)!=0o600:raise NativeRefused('Unsafe coordinator lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:os.close(fd);raise
        self.lease=fd

    def release(self):
        if self.lease is not None:os.close(self.lease);self.lease=None

    def _environment(self):
        return {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','XDG_RUNTIME_DIR':f'/run/user/{self.config.uid}',
                'DBUS_SESSION_BUS_ADDRESS':f'unix:path=/run/user/{self.config.uid}/bus'}

    async def _spawn(self,action,item,*argv):
        unit=unit_name(item['id'])
        control=self._control_prefix()
        allowed={'inspect':control+['show',unit,'--property=LoadState,Description,ControlGroup,MainPID,ActiveState'],
                 'cleanup':control+['stop',unit]}
        if action=='launch':allowed['launch']=self._launch_argv(item)
        if action not in allowed or list(argv)!=allowed[action]:raise NativeRefused('Command/action binding rejected')
        self.activation.require(action,item)
        if action=='launch':self._validate_deployment()
        else:self._validate_controls() # Restrictive cleanup must survive payload tampering.
        pending=asyncio.create_task(asyncio.create_subprocess_exec(*argv,stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,limit=4096,
            env=self._environment(),cwd='/',close_fds=True))
        try:return await asyncio.shield(pending)
        except asyncio.CancelledError:
            process=await pending
            if action=='launch':self.processes[item['id']]=process
            else:
                if process.returncode is None:process.kill()
                await process.wait()
            raise

    async def _control(self,action,item,*args):
        process=await self._spawn(action,item,*self._control_prefix(),*args)
        try:
            async with asyncio.timeout(3):
                # Fixed trusted CLI; still bound both output streams.
                out,err=await asyncio.gather(process.stdout.read(8193),process.stderr.read(8193))
                if len(out)>8192 or len(err)>8192:raise NativeRefused('Control output limit')
                code=await process.wait()
            return code,out.decode('utf-8','strict')
        finally:
            if process.returncode is None:process.kill();await process.wait()
            if process.stdin:process.stdin.close()

    async def _show(self,item):
        code,text=await self._control('inspect',item,'show',unit_name(item['id']),
            '--property=LoadState,Description,ControlGroup,MainPID,ActiveState')
        values={}
        for line in text.splitlines():
            key,sep,value=line.partition('=')
            if not sep or key in values:raise NativeRefused('Malformed unit state')
            values[key]=value
        if values.get('LoadState')=='not-found':return None
        if code!=0 or set(values)!={'LoadState','Description','ControlGroup','MainPID','ActiveState'}:raise NativeRefused('Unit state unavailable')
        return values

    def _read(self,path):
        path=Path(path)
        if path.resolve()!=path:raise NativeRefused('Cgroup/proc path contains links')
        with path.open('r',encoding='ascii') as stream:value=stream.read(4097)
        if len(value)>4096:raise NativeRefused('Kernel observation bound')
        return value.strip()

    def _owned(self,item,state):
        wanted='MyCyberAI synthetic '+item['id']+' '+item['plan_sha256']
        cgroup='/'+self._cgroup(item).relative_to('/sys/fs/cgroup').as_posix()
        if state['Description']!=wanted or state['ControlGroup']!=cgroup:raise NativeRefused('Foreign or mismatched unit; no destructive action allowed')

    def _empty(self,item):
        path=self._cgroup(item)
        if path.resolve()!=path or path.is_symlink():raise NativeRefused('Unsafe cgroup path')
        if not path.exists():return True
        events=dict(line.split() for line in self._read(path/'cgroup.events').splitlines())
        if events.get('populated') not in ('0','1'):raise NativeRefused('Unknown cgroup population')
        return events['populated']=='0'

    def _verify_ready(self,item,ready,state,parent_network):
        self._owned(item,state)
        if (type(ready) is not dict or set(ready)!={'ready','pid','uid','unit','network_denied'}
            or ready['ready'] is not True or ready['network_denied'] is not True
            or type(ready['uid']) is not int or type(ready['pid']) is not int or ready['pid']<=0 or ready['uid']!=self.config.uid
            or ready['unit']!=unit_name(item['id']) or state['MainPID']!=str(ready['pid']) or state['ActiveState']!='active'):
            raise NativeRefused('Invalid worker readiness')
        group=self._cgroup(item)
        for name,value in [('memory.max',str(MEMORY)),('memory.swap.max','0'),('pids.max',str(PIDS)),('cpu.max',CPU)]:
            if self._read(group/name)!=value:raise NativeRefused('Resource limit readback mismatch')
        if self._read(Path('/proc')/str(ready['pid'])/'cgroup')!='0::'+state['ControlGroup']:raise NativeRefused('Worker cgroup membership mismatch')
        if os.stat(f"/proc/{ready['pid']}/ns/net").st_ino==parent_network:raise NativeRefused('Network namespace not isolated')

    async def execute(self,item,recheck,emit):
        argv=self._launch_argv(item)
        self.activation.require('launch_intent',item);recheck()
        if await self._show(item) is not None or not self._empty(item):raise NativeRefused('Unit collision or stale descendants')
        parent_network=os.stat('/proc/self/ns/net').st_ino
        recheck()
        process=await self._spawn('launch',item,*argv);self.processes[item['id']]=process
        async with asyncio.timeout(3):
            line=await process.stdout.readline()
            if len(line)>1024:raise NativeRefused('Readiness output limit')
            ready=json.loads(line)
        state=await self._show(item)
        if state is None:raise NativeRefused('Worker unit vanished before admission')
        self._verify_ready(item,ready,state,parent_network)
        self._validate_deployment();self.activation.require('release_payload',item);recheck()
        process.stdin.write(('GO '+item['plan_sha256']+'\n').encode());await process.stdin.drain();process.stdin.close()
        total=0
        async def pump(stream,label):
            nonlocal total
            import codecs
            decoder=codecs.getincrementaldecoder('utf-8')('replace')
            while chunk:=await stream.read(1024):
                total+=len(chunk)
                if total>item['plan']['output_bytes']:raise NativeRefused('Worker output limit')
                recheck();text=decoder.decode(chunk)
                if text:emit(label+text)
            tail=decoder.decode(b'',final=True)
            if tail:emit(label+tail)
        pumps=[asyncio.create_task(pump(process.stdout,'')),asyncio.create_task(pump(process.stderr,'[stderr] '))]
        try:
            await asyncio.gather(*pumps)
            if await process.wait()!=0:raise NativeRefused('Synthetic worker crashed or unit failed')
        finally:
            for task in pumps:task.cancel()
            await asyncio.gather(*pumps,return_exceptions=True)

    async def cleanup(self,item):
        state=await self._show(item)
        if state is not None:
            self._owned(item,state)
            code,_=await self._control('cleanup',item,'stop',unit_name(item['id']))
            if code!=0:raise NativeRefused('systemd stop failed')
        for _ in range(40):
            if self._empty(item):
                process=self.processes.pop(item['id'],None)
                if process is not None:
                    if process.returncode is None:process.kill()
                    await process.wait()
                return True
            await asyncio.sleep(0.05)
        raise NativeRefused('Descendant cleanup unverified')
