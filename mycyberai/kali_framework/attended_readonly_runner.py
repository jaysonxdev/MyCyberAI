"""Root foreground console orchestration. No listener or unattended restart."""
import asyncio
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import signal
import time
from uuid import uuid4
from .attended_policy import protected,private_dir,read_json,OpenSSL
from .attended_activation import SignedActivation,ReplayStore,task_claims,check_request
from .attended_readonly import plan,validate_plan,ReadonlyDriver
from .attended_evidence import append
from .attended_runner import local_foreground as foreground,write_new
from .native_systemd import NativeRefused,unit_name
from .store import TaskStore
from ..tutor.contracts import digest

@contextmanager
def coordinator(policy):
    import fcntl
    private_dir(policy.state,0)
    fd=os.open(policy.state/'coordinator.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        import stat
        info=os.fstat(fd)
        if info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1:raise NativeRefused('Unsafe coordinator lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)

def load(policy,path,*,cleanup=False):
    policy.check(cleanup=cleanup);request=read_json(protected(path,0,private=True));check_request(policy,request,cleanup=cleanup)
    if request['task']['plan']['kind']!='native_readonly' or Path(path)!=policy.session(request)/'request.json':raise NativeRefused('Exact readonly request required')
    private_dir(policy.session(request),0)
    return request

def prepare(policy,ident):
    policy.check()
    if not foreground():raise NativeRefused('Foreground root console required')
    replay=ReplayStore(policy.state/'replay.sqlite3',policy.data['store_id'])
    with replay.transaction():pass
    session=str(uuid4());directory=policy.state/('session-'+session);directory.mkdir(mode=0o700)
    tasks=TaskStore(directory/'tasks.sqlite3');tasks.initialize()
    task=task_claims(tasks.create(plan(policy,ident),lifetime=300))
    request={'version':1,'policy_sha256':policy.sha,'host':policy.data['host'],'config_sha256':policy.config.sha256,
        'store_id':policy.data['store_id'],'session_id':session,'ledger':str(directory/'tasks.sqlite3'),'task':task}
    check_request(policy,request);write_new(directory/'request.json',request);return directory/'request.json'

def stopped(policy,issued):
    # Stop records are never cleared or reset. Only a separately signed later approval can authorize a new task.
    for path in policy.state.glob('stop-*.json'):
        value=read_json(protected(path,0,private=True))
        if type(value)is not dict or set(value)!={'at','request_digest'} or type(value['at'])not in(int,float):raise NativeRefused('Corrupt stop record')
        import math
        if not math.isfinite(value['at']) or value['at']>=issued:return True
    return False

def stop_record(policy,request):
    write_new(policy.state/('stop-'+str(uuid4())+'.json'),{'at':time.time(),'request_digest':digest(request)})

async def stop(policy,path):
    request=load(policy,path,cleanup=True)
    if not foreground():raise NativeRefused('Attended stop required')
    # A root-protected intent, written before launch, is the only permissible cleanup target.
    active=read_json(protected(policy.state/'active.json',0,private=True))
    if active!={'request':request}:raise NativeRefused('Request is not the recorded active unit')
    stop_record(policy,request)
    tasks=TaskStore(request['ledger']);item=tasks.get(request['task']['id'])
    if task_claims(item)!=request['task']:raise NativeRefused('Recorded task changed')
    class CleanupOnly:
        def require(self,action,task):
            if action not in {'inspect','cleanup'} or task_claims(task)!=request['task']:raise NativeRefused('Only exact-unit stop allowed')
    driver=ReadonlyDriver(policy,CleanupOnly())
    if await driver.cleanup(item)is not True:raise NativeRefused('Stop cleanup unverified')
    tasks.engage_stop()
    os.rename(policy.state/'active.json',policy.state/('stopped-intent-'+request['task']['id']+'.json'))

async def run(policy,path,approval_path):
    if not foreground():raise NativeRefused('Foreground root console required')
    request=load(policy,path);approval_path=protected(approval_path)
    if approval_path.parent!=policy.approvals:raise NativeRefused('Unexpected approval directory')
    approval=read_json(approval_path)
    activation=SignedActivation(policy,request,approval,ReplayStore(policy.state/'replay.sqlite3',policy.data['store_id']),OpenSSL(policy),foreground=foreground)
    # Verify before using the expiry/issued metadata.
    activation.verify()
    if stopped(policy,approval['body']['issued_at']):raise NativeRefused('Stopped: new owner approval required')
    with coordinator(policy):
        # An old intent is not overwritten; attended exact-unit reconciliation is required first.
        active=policy.state/'active.json'
        if active.exists():raise NativeRefused('Existing launch intent requires attended reconciliation')
        activation.arm();driver=ReadonlyDriver(policy,activation)
        task=request['task'];tasks=TaskStore(request['ledger']);item=tasks.get(task['id'])
        if task_claims(item)!=task or item['status']!='PROPOSED' or tasks.stopped():raise NativeRefused('Prepared task changed or stopped')
        item['attempt']=str(uuid4())
        write_new(active,{'request':request})
        started=time.time();status='FAILED';clean=False;interrupted=False
        operation=None;loop=asyncio.get_running_loop()
        def halt():
            nonlocal interrupted
            interrupted=True
            stop_record(policy,request);tasks.engage_stop()
            if operation is not None:operation.cancel()
        def recheck():
            if interrupted or tasks.stopped() or stopped(policy,approval['body']['issued_at']):raise NativeRefused('Stopped')
            activation.verify();validate_plan(policy,item)
        handlers=[]
        try:
            for kind in (signal.SIGINT,signal.SIGTERM):loop.add_signal_handler(kind,halt);handlers.append(kind)
            operation=asyncio.create_task(driver.execute(item,recheck,lambda text:None))
            async with asyncio.timeout(5):
                while not operation.done():
                    await asyncio.wait({operation},timeout=0.02);recheck()
                await operation
            status='COMPLETED'
        except asyncio.CancelledError:status='CANCELLED'
        except Exception:status='CANCELLED' if interrupted else 'REFUSED_OR_FAILED'
        finally:
            if operation is not None:
                operation.cancel();await asyncio.gather(operation,return_exceptions=True)
            try:
                async with asyncio.timeout(8):clean=await driver.cleanup(item)is True
            finally:
                for kind in handlers:loop.remove_signal_handler(kind)
                activation.finish()
                append(policy.state/'evidence.jsonl',{'request_digest':digest(request),'approval_digest':digest(approval),
                    'unit':unit_name(task['id']),'uid':policy.config.uid,'exit_code':driver.exit_code,
                    'stdout_sha256':driver.stdout_hash.hexdigest(),'stdout_bytes':driver.stdout_bytes,
                    'started':started,'ended':time.time(),'host':request['host'],
                    'status':status if clean else 'CLEANUP_UNVERIFIED'})
                if clean and active.exists():
                    # Preserve the immutable intent, freeing only the well-known active slot.
                    os.rename(active,policy.state/('completed-intent-'+task['id']+'.json'))
        return 0 if status=='COMPLETED' and clean else 1
