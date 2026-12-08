"""Separate forced-command lab helper. Manual installation only. No RO integration."""
import hashlib
import errno
import hmac
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time
import uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from lab_runner.protocol import PROTOCOL,canonical,digest,validate_scope,nmap_argv,runner_identity
from lab_runner.process import execute_process
from lab_runner.containment import check as check_containment,PORT

CONFIG=Path('/etc/mycyberai-lab/policy.json')
KEY=Path('/etc/mycyberai-lab/approval.key')
LEDGER=Path('/var/lib/mycyberai-lab')

def protected(path,max_size):
    if path.is_symlink() or path.parent.is_symlink():raise ValueError('Symlink configuration is forbidden')
    parent=path.parent.stat()
    if parent.st_uid!=0 or parent.st_mode&0o022:raise ValueError('Runner configuration directory must be root-owned and non-writable')
    info=path.stat()
    if info.st_uid!=0 or info.st_mode&0o022 or not stat.S_ISREG(info.st_mode) or info.st_size>max_size:raise ValueError('Untrusted runner configuration')
    return path.read_bytes()

def load_policy():
    policy=json.loads(protected(CONFIG,65536))
    if policy.get('isolated_lab') is not True or not isinstance(policy.get('targets'),dict):raise ValueError('Verified isolated policy required')
    return policy

def verify(envelope):
    if not isinstance(envelope,dict) or set(envelope)!={'payload','signature'}:raise ValueError('Invalid signed envelope')
    key=protected(KEY,64)
    if len(key)!=32:raise ValueError('Expected dedicated 32-byte approval secret')
    expected=hmac.new(key,canonical(envelope['payload']),hashlib.sha256).hexdigest()
    if not isinstance(envelope['signature'],str) or not hmac.compare_digest(expected,envelope['signature']):raise ValueError('Operator signature required')
    return envelope['payload']

def run_path(run_id):
    if str(uuid.UUID(run_id))!=run_id:raise ValueError('Invalid run identifier')
    if not LEDGER.is_dir() or LEDGER.is_symlink() or LEDGER.stat().st_uid!=os.getuid() or LEDGER.stat().st_mode&0o077:raise ValueError('Private runner ledger required')
    return LEDGER/(run_id+'.json')

def write_record(path,value,exclusive=False):
    if exclusive:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as out:json.dump(value,out);out.flush();os.fsync(out.fileno())
    else:
        temporary=path.with_suffix('.tmp.'+str(os.getpid()))
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as out:json.dump(value,out);out.flush();os.fsync(out.fileno())
        os.replace(temporary,path)

def read_record(path):
    if path.is_symlink() or path.stat().st_uid!=os.getuid() or path.stat().st_mode&0o077 or path.stat().st_size>8192:raise ValueError('Invalid ledger record')
    return json.loads(path.read_text())

def emit(value):
    sys.stdout.write(json.dumps(value,ensure_ascii=True)+'\n');sys.stdout.flush()

def dispatch(payload):
    now=time.time();operation=payload.get('operation')
    if operation=='diagnostics' and set(payload)=={'operation'}:
        import pwd
        attestation=check_containment(load_policy());emit({'type':'diagnostics','protocol':PROTOCOL,'account':pwd.getpwuid(os.getuid()).pw_name,'uid':os.getuid(),'gid':os.getgid(),'containment':attestation,'real_execution':True});return
    if operation=='cancel' and set(payload)=={'operation','run_id','expires_at'}:
        if not now<payload['expires_at']<=now+60:raise ValueError('Cancellation expired')
        path=run_path(payload['run_id'])
        marker=path.with_suffix('.cancel')
        try:
            fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
        except FileExistsError:pass
        if not path.exists():
            # Durable preemption: later execute with this ID checks the marker
            # after reserving its ledger entry and before creating any process.
            emit({'type':'cancel_ack','confirmed':True,'status':'preempted_before_dispatch'});return
        end=time.monotonic()+3
        while time.monotonic()<end:
            record=read_record(path)
            if record.get('terminal') and record.get('cleanup_confirmed') is True:
                emit({'type':'cancel_ack','confirmed':True,'status':record['status']});return
            time.sleep(.1)
        emit({'type':'cancel_ack','confirmed':False,'status':'stop_unconfirmed'});return
    if operation!='execute' or set(payload)!={'operation','plan','approval'}:raise ValueError('Operation denied')
    plan=payload['plan'];approval=payload['approval']
    if set(plan)!={'run_id','target','experiment','argv'} or set(approval)!={'expires_at','deadline','plan_hash'}:raise ValueError('Invalid plan')
    policy=load_policy();target=policy['targets'].get(plan['target']['id'])
    if target is None or digest(target)!=digest(plan['target']):raise ValueError('Target is not in root-owned runner policy')
    validate_scope(target,plan['experiment'],now)
    if not now<approval['deadline']<=min(now+60,approval['expires_at'],target['expires_at']):raise ValueError('Deadline/approval expired or excessive')
    if not now<approval['expires_at']<=now+900 or approval['plan_hash']!=digest(plan):raise ValueError('Invalid operator approval')
    argv=nmap_argv(target,plan['experiment'])
    if argv!=plan['argv']:raise ValueError('Command does not match fixed profile')
    if target['ip']!='127.0.0.1' or target['network']!='127.0.0.1/32' or plan['experiment']['ports']!=[PORT]:
        raise ValueError('Current containment profile permits only the fixed loopback acceptance service')
    check_containment(policy) # Before reserving a run; no cached approval stamp.
    binary=Path(argv[0]);info=binary.stat()
    if info.st_uid!=0 or info.st_mode&(stat.S_ISUID|stat.S_ISGID|0o022):raise ValueError('Nmap must be root-owned and unprivileged')
    try:
        if os.getxattr(binary,'security.capability'):raise ValueError('Nmap capabilities are forbidden')
    except OSError as exc:
        if exc.errno not in {errno.ENODATA,errno.ENOTSUP}:raise ValueError('Could not verify absence of Nmap capabilities') from None
    path=run_path(plan['run_id']);write_record(path,{'terminal':False,'status':'starting','cancel_requested':False},exclusive=True)
    import fcntl
    lock=os.open(LEDGER/'execution.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock);write_record(path,{'terminal':True,'status':'rejected_busy','cleanup_confirmed':True});raise ValueError('Only one runner execution is allowed')
    def started(process):
        record=read_record(path);record.update(status='running',pid=process.pid);write_record(path,record)
    def cancelled():return path.with_suffix('.cancel').exists()
    try:
        # A lost supervisor/uncertain cleanup must block new work until explicit
        # operator reconciliation. Never reinterpret an old ledger as proof of exit.
        for index,other in enumerate(LEDGER.glob('*.json')):
            if index>=256:raise ValueError('Ledger review limit; operator reconciliation required')
            if other!=path:
                previous=read_record(other)
                if not previous.get('terminal') or previous.get('cleanup_confirmed') is not True:
                    raise ValueError('Previous execution cleanup needs reconciliation')
        if cancelled():
            write_record(path,{'terminal':True,'status':'cancelled','cancel_requested':True,'cleanup_confirmed':True})
            emit({'type':'result','status':'cancelled','exit_code':None,'evidence_kind':'real_execution'});return
        result=execute_process(argv,approval['deadline'],emit,on_start=started,should_cancel=cancelled,
                               before_spawn=lambda:check_containment(policy))
        if result.get('cleanup_confirmed') is not True:
            raise ValueError('Runner cleanup not confirmed')
        # Never publish a successful result if final containment cannot be established.
        check_containment(policy)
        write_record(path,{'terminal':True,'status':result['status'],'cancel_requested':cancelled(),'cleanup_confirmed':True})
        # stdout/stderr already streamed; do not duplicate large output in the final event.
        result.pop('stdout');result.pop('stderr');emit(result)
    finally:
        os.close(lock)
        if path.exists():
            record=read_record(path)
            if not record.get('terminal'):
                write_record(path,{'terminal':False,'status':'stop_unconfirmed','cancel_requested':True,'cleanup_confirmed':False})

def main():
    import pwd
    import grp
    os.umask(0o077)
    try:
        caps=next(line.split(':',1)[1].strip() for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:'))
        runner_identity(pwd.getpwuid(os.getuid()).pw_name,os.getuid(),os.geteuid(),[grp.getgrgid(g).gr_name for g in os.getgroups()],int(caps,16))
        if os.environ.get('SSH_ORIGINAL_COMMAND')!=PROTOCOL:return 1
    except Exception:return 1
    def terminate(signum,frame):raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM,terminate);signal.signal(signal.SIGHUP,terminate)
    try:
        data=sys.stdin.buffer.read(32769)
        if len(data)>32768:raise ValueError('Envelope too large')
        dispatch(verify(json.loads(data)));return 0
    except Exception:
        emit({'type':'error','error':'Runner rejected request or failed safely'});return 1
if __name__=='__main__':sys.exit(main())
