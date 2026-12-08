"""Foreground-only attended echo/tree runner. Inert on import; no remote interface."""
import argparse
import asyncio
import hashlib
import hmac
import os
from pathlib import Path
import re
import select
import secrets
import signal
import stat
import sys
import time
from uuid import uuid4
from ..tutor.contracts import canonical,digest
from .attended_policy import Policy,OpenSSL,DOMAIN,PKCS8,strict,protected,private_dir,host,read_json
from .attended_activation import ReplayStore,SignedActivation,check_request,task_claims,JOBS
from .native_authority import NativeSyntheticAuthority
from .attended_profiles import qualification_profiles
from .native_systemd import SystemdDriver,NativeRefused,unit_name
from .store import TaskStore

CONFIRM_WINDOW=90
CONFIRM_TRIES=3
APPROVAL_VALIDITY=55
CODE_LEN=6
CODE_ALPHABET='ABCDEFGHJKMNPQRSTUVWXYZ23456789'


def foreground():
    descriptor=None
    try:
        descriptor=os.open('/dev/tty',os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC)
        return os.isatty(descriptor)and stat.S_ISCHR(os.fstat(descriptor).st_mode)and os.tcgetpgrp(descriptor)==os.getpgrp()
    except (OSError,AttributeError):return False
    finally:
        if descriptor is not None:os.close(descriptor)


def local_foreground():
    # SSH/tmux PTYs do not establish local console attendance; require a foreground Linux VT.
    import re
    try:
        fd=sys.stdin.fileno()
        return (foreground() and os.isatty(fd) and re.fullmatch(r'/dev/tty[1-9][0-9]*',os.ttyname(fd)) is not None
                and os.tcgetpgrp(fd)==os.getpgrp())
    except (OSError,AttributeError,ValueError):return False


def new_code():
    return ''.join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))


def summary(request):
    def mapping(value):return value if type(value)is dict else {}
    def display(value):
        return re.sub(r'[^a-zA-Z0-9 ._/:=+,\-]','?',value[:120]) if type(value)is str else '?'

    plan=mapping(mapping(mapping(request).get('task')).get('plan'))
    argv=plan.get('argv')
    command=' '.join(display(arg) for arg in argv) if type(argv)is list else '?'
    boot=display(mapping(mapping(request).get('host')).get('boot'))[:8]
    try:prefix=digest(request)[:12]
    except (TypeError,ValueError,RecursionError,OverflowError):prefix='?'
    if plan.get('kind')=='native_readonly':
        line=f'Run {command} (read-only, no network, fixed arguments)'
    else:
        line=f'Run the fixed synthetic test job {command} (no tools, no network)'
    return f'{line}\nOnly valid on boot {boot}. Request {prefix}...'


def confirm_owner(request):
    attended=local_foreground if request['task']['plan'].get('kind')=='native_readonly' else foreground
    if os.getuid()!=0 or os.geteuid()!=0 or not attended():raise NativeRefused('Foreground root-owner session required')
    expected=('APPROVE '+digest(request)).encode('ascii')
    code=new_code()
    descriptor=os.open('/dev/tty',os.O_RDWR|os.O_NOCTTY|os.O_CLOEXEC)
    try:
        label='Exact fixed read-only request (no scanning/network):' if request['task']['plan'].get('kind')=='native_readonly' else 'Exact fixed synthetic request (no tools/network):'
        os.write(descriptor,(label+'\n'+canonical(request)+'\n\n'+summary(request)
            +f'\nType APPROVE {code} within {CONFIRM_WINDOW} seconds, or cancel: ').encode())
        deadline=time.monotonic()+CONFIRM_WINDOW
        for tries_left in range(CONFIRM_TRIES-1,-1,-1):
            response=b''
            while not response.endswith(b'\n'):
                remaining=deadline-time.monotonic()
                if remaining<=0 or not select.select([descriptor],[],[],remaining)[0]:raise NativeRefused('Owner confirmation timed out')
                chunk=os.read(descriptor,1)
                if not chunk or len(response)>=80:raise NativeRefused('Owner confirmation cancelled')
                response+=chunk
            if time.monotonic()>=deadline:raise NativeRefused('Owner confirmation timed out')
            answer=response.strip()
            if hmac.compare_digest(answer,expected):return
            words=answer.split(None,1)
            if len(words)!=2 or words[0]!=b'APPROVE':break
            if hmac.compare_digest(words[1].replace(b' ',b'').upper(),code.encode('ascii')):return
            if tries_left:os.write(descriptor,f'Code did not match. {tries_left} tries left: '.encode())
        raise NativeRefused('Owner approval refused')
    finally:os.close(descriptor)


def write_new(path,value,mode=0o600):
    raw=canonical(value).encode()
    if len(raw)>262144:raise NativeRefused('Evidence size bound')
    descriptor=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    try:
        os.fchmod(descriptor,mode)
        with os.fdopen(descriptor,'wb',closefd=False)as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    finally:os.close(descriptor)


def load_request(policy,path):
    request=read_json(protected(path,0 if policy.data.get('version')==2 else policy.config.uid,private=True));check_request(policy,request)
    if Path(path)!=policy.session(request)/'request.json':raise NativeRefused('Unexpected request location')
    private_dir(policy.session(request),0 if policy.data.get('version')==2 else policy.config.uid);return request


def newest_file(paths):
    candidates=[]
    for path in paths:
        info=path.lstat()
        if stat.S_ISREG(info.st_mode):candidates.append((info.st_mtime_ns,path))
    candidates.sort(key=lambda item:item[0],reverse=True)
    if not candidates or (len(candidates)>1 and candidates[0][0]==candidates[1][0]):
        raise NativeRefused('No unique latest file')
    return candidates[0][1]


def latest_request(policy):
    return newest_file(policy.state.glob('session-*/request.json'))


def latest_approval(policy,request_path):
    request=load_request(policy,request_path)
    return newest_file(policy.approvals.glob(request['task']['id']+'-*.json'))


def prepare(policy,job):
    policy.check()
    if not foreground()or job not in JOBS:raise NativeRefused('Attended fixed profile required')
    replay=ReplayStore(policy.state/'replay.sqlite3',policy.data['store_id'])
    with replay.transaction():pass
    session_id=str(uuid4());directory=policy.state/('session-'+session_id);directory.mkdir(mode=0o700,exist_ok=False)
    ledger=directory/'tasks.sqlite3';tasks=TaskStore(ledger);tasks.initialize()
    plan=qualification_profiles(policy.config).plan('systemd.synthetic.'+job+'.v1',{'kind':'synthetic_fixture','id':'uid-'+str(policy.config.uid)})
    task=task_claims(tasks.create(plan))
    request={'version':1,'policy_sha256':policy.sha,'host':policy.data['host'],'config_sha256':policy.config.sha256,
        'store_id':policy.data['store_id'],'session_id':session_id,'ledger':str(ledger),'task':task}
    check_request(policy,request);write_new(directory/'request.json',request)
    return directory/'request.json'


def sign(policy,path,key):
    policy.check(admin=True);request=load_request(policy,path);check_request(policy,request)
    crypto=OpenSSL(policy);protected(key,private=True)
    confirm_owner(request)
    if load_request(policy,path)!=request:raise NativeRefused('Request changed during review')
    policy.check(admin=True);now=time.time()
    if not request['task']['created']<=now<request['task']['deadline']:raise NativeRefused('Task expired; prepare a new request')
    body={'purpose':('ATTENDED_READONLY_V1' if request['task']['plan'].get('kind')=='native_readonly' else 'ATTENDED_SYNTHETIC_V1'),'policy_sha256':policy.sha,'request_sha256':digest(request),'key_id':policy.key_id,
        'operator_uid':0,'issued_at':now,'expires_at':min(now+APPROVAL_VALIDITY,request['task']['deadline']),'nonce':str(uuid4())}
    signature=crypto.sign(DOMAIN+canonical(body).encode(),key).hex()
    root=policy.approvals;info=root.lstat()
    if root.resolve()!=root or not stat.S_ISDIR(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022:raise NativeRefused('Root-controlled approvals directory required')
    for parent in root.parents:
        item=parent.stat()
        if item.st_uid!=0 or item.st_mode&0o022:raise NativeRefused('Unsafe approval ancestor')
    output=root/(request['task']['id']+'-'+body['nonce']+'.json')
    write_new(output,{'body':body,'signature':signature},mode=0o644)
    return output


async def execute(policy,request_path,approval_path,*,cleanup=False):
    from .native_service import NativeSyntheticService
    if not foreground():raise NativeRefused('Foreground runner required')
    request=load_request(policy,request_path)
    protected(request['ledger'],policy.config.uid,private=True)
    approval_path=protected(approval_path)
    if approval_path.parent!=policy.approvals:raise NativeRefused('Unexpected approval directory')
    approval=read_json(approval_path)
    replay=ReplayStore(policy.state/'replay.sqlite3',policy.data['store_id'])
    activation=SignedActivation(policy,request,approval,replay,OpenSSL(policy),foreground=foreground)
    activation.arm(cleanup=cleanup)
    service=NativeSyntheticService(request['ledger'],SystemdDriver(policy.config,activation=activation),authority=NativeSyntheticAuthority(secrets.token_bytes(32)))
    initialized=False;interrupted=False;result=None;loop=asyncio.get_running_loop()
    def stop():
        nonlocal interrupted
        interrupted=True
        if initialized:
            try:service.engage_stop()
            except Exception:pass # Expiry never grants a resume; final evidence reports any storage failure.
    for kind in(signal.SIGINT,signal.SIGTERM):loop.add_signal_handler(kind,stop)
    try:
        service.initialize();initialized=True
        if interrupted:service.engage_stop();raise NativeRefused('Cancelled before admission')
        ident=request['task']['id']
        if task_claims(service.tasks.get(ident))!=request['task']:raise NativeRefused('Prepared ledger changed')
        if cleanup:
            if await service.driver.cleanup(service.tasks.get(ident))is not True:raise NativeRefused('Cleanup unverified')
            result={'status':'CLEANUP_OBSERVED','task_id':ident,'unit':unit_name(ident)}
        else:
            await service.start()
            if service.tasks.get(ident)['status']!='PROPOSED':raise NativeRefused('Task state already consumed')
            ticket=service.authority.issue(request['task'],time.time(),ttl=min(30,approval['body']['expires_at']-time.time()))
            service.submit(ident,ticket);released=None;limit=time.monotonic()+20
            while time.monotonic()<limit:
                item=service.result(ident)
                if item['status']not in{'QUEUED','RUNNING','CANCEL_REQUESTED'}:result=item;break
                row=replay.row(activation.nonce,activation.binding)
                if row['state']=='RELEASED'and released is None:released=time.monotonic()
                if request['task']['plan']['argv'][0]=='tree'and released is not None and time.monotonic()-released>=0.5:
                    service.tasks.cancel(ident)
                await asyncio.sleep(0.02)
            if result is None:stop();raise NativeRefused('Foreground run deadline; cleanup required')
    except Exception as exc:
        result={'status':'REFUSED_OR_UNVERIFIED','reason_type':type(exc).__name__,'task_id':request['task']['id']}
    finally:
        try:await service.close()
        finally:
            for kind in(signal.SIGINT,signal.SIGTERM):loop.remove_signal_handler(kind)
            activation.finish()
    result.update(evidence_kind='LOCAL_OBSERVATION_NOT_INDEPENDENT_VERIFICATION',policy_sha256=policy.sha,
        request_sha256=digest(request),owner_key_id=policy.key_id,interrupted=interrupted)
    output=policy.session(request)/('cleanup-'if cleanup else'result-')
    output=output.with_name(output.name+str(uuid4())+'.json');write_new(output,result)
    print(str(output))
    return 0 if result['status']in{'COMPLETED','CANCELLED','CLEANUP_OBSERVED'}else 1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy',required=True);parser.add_argument('--policy-sha256',required=True)
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('init-replay')
    p=sub.add_parser('prepare');p.add_argument('--job',choices=sorted(JOBS),required=True)
    p=sub.add_parser('prepare-readonly');p.add_argument('--profile',required=True)
    p=sub.add_parser('verify-evidence')
    p=sub.add_parser('stop');p.add_argument('--request',required=True)
    for name in('sign','run'):
        p=sub.add_parser(name);selector=p.add_mutually_exclusive_group(required=True)
        selector.add_argument('--request');selector.add_argument('--latest',action='store_true')
        if name=='sign':p.add_argument('--key',required=True)
        else:p.add_argument('--approval')
    p=sub.add_parser('cleanup');p.add_argument('--request',required=True);p.add_argument('--approval',required=True)
    args=parser.parse_args()
    if sys.platform!='linux':parser.error('Attended runner is native Linux only')
    os.umask(0o077)
    try:
        policy=Policy.load(args.policy,args.policy_sha256)
        if getattr(args,'latest',False) and policy.data['version']==1:
            raise NativeRefused('Explicit --request and --approval required for policy v1')
        if args.command=='run' and args.latest==(args.approval is not None):
            raise NativeRefused('Use --latest alone or --request with --approval')
        if getattr(args,'latest',False):
            args.request=latest_request(policy)
            if args.command=='run':args.approval=latest_approval(policy,args.request)
        if args.command=='init-replay':
            policy.check()
            if not foreground():raise NativeRefused('Foreground initialization required')
            ReplayStore(policy.state/'replay.sqlite3',policy.data['store_id']).provision()
        elif args.command=='prepare-readonly':
            from .attended_readonly_runner import prepare as prepare_readonly
            print(prepare_readonly(policy,args.profile))
        elif args.command=='verify-evidence':
            policy.check(cleanup=True)
            from .attended_evidence import verify
            print(verify(policy.state/'evidence.jsonl'))
        elif args.command=='stop':
            from .attended_readonly_runner import stop
            asyncio.run(stop(policy,args.request))
        elif args.command=='prepare':
            if policy.data['version']==2:raise NativeRefused('Use prepare-readonly with policy v2')
            print(prepare(policy,args.job))
        elif args.command=='sign':print(sign(policy,args.request,args.key))
        elif policy.data['version']==2:
            if args.command!='run':raise NativeRefused('Use exact recorded stop for readonly cleanup')
            from .attended_readonly_runner import run
            raise SystemExit(asyncio.run(run(policy,args.request,args.approval)))
        else:raise SystemExit(asyncio.run(execute(policy,args.request,args.approval,cleanup=args.command=='cleanup')))
    except Exception as exc:
        print('REFUSED: '+type(exc).__name__+'; no successful activation claimed. Preserve state and inspect the approved inputs.',file=sys.stderr)
        raise SystemExit(1)from None


if __name__=='__main__':main()
