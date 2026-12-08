"""One signed root-owner approval, one task, one durable launch/release admission."""
from contextlib import closing,contextmanager
import hashlib
import math
import os
from pathlib import Path
import sqlite3
import time
from ..tutor.contracts import canonical,digest
from .attended_policy import DOMAIN,strict,uuid,pin,protected,host
from .attended_profiles import qualification_profiles
from .native_systemd import NativeRefused

JOBS=frozenset({'echo','tree'})
READONLY_MAX_LIFETIME=300


def task_claims(item):return {key:item[key]for key in ('id','plan','plan_sha256','created','deadline')}


def check_request(policy,request,*,cleanup=False):
    fields={'version','policy_sha256','host','config_sha256','store_id','session_id','ledger','task'}
    if type(request)is not dict or set(request)!=fields or type(request['version'])is not int or request['version']!=1:raise NativeRefused('Malformed activation request')
    if request['policy_sha256']!=policy.sha or request['host']!=policy.data['host'] or request['config_sha256']!=policy.config.sha256 or request['store_id']!=policy.data['store_id']:raise NativeRefused('Request policy/host/config mismatch')
    uuid(request['session_id']);task=request['task']
    if type(task)is not dict or set(task)!={'id','plan','plan_sha256','created','deadline'}:raise NativeRefused('Malformed task scope')
    uuid(task['id']);pin(task['plan_sha256'])
    if task['plan'].get('kind')=='native_readonly':
        if policy.data.get('version')!=2:raise NativeRefused('Readonly policy v2 required')
        from .attended_readonly import validate_plan
        validate_plan(policy,task,artifacts=not cleanup)
        if request['ledger']!=str(policy.session(request)/'tasks.sqlite3'):raise NativeRefused('Ledger path mismatch')
        for key in ('created','deadline'):
            if type(task[key])not in(int,float)or not math.isfinite(task[key]):raise NativeRefused('Invalid task time')
        if not 0<task['deadline']-task['created']<=READONLY_MAX_LIFETIME:raise NativeRefused('Task lifetime bound')
        return task['plan']['profile']
    job=task['plan'].get('argv',[None])[0]
    if job not in JOBS:raise NativeRefused('Only fixed echo and sleeping-tree profiles are supported')
    plan=qualification_profiles(policy.config).plan('systemd.synthetic.'+job+'.v1',{'kind':'synthetic_fixture','id':'uid-'+str(policy.config.uid)})
    if task['plan']!=plan or digest(plan)!=task['plan_sha256']:raise NativeRefused('Unreviewed profile or limits')
    if request['ledger']!=str(policy.session(request)/'tasks.sqlite3'):raise NativeRefused('Ledger path mismatch')
    for key in ('created','deadline'):
        if type(task[key])not in(int,float)or not math.isfinite(task[key]):raise NativeRefused('Invalid task time')
    if not 0<task['deadline']-task['created']<=120:raise NativeRefused('Task lifetime bound')
    return job


class ReplayStore:
    def __init__(self,path,store_id,*,clock=time.time):self.path=Path(path);self.id=uuid(store_id);self.clock=clock
    def provision(self):
        # Explicit preparation only; runtime verification never recreates missing state.
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600);os.close(fd)
        try:
            with closing(sqlite3.connect(self.path))as db,db:
                db.executescript("CREATE TABLE meta(id TEXT NOT NULL,last REAL NOT NULL);CREATE TABLE approvals(nonce TEXT PRIMARY KEY,task TEXT UNIQUE NOT NULL,binding TEXT NOT NULL,state TEXT NOT NULL,attempt TEXT);")
                db.execute('INSERT INTO meta VALUES(?,?)',(self.id,self.clock()))
        except BaseException:raise NativeRefused('Replay provisioning failed; partial file preserved')from None
    @contextmanager
    def transaction(self):
        protected(self.path,os.getuid(),private=True)
        with closing(sqlite3.connect(self.path.resolve().as_uri()+'?mode=rw',uri=True,timeout=5))as db,db:
            db.row_factory=sqlite3.Row;db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise NativeRefused('Replay integrity unavailable')
            row=db.execute('SELECT * FROM meta').fetchall();now=self.clock()
            if len(row)!=1 or row[0]['id']!=self.id or type(now)not in(int,float)or not math.isfinite(now)or now<row[0]['last']:raise NativeRefused('Replay identity or clock mismatch')
            db.execute('UPDATE meta SET last=?',(now,));yield db
    def reserve(self,nonce,task,binding):
        with self.transaction()as db:
            if db.execute('SELECT count(*) FROM approvals').fetchone()[0]>=256:raise NativeRefused('Replay capacity; no records deleted')
            try:db.execute("INSERT INTO approvals VALUES(?,?,?,'ARMED',NULL)",(uuid(nonce),uuid(task),binding))
            except sqlite3.IntegrityError:raise NativeRefused('Approval replay rejected')from None
    def row(self,nonce,binding):
        with self.transaction()as db:
            row=db.execute('SELECT * FROM approvals WHERE nonce=?',(nonce,)).fetchone()
            if row is None or row['binding']!=binding:raise NativeRefused('Missing or mismatched admission')
            return dict(row)
    def transition(self,nonce,binding,old,new,attempt):
        with self.transaction()as db:
            cursor=db.execute('UPDATE approvals SET state=?,attempt=? WHERE nonce=? AND binding=? AND state=?',(new,attempt,nonce,binding,old))
            if cursor.rowcount!=1:raise NativeRefused('Consumed or stale action authorization')
    def close(self,nonce,binding):
        with self.transaction()as db:
            if db.execute("UPDATE approvals SET state='CLOSED' WHERE nonce=? AND binding=?",(nonce,binding)).rowcount!=1:raise NativeRefused('Admission close failed')


class SignedActivation:
    def __init__(self,policy,request,envelope,replay,crypto,*,observe=host,clock=time.time,monotonic=time.monotonic,foreground=lambda:False):
        self.policy=policy;self.request=strict(canonical(request).encode());check_request(policy,self.request)
        self.task=self.request['task'];self.envelope=strict(canonical(envelope).encode());self.replay=replay;self.crypto=crypto
        self.observe=observe;self.clock=clock;self.monotonic=monotonic;self.foreground=foreground
        self.armed=False;self.cleanup_only=False;self.start=None
        self.binding=digest({'request':self.request,'approval':self.envelope})
    def verify(self,*,cleanup=False):
        envelope=self.envelope
        if type(envelope)is not dict or set(envelope)!={'body','signature'}:raise NativeRefused('Malformed owner approval')
        body=envelope['body']
        fields={'purpose','policy_sha256','request_sha256','key_id','operator_uid','issued_at','expires_at','nonce'}
        if type(body)is not dict or set(body)!=fields:raise NativeRefused('Malformed owner claims')
        if body['purpose']!=('ATTENDED_READONLY_V1' if self.task['plan'].get('kind')=='native_readonly' else 'ATTENDED_SYNTHETIC_V1') or body['policy_sha256']!=self.policy.sha or body['request_sha256']!=digest(self.request) or body['key_id']!=self.policy.key_id or type(body['operator_uid'])is not int or body['operator_uid']!=0:raise NativeRefused('Owner scope mismatch')
        uuid(body['nonce'])
        for key in ('issued_at','expires_at'):
            if type(body[key])not in(int,float)or not math.isfinite(body[key]):raise NativeRefused('Invalid approval time')
        now=self.clock()
        if not self.task['created']<=body['issued_at']<body['expires_at']<=self.task['deadline'] or not 0<body['expires_at']-body['issued_at']<=60 or now<body['issued_at']:raise NativeRefused('Invalid approval lifetime')
        if not cleanup and now>=body['expires_at']:raise NativeRefused('Approval expired')
        signature=envelope['signature']
        if type(signature)is not str or len(signature)!=128 or any(c not in'0123456789abcdef'for c in signature):raise NativeRefused('Invalid owner signature encoding')
        if self.crypto.verify(DOMAIN+canonical(body).encode(),bytes.fromhex(signature))is not True:raise NativeRefused('Owner signature rejected')
        if self.observe()!=self.request['host']:raise NativeRefused('Wrong host or boot')
        return body
    def arm(self,*,cleanup=False):
        if self.armed:raise NativeRefused('Activation already armed')
        body=self.verify(cleanup=cleanup);self.policy.check(cleanup=cleanup)
        if self.foreground()is not True:raise NativeRefused('Foreground terminal required')
        if cleanup:self.replay.row(body['nonce'],self.binding)
        else:self.replay.reserve(body['nonce'],self.task['id'],self.binding)
        self.nonce=body['nonce'];self.start=self.monotonic();self.duration=body['expires_at']-self.clock()
        self.armed=True;self.cleanup_only=cleanup
    def require(self,action,item):
        if not self.armed:raise NativeRefused('Signed activation not armed')
        if item is not None and task_claims(item)!=self.task:raise NativeRefused('Different task requested')
        if self.observe()!=self.request['host']:raise NativeRefused('Host/boot changed')
        if action in {'inspect','cleanup'}:
            if item is None:raise NativeRefused('Exact cleanup task required')
            return # Restrictive cleanup survives expiry, terminal loss and replay-storage failure in this process.
        if action=='service_start' and self.cleanup_only:return
        if self.cleanup_only or action not in {'service_start','launch_intent','launch','release_payload'}:raise NativeRefused('Action not approved')
        body=self.envelope['body'];elapsed=self.monotonic()-self.start
        if self.foreground()is not True or not 0<=elapsed<self.duration or not body['issued_at']<=self.clock()<body['expires_at']:raise NativeRefused('Attendance or expiry no longer valid')
        self.policy.check();row=self.replay.row(self.nonce,self.binding)
        if action=='service_start':
            if row['state']!='ARMED':raise NativeRefused('Session startup replay')
        elif item is None:raise NativeRefused('Task action requires exact task')
        elif action=='launch_intent':
            if row['state']!='ARMED':raise NativeRefused('Launch already admitted')
        elif action=='launch':
            attempt=uuid(item['attempt']);self.replay.transition(self.nonce,self.binding,'ARMED','LAUNCH',attempt)
        else:
            if row['attempt']!=item['attempt']:raise NativeRefused('Wrong launch attempt')
            self.replay.transition(self.nonce,self.binding,'LAUNCH','RELEASED',item['attempt'])
    def finish(self):
        if self.armed:self.replay.close(self.nonce,self.binding);self.armed=False
