"""Atomic simulation queue and local trace; never an authenticated native audit ledger."""
import json
import math
import sqlite3
import time
from contextlib import closing,contextmanager
from uuid import uuid4
from ..tutor.contracts import canonical,digest

STATES={'PROPOSED','QUEUED','RUNNING','CANCEL_REQUESTED','CANCELLED','EXPIRED','COMPLETED','FAILED','INTERRUPTED'}


class TaskStore:
    def __init__(self,path,clock=time.time):self.path=str(path);self.clock=clock

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db,db:
            db.row_factory=sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON');db.execute('BEGIN IMMEDIATE')
            yield db

    def _now(self,db):
        now=self.clock();previous=float(db.execute("SELECT value FROM kf_meta WHERE key='clock'").fetchone()[0])
        if type(now) not in (int,float) or not math.isfinite(now) or not math.isfinite(previous) or now<previous:
            raise PermissionError('Clock state unavailable or reversed')
        db.execute("UPDATE kf_meta SET value=? WHERE key='clock'",(str(now),));return now

    def _stopped(self,db):
        row=db.execute("SELECT value FROM kf_meta WHERE key='stop'").fetchone()
        if row is None or row[0] not in ('0','1'):raise RuntimeError('Stop state invalid')
        return row[0]=='1'

    def _event(self,db,task,event,now,detail=''):
        if db.execute('SELECT count(*) FROM kf_events').fetchone()[0]>=10000:raise RuntimeError('Trace capacity exhausted; owner action required')
        db.execute('INSERT INTO kf_events(task,event,at,detail) VALUES(?,?,?,?)',(task,event,now,detail[:1000]))

    def initialize(self):
        with self.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS kf_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
            row=db.execute("SELECT value FROM kf_meta WHERE key='schema'").fetchone()
            if row is not None and row[0]!='1':raise RuntimeError('Unsupported framework schema; no reset performed')
            for key,value in [('schema','1'),('stop','0'),('clock',str(self.clock()))]:
                db.execute('INSERT OR IGNORE INTO kf_meta VALUES(?,?)',(key,value))
            self._stopped(db);now=self._now(db)
            db.execute("CREATE TABLE IF NOT EXISTS kf_tasks(\n                id TEXT PRIMARY KEY,plan TEXT NOT NULL,plan_sha TEXT NOT NULL,created REAL NOT NULL,deadline REAL NOT NULL,\n                status TEXT NOT NULL,ticket TEXT,approval_expires REAL,nonce TEXT,attempt TEXT,\n                output TEXT NOT NULL DEFAULT '',error TEXT NOT NULL DEFAULT '')")
            db.execute('CREATE TABLE IF NOT EXISTS kf_nonces(nonce TEXT PRIMARY KEY,task TEXT NOT NULL,state TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS kf_events(seq INTEGER PRIMARY KEY AUTOINCREMENT,task TEXT,event TEXT NOT NULL,at REAL NOT NULL,detail TEXT NOT NULL)')
            rows=db.execute("SELECT id FROM kf_tasks WHERE status IN ('QUEUED','RUNNING','CANCEL_REQUESTED')").fetchall()
            for row in rows:
                db.execute("UPDATE kf_tasks SET status='INTERRUPTED',error='Restart: new proposal and approval required' WHERE id=?",(row['id'],))
                self._event(db,row['id'],'RESTART_INTERRUPTED',now)

    def _decode(self,row):
        if row is None:raise KeyError('Unknown demonstration')
        item=dict(row)
        if item['status'] not in STATES or len(item['plan'])>16384:raise RuntimeError('Corrupt task record')
        plan=json.loads(item.pop('plan'))
        if digest(plan)!=item['plan_sha']:raise PermissionError('Stored preview changed')
        item['plan']=plan;item['plan_sha256']=item.pop('plan_sha')
        item['ticket']=json.loads(item['ticket']) if item['ticket'] else None
        return item

    def get(self,ident):
        with self.transaction() as db:return self._decode(db.execute('SELECT * FROM kf_tasks WHERE id=?',(ident,)).fetchone())

    def public(self,ident):
        item=self.get(ident);item.pop('ticket');item.pop('nonce');item.pop('attempt')
        item['evidence_kind']='SYNTHETIC' if item['plan']['kind']=='synthetic' else 'UNEXECUTED_NATIVE_PROPOSAL'
        item['trace_trust']='UNVERIFIED_LOCAL_SIMULATION_TRACE'
        return item

    def create(self,plan,lifetime=120):
        if type(lifetime) not in (int,float) or not 0<lifetime<=300:raise ValueError('Task lifetime bound')
        raw=canonical(plan)
        if len(raw.encode())>16384:raise ValueError('Plan bound')
        ident=str(uuid4())
        with self.transaction() as db:
            now=self._now(db)
            if self._stopped(db):raise PermissionError('Emergency stop engaged')
            if db.execute('SELECT count(*) FROM kf_tasks').fetchone()[0]>=1000:raise RuntimeError('Task capacity reached')
            db.execute("INSERT INTO kf_tasks(id,plan,plan_sha,created,deadline,status) VALUES(?,?,?,?,?,'PROPOSED')",(ident,raw,digest(plan),now,now+lifetime))
            self._event(db,ident,'PROPOSED',now)
        return self.public(ident)

    def enqueue(self,ident,ticket,validate):
        with self.transaction() as db:
            now=self._now(db);item=self._decode(db.execute('SELECT * FROM kf_tasks WHERE id=?',(ident,)).fetchone())
            if self._stopped(db) or item['status']!='PROPOSED' or now>=item['deadline']:raise PermissionError('Task is stopped, stale or already submitted')
            if db.execute("SELECT count(*) FROM kf_tasks WHERE status IN ('QUEUED','RUNNING','CANCEL_REQUESTED')").fetchone()[0]>=32:raise RuntimeError('Queue admission limit')
            nonce=validate(item,ticket,now)
            db.execute("INSERT INTO kf_nonces VALUES(?,?,'ADMITTED')",(nonce,ident))
            db.execute("UPDATE kf_tasks SET status='QUEUED',ticket=?,approval_expires=?,nonce=? WHERE id=?",(canonical(ticket),ticket['body']['expires_at'],nonce,ident))
            self._event(db,ident,'SIMULATION_AUTHORIZATION_CONSUMED',now)

    def claim(self,validate):
        with self.transaction() as db:
            if self._stopped(db):return None
            row=db.execute("SELECT * FROM kf_tasks WHERE status='QUEUED' ORDER BY created,id LIMIT 1").fetchone()
            if row is None:return None
            now=self._now(db);item=self._decode(row)
            try:
                nonce=validate(item,item['ticket'],now)
                if now>=min(item['deadline'],item['approval_expires']):raise PermissionError('Queued authorization expired')
                updated=db.execute("UPDATE kf_nonces SET state='STARTED' WHERE nonce=? AND task=? AND state='ADMITTED'",(nonce,item['id']))
                if updated.rowcount!=1:raise PermissionError('Execution admission replay')
            except (PermissionError,ValueError,TypeError):
                db.execute("UPDATE kf_tasks SET status='EXPIRED',error='Invalid or expired authorization' WHERE id=?",(item['id'],))
                self._event(db,item['id'],'ADMISSION_REFUSED',now);return None
            attempt=str(uuid4())
            db.execute("UPDATE kf_tasks SET status='RUNNING',attempt=? WHERE id=?",(attempt,item['id']))
            self._event(db,item['id'],'SIMULATION_STARTED',now)
            item.update(status='RUNNING',attempt=attempt);return item

    def append(self,item,text):
        with self.transaction() as db:
            now=self._now(db);row=db.execute('SELECT * FROM kf_tasks WHERE id=?',(item['id'],)).fetchone()
            if (row is None or row['attempt']!=item['attempt'] or row['status']!='RUNNING'
                    or row['plan_sha']!=item['plan_sha256'] or self._stopped(db)
                    or now>=min(row['deadline'],row['approval_expires'])):raise PermissionError('Job stopped or stale')
            output=row['output']+text
            if len(output.encode())>item['plan']['output_bytes']:raise ValueError('Output limit exceeded')
            db.execute('UPDATE kf_tasks SET output=? WHERE id=?',(output,item['id']))
            self._event(db,item['id'],'SIMULATION_OUTPUT',now,'bytes='+str(len(text.encode())))

    def finish(self,item,status,error=''):
        if status not in {'COMPLETED','FAILED','CANCELLED','EXPIRED'}:raise ValueError('Invalid completion')
        with self.transaction() as db:
            now=self._now(db);row=db.execute('SELECT * FROM kf_tasks WHERE id=?',(item['id'],)).fetchone()
            if row is None or row['attempt']!=item['attempt'] or row['status'] not in {'RUNNING','CANCEL_REQUESTED'}:return False
            if self._stopped(db) or row['status']=='CANCEL_REQUESTED':status='CANCELLED'
            elif now>=min(row['deadline'],row['approval_expires']):status='EXPIRED'
            db.execute('UPDATE kf_tasks SET status=?,error=? WHERE id=?',(status,error[:300],item['id']))
            self._event(db,item['id'],'SIMULATION_'+status,now);return True

    def cancel(self,ident):
        with self.transaction() as db:
            now=self._now(db);item=self._decode(db.execute('SELECT * FROM kf_tasks WHERE id=?',(ident,)).fetchone())
            if item['status'] in {'PROPOSED','QUEUED','RUNNING'}:
                state='CANCEL_REQUESTED' if item['status']=='RUNNING' else 'CANCELLED'
                db.execute('UPDATE kf_tasks SET status=? WHERE id=?',(state,ident));self._event(db,ident,state,now)

    def engage_stop(self):
        with self.transaction() as db:
            now=self._now(db);db.execute("UPDATE kf_meta SET value='1' WHERE key='stop'")
            db.execute("UPDATE kf_tasks SET status=CASE WHEN status='RUNNING' THEN 'CANCEL_REQUESTED' ELSE 'CANCELLED' END WHERE status IN ('PROPOSED','QUEUED','RUNNING')")
            self._event(db,None,'EMERGENCY_STOP_ENGAGED',now)

    def stopped(self):
        with self.transaction() as db:return self._stopped(db)

    def events(self,ident):
        with self.transaction() as db:return [dict(r) for r in db.execute('SELECT * FROM kf_events WHERE task=? ORDER BY seq LIMIT 200',(ident,))]
