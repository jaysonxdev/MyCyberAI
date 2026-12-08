import json
import time
from uuid import uuid4
from lab_runner.protocol import canonical,digest,validate_target,validate_scope,nmap_argv

class LabStore:
    def __init__(self,store,clock=time.time):self.store,self.clock=store,clock
    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS lab_targets(id TEXT PRIMARY KEY,payload TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS lab_runs(id TEXT PRIMARY KEY,target_id TEXT NOT NULL,status TEXT NOT NULL,
                actor TEXT NOT NULL,plan TEXT NOT NULL,plan_hash TEXT NOT NULL,created_at REAL NOT NULL,
                approval_expires REAL,started_at REAL,ended_at REAL,evidence_kind TEXT NOT NULL DEFAULT 'not_executed',
                exit_code INTEGER,summary TEXT,error TEXT,remote_stop TEXT NOT NULL DEFAULT 'not_requested');
              CREATE TABLE IF NOT EXISTS lab_events(id INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT,at REAL NOT NULL,
                event TEXT NOT NULL,payload TEXT NOT NULL,previous_hash TEXT NOT NULL,hash TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS lab_anchor(id INTEGER PRIMARY KEY CHECK(id=1),event_id INTEGER NOT NULL,hash TEXT NOT NULL);
              INSERT OR IGNORE INTO lab_anchor VALUES(1,0,'');
            ''')
            for row in db.execute("SELECT id FROM lab_runs WHERE status IN ('running','stopping')").fetchall():
                db.execute("UPDATE lab_runs SET status='interrupted',error='Application restarted; remote stop must be confirmed',remote_stop='unconfirmed',ended_at=? WHERE id=?",(self.clock(),row['id']))
                self._audit(db,'recovered_interrupted',{'remote_stop':'unconfirmed'},row['id'])
    def _audit(self,db,event,payload,run_id=None):
        anchor=db.execute('SELECT * FROM lab_anchor WHERE id=1').fetchone();at=self.clock()
        body={'run_id':run_id,'at':at,'event':event,'payload':payload,'previous_hash':anchor['hash']}
        fingerprint=digest(body)
        cursor=db.execute('INSERT INTO lab_events(run_id,at,event,payload,previous_hash,hash) VALUES (?,?,?,?,?,?)',
            (run_id,at,event,json.dumps(payload,sort_keys=True),anchor['hash'],fingerprint))
        db.execute('UPDATE lab_anchor SET event_id=?,hash=? WHERE id=1',(cursor.lastrowid,fingerprint))
    def audit(self,event,payload,run_id=None):
        with self.store.connect() as db:self._audit(db,event,payload,run_id)
    def integrity(self):
        previous='';last=0
        with self.store.connect() as db:
            for row in db.execute('SELECT * FROM lab_events ORDER BY id'):
                body={'run_id':row['run_id'],'at':row['at'],'event':row['event'],'payload':json.loads(row['payload']),'previous_hash':previous}
                if row['previous_hash']!=previous or digest(body)!=row['hash']:return {'ok':False,'event_id':row['id']}
                previous=row['hash'];last=row['id']
            anchor=db.execute('SELECT * FROM lab_anchor WHERE id=1').fetchone()
            return {'ok':last==anchor['event_id'] and previous==anchor['hash'],'event_id':last,'head':previous}
    def register(self,value):
        now=self.clock();value={**value,'status':'pending','revision':str(uuid4())}
        validate_target(value,now,False)
        if value['expires_at']>now+86400:raise ValueError('Target authorization cannot exceed 24 hours')
        with self.store.connect() as db:
            if db.execute('SELECT 1 FROM lab_targets WHERE id=?',(value['id'],)).fetchone():raise ValueError('Target ID already exists; revoke it and register a new identifier')
            db.execute('INSERT INTO lab_targets VALUES (?,?)',(value['id'],json.dumps(value)))
            self._audit(db,'target_registered',value)
        return value
    def targets(self):
        with self.store.connect() as db:return [json.loads(r[0]) for r in db.execute('SELECT payload FROM lab_targets ORDER BY id')]
    def target(self,ident):
        with self.store.connect() as db:
            row=db.execute('SELECT payload FROM lab_targets WHERE id=?',(ident,)).fetchone()
            if not row:raise ValueError('Unknown target')
            return json.loads(row[0])
    def authorize_target(self,ident):
        target=self.target(ident);validate_target(target,self.clock(),False)
        if target['status']=='revoked':raise ValueError('Revoked target identifiers cannot be reactivated')
        target['status']='approved'
        with self.store.connect() as db:
            db.execute('UPDATE lab_targets SET payload=? WHERE id=?',(json.dumps(target),ident))
            self._audit(db,'target_authorized',target)
        return target
    def revoke(self,ident):
        target=self.target(ident);target['status']='revoked';target['revision']=str(uuid4())
        with self.store.connect() as db:
            db.execute('UPDATE lab_targets SET payload=? WHERE id=?',(json.dumps(target),ident))
            db.execute("UPDATE lab_runs SET status='cancelled',error='Target revoked',ended_at=? WHERE target_id=? AND status IN ('proposed','approved')",(self.clock(),ident))
            self._audit(db,'target_revoked',{'target_id':ident})
        return target
    def propose(self,target_id,experiment,actor):
        target=self.target(target_id);validate_scope(target,experiment,self.clock())
        ident=str(uuid4());plan={'run_id':ident,'target':target,'experiment':experiment,'argv':nmap_argv(target,experiment)}
        with self.store.connect() as db:
            db.execute('INSERT INTO lab_runs(id,target_id,status,actor,plan,plan_hash,created_at) VALUES (?,?,?,?,?,?,?)',
                (ident,target_id,'proposed',actor,json.dumps(plan),digest(plan),self.clock()))
            self._audit(db,'experiment_proposed',{'plan_hash':digest(plan),'plan':plan,'actor':actor},ident)
        return self.run(ident)
    def run(self,ident):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM lab_runs WHERE id=?',(ident,)).fetchone()
            if not row:raise ValueError('Unknown experiment')
            result=dict(row);result['plan']=json.loads(result['plan']);result['summary']=json.loads(result['summary']) if result['summary'] else None
            return result
    def runs(self):
        with self.store.connect() as db:ids=[r[0] for r in db.execute('SELECT id FROM lab_runs ORDER BY created_at DESC LIMIT 50')]
        return [self.run(ident) for ident in ids]
    def approve(self,ident,plan_hash):
        row=self.run(ident);self.revalidate(row)
        if row['status']!='proposed' or row['plan_hash']!=plan_hash:raise ValueError('Only the exact displayed proposal may be approved')
        expiry=min(self.clock()+900,row['plan']['target']['expires_at'])
        with self.store.connect() as db:
            changed=db.execute("UPDATE lab_runs SET status='approved',approval_expires=? WHERE id=? AND status='proposed' AND plan_hash=?",(expiry,ident,plan_hash)).rowcount
            if changed!=1:raise ValueError('Proposal state changed')
            self._audit(db,'experiment_approved',{'plan_hash':plan_hash,'expires_at':expiry},ident)
        return self.run(ident)
    def revalidate(self,row):
        target=self.target(row['target_id']);validate_scope(target,row['plan']['experiment'],self.clock())
        if digest(target)!=digest(row['plan']['target']) or digest(row['plan'])!=row['plan_hash']:raise ValueError('Scope or plan changed; new approval required')
    def claim(self,ident,evidence_kind):
        row=self.run(ident);self.revalidate(row)
        if row['status']!='approved' or not row['approval_expires'] or row['approval_expires']<=self.clock():raise ValueError('Fresh explicit operator approval required')
        with self.store.connect() as db:
            changed=db.execute("UPDATE lab_runs SET status='running',started_at=?,evidence_kind=? WHERE id=? AND status='approved' AND approval_expires>?",(self.clock(),'awaiting_runner_evidence',ident,self.clock())).rowcount
            if changed!=1:raise ValueError('Approval already consumed or expired')
            self._audit(db,'execution_started',{'argv':row['plan']['argv'],'evidence_kind':evidence_kind},ident)
        return self.run(ident)
    def record_started(self,ident,evidence_kind,event):
        with self.store.connect() as db:
            db.execute('UPDATE lab_runs SET evidence_kind=? WHERE id=?',(evidence_kind,ident))
            self._audit(db,'runner_started',event,ident)
    def event(self,ident,kind,payload):self.audit(kind,payload,ident)
    def events(self,ident,after=0):
        with self.store.connect() as db:return [{**dict(r),'payload':json.loads(r['payload'])} for r in db.execute('SELECT * FROM lab_events WHERE run_id=? AND id>? ORDER BY id LIMIT 200',(ident,after))]
    def finish(self,ident,status,exit_code=None,summary=None,error=None,remote_stop='not_requested'):
        with self.store.connect() as db:
            db.execute('UPDATE lab_runs SET status=?,exit_code=?,summary=?,error=?,remote_stop=?,ended_at=? WHERE id=?',
                (status,exit_code,json.dumps(summary) if summary is not None else None,error,remote_stop,self.clock(),ident))
            self._audit(db,'execution_finished',{'status':status,'exit_code':exit_code,'summary':summary,'error':error,'remote_stop':remote_stop},ident)
