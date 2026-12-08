import hashlib
import json
import time
from uuid import uuid4

TERMINAL = {'completed', 'cancelled', 'timed_out', 'failed'}

class IntelligenceStore:
    def __init__(self, store, clock=time.time):
        self.store, self.clock = store, clock

    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS intel_control (id INTEGER PRIMARY KEY CHECK(id=1), killed INTEGER NOT NULL);
                INSERT OR IGNORE INTO intel_control VALUES(1,0);
                CREATE TABLE IF NOT EXISTS intel_jobs (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, topic TEXT NOT NULL,
                    status TEXT NOT NULL, created_at REAL NOT NULL, started_at REAL,
                    deadline REAL, max_seconds REAL NOT NULL, max_experiments INTEGER NOT NULL,
                    experiments INTEGER NOT NULL DEFAULT 0, cancel_requested INTEGER NOT NULL DEFAULT 0,
                    targets TEXT NOT NULL, updated_at REAL NOT NULL, detail TEXT NOT NULL DEFAULT '',
                    recoveries INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS intel_experiments (
                    job_id TEXT NOT NULL REFERENCES intel_jobs(id), target TEXT NOT NULL,
                    result TEXT NOT NULL, created_at REAL NOT NULL, PRIMARY KEY(job_id,target));
                CREATE TABLE IF NOT EXISTS intel_claims (
                    source TEXT NOT NULL, cve TEXT NOT NULL, content TEXT NOT NULL,
                    citation TEXT NOT NULL, published_at TEXT, modified_at TEXT,
                    fetched_at REAL NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(source,cve));
                CREATE TABLE IF NOT EXISTS intel_memory (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('hypothesis','source_claim','verified_observation')),
                    cve TEXT NOT NULL, content TEXT NOT NULL, citations TEXT NOT NULL,
                    created_at REAL NOT NULL, provenance TEXT NOT NULL, job_id TEXT);
                CREATE TABLE IF NOT EXISTS intel_feeds (
                    source TEXT PRIMARY KEY, last_attempt REAL, last_success REAL,
                    next_due REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'never',
                    detail TEXT NOT NULL DEFAULT '', records INTEGER NOT NULL DEFAULT 0,
                    cursor TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE IF NOT EXISTS intel_limits (bucket TEXT PRIMARY KEY, next_allowed REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS intel_digests (day TEXT PRIMARY KEY, created_at REAL NOT NULL, content TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS intel_updates (component TEXT PRIMARY KEY, content TEXT NOT NULL, checked_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS intel_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, created_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS intel_memory_created ON intel_memory(created_at);
            ''')
            for source in ('nvd','cisa_kev','cve'):
                db.execute('INSERT OR IGNORE INTO intel_feeds(source) VALUES (?)',(source,))
            db.execute('CREATE TABLE IF NOT EXISTS intel_queue_control(id INTEGER PRIMARY KEY CHECK(id=1), paused INTEGER NOT NULL)')
            db.execute('INSERT OR IGNORE INTO intel_queue_control VALUES (1,0)')

    def killed(self):
        with self.store.connect() as db:
            return bool(db.execute('SELECT killed FROM intel_control WHERE id=1').fetchone()[0])

    def queue_paused(self, value=None):
        # Dedicated persistent control; no queue entries or approvals are altered.
        with self.store.connect() as db:
            if value is not None:
                if type(value) is not bool: raise ValueError('Boolean pause required')
                db.execute('UPDATE intel_queue_control SET paused=? WHERE id=1',(int(value),))
            return bool(db.execute('SELECT paused FROM intel_queue_control WHERE id=1').fetchone()[0])

    def kill(self, value):
        now=self.clock()
        with self.store.connect() as db:
            db.execute('UPDATE intel_control SET killed=? WHERE id=1',(int(value),))
            if value:
                db.execute("UPDATE intel_jobs SET status='cancelled',cancel_requested=1,updated_at=?,detail='Stopped by operator kill switch' WHERE status IN ('queued','running')",(now,))
            db.execute('INSERT INTO intel_audit(event,created_at) VALUES (?,?)',('kill_switch_on' if value else 'kill_switch_off',now))

    def enqueue(self, kind, topic='', max_seconds=7200, max_experiments=10):
        if not 0 < max_seconds <= 7200 or not 1 <= max_experiments <= 10:
            raise ValueError('Session limits cannot exceed 2 hours and 10 experiments')
        now=self.clock();ident=str(uuid4())
        with self.store.connect() as db:
            if db.execute('SELECT killed FROM intel_control WHERE id=1').fetchone()[0]:
                raise PermissionError('Research kill switch is active')
            if kind != 'review':
                existing=db.execute("SELECT * FROM intel_jobs WHERE kind=? AND status IN ('queued','running')",(kind,)).fetchone()
                if existing: return dict(existing)
            if db.execute("SELECT count(*) FROM intel_jobs WHERE status IN ('queued','running')").fetchone()[0] >= 100:
                raise ValueError('Research queue is full')
            targets=[r[0] for r in db.execute("SELECT cve FROM intel_claims WHERE instr(lower(content || ' ' || cve),lower(?))>0 GROUP BY cve ORDER BY max(fetched_at) DESC,cve LIMIT ?",(topic,max_experiments))] if kind=='review' else (['nvd','cisa_kev','cve'] if kind=='feed_sync' else ['updates'])
            db.execute('INSERT INTO intel_jobs(id,kind,topic,status,created_at,max_seconds,max_experiments,targets,updated_at) VALUES (?,?,?,?,?,?,?,?,?)',
                       (ident,kind,topic,'queued',now,max_seconds,max_experiments,json.dumps(targets),now))
        return self.job(ident)

    def job(self, ident):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM intel_jobs WHERE id=?',(ident,)).fetchone()
            return dict(row) if row else None

    def jobs(self):
        with self.store.connect() as db:
            return [dict(r) for r in db.execute('SELECT * FROM intel_jobs ORDER BY created_at DESC LIMIT 100')]

    def recover(self):
        now=self.clock()
        with self.store.connect() as db:
            db.execute("UPDATE intel_jobs SET status='cancelled',detail='Cancellation recovered',updated_at=? WHERE status IN ('running','queued') AND (cancel_requested=1 OR (SELECT killed FROM intel_control WHERE id=1)=1)",(now,))
            db.execute("UPDATE intel_jobs SET status='timed_out',detail='Session deadline passed during restart',updated_at=? WHERE status IN ('queued','running') AND deadline<=?",(now,now))
            db.execute("UPDATE intel_jobs SET status='queued',recoveries=recoveries+1,updated_at=?,detail='Recovered from restart; original deadline retained' WHERE status='running'",(now,))

    def claim(self, online=True):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT killed FROM intel_control WHERE id=1').fetchone()[0]: return None
            if db.execute('SELECT paused FROM intel_queue_control WHERE id=1').fetchone()[0]: return None
            row=db.execute("SELECT * FROM intel_jobs WHERE status='queued' AND (? OR kind='review') ORDER BY created_at LIMIT 1",(int(online),)).fetchone()
            if not row: return None
            now=self.clock()
            db.execute("UPDATE intel_jobs SET status='running',started_at=coalesce(started_at,?),deadline=coalesce(deadline,?+max_seconds),updated_at=? WHERE id=?",(now,now,now,row['id']))
            ident=row['id']
        return self.job(ident)

    def finish(self, ident, status, detail):
        with self.store.connect() as db:
            db.execute("UPDATE intel_jobs SET status=?,detail=?,updated_at=? WHERE id=? AND status NOT IN ('cancelled','timed_out','completed','failed')",(status,detail,self.clock(),ident))

    def cancel(self, ident):
        with self.store.connect() as db:
            db.execute("UPDATE intel_jobs SET cancel_requested=1,status='cancelled',detail='Cancelled by operator',updated_at=? WHERE id=? AND status IN ('queued','running')",(self.clock(),ident))

    def checkpoint(self, ident, target, result, memories=()):
        now=self.clock()
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM intel_jobs WHERE id=?',(ident,)).fetchone()
            if not row or row['status']!='running' or row['cancel_requested'] or self.killed() or now>=row['deadline']:
                raise PermissionError('Job is no longer authorized')
            if db.execute('SELECT 1 FROM intel_experiments WHERE job_id=? AND target=?',(ident,target)).fetchone(): return
            if row['experiments']>=row['max_experiments'] or row['experiments']>=10:
                raise ValueError('Experiment cap reached')
            db.execute('INSERT INTO intel_experiments VALUES (?,?,?,?)',(ident,target,result,now))
            db.execute('UPDATE intel_jobs SET experiments=experiments+1,updated_at=? WHERE id=?',(now,ident))
            for kind,cve,content,citations in memories:
                self._memory(db,kind,cve,content,citations,'local_evidence_review',ident)

    def _memory(self, db, kind, cve, content, citations, provenance, job_id=None):
        digest=hashlib.sha256(json.dumps([kind,cve,content,citations],sort_keys=True).encode()).hexdigest()
        db.execute('INSERT OR IGNORE INTO intel_memory VALUES (?,?,?,?,?,?,?,?)',
                   (digest,kind,cve,content,json.dumps(citations),self.clock(),provenance,job_id))

    def _record_retrieval(self, url, payload):
        from ..research_evidence import record_retrieval
        with self.store.connect() as db:
            record_retrieval(db,url,payload,self.clock())

    def ingest(self, source, records):
        now=self.clock();changed=0
        with self.store.connect() as db:
            if db.execute('SELECT killed FROM intel_control WHERE id=1').fetchone()[0]: raise PermissionError('Research stopped')
            for record in records:
                cve,content,citation,published,modified=record
                digest=hashlib.sha256(json.dumps(record).encode()).hexdigest()
                previous=db.execute('SELECT hash FROM intel_claims WHERE source=? AND cve=?',(source,cve)).fetchone()
                if previous and previous[0]==digest:
                    db.execute('UPDATE intel_claims SET fetched_at=? WHERE source=? AND cve=?',(now,source,cve));continue
                db.execute('INSERT INTO intel_claims VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(source,cve) DO UPDATE SET content=excluded.content,citation=excluded.citation,published_at=excluded.published_at,modified_at=excluded.modified_at,fetched_at=excluded.fetched_at,hash=excluded.hash',
                           (source,cve,content,citation,published,modified,now,digest))
                self._memory(db,'source_claim',cve,content,[citation],source)
                changed+=1
        return changed

    def claims(self, cve=None):
        with self.store.connect() as db:
            if cve: return [dict(r) for r in db.execute('SELECT * FROM intel_claims WHERE cve=? ORDER BY source',(cve,))]
            return [dict(r) for r in db.execute('SELECT * FROM intel_claims ORDER BY fetched_at DESC LIMIT 150')]

    def memory(self):
        with self.store.connect() as db:
            return [dict(r) for r in db.execute('SELECT * FROM intel_memory ORDER BY created_at DESC LIMIT 150')]

    def feed(self, source):
        with self.store.connect() as db:
            return dict(db.execute('SELECT * FROM intel_feeds WHERE source=?',(source,)).fetchone())

    def feed_result(self, source, status, detail, count=0, cursor=None, interval=21600):
        now=self.clock()
        with self.store.connect() as db:
            db.execute('UPDATE intel_feeds SET last_attempt=?,last_success=CASE WHEN ?=\'ok\' THEN ? ELSE last_success END,next_due=?,status=?,detail=?,records=?,cursor=coalesce(?,cursor) WHERE source=?',
                       (now,status,now,now+interval,status,detail,count,json.dumps(cursor) if cursor is not None else None,source))

    def reserve_request(self, bucket, spacing):
        now=self.clock()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT next_allowed FROM intel_limits WHERE bucket=?',(bucket,)).fetchone()
            delay=max(0,(row[0] if row else 0)-now)
            db.execute('INSERT INTO intel_limits VALUES (?,?) ON CONFLICT(bucket) DO UPDATE SET next_allowed=excluded.next_allowed',(bucket,now+delay+spacing))
        return delay

    def save_update(self, component, report):
        with self.store.connect() as db:
            db.execute('INSERT INTO intel_updates VALUES (?,?,?) ON CONFLICT(component) DO UPDATE SET content=excluded.content,checked_at=excluded.checked_at',(component,json.dumps(report),self.clock()))

    def updates(self):
        with self.store.connect() as db:
            return [{**json.loads(r['content']),'checked_at':r['checked_at']} for r in db.execute('SELECT * FROM intel_updates ORDER BY component')]
