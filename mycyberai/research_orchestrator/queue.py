"""Offline SQLite queue. Leased workers, conditional commits and locally checked audit integrity."""
import os, sqlite3, json, datetime, uuid, hashlib
from contextlib import contextmanager
from contextvars import ContextVar
from .models import ResearchJob, JobStatus, ResearchPlan, ResearchReport, AuditEvent, HumanReviewStatus
from .provenance import compute_report_hash
DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'data', 'research_jobs.db')
MAX_QUEUE_JOBS = 1000
MAX_AUDIT_EVENTS = 50000
MAX_JOB_EVENTS = 200
_ACTIVE = ContextVar('research_queue_connection', default=None)

def now():
    return datetime.datetime.now(datetime.timezone.utc)

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()

def expired(value):
    try:
        return bool(value) and datetime.datetime.fromisoformat(value) <= now()
    except (ValueError, TypeError):
        return True

class ResearchJobQueue:

    def __init__(self, db_path=DEFAULT_DB_PATH):
        self.db_path = os.path.abspath(db_path)
        self.owner_id = None
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()
        self._recover_stranded_jobs()

    @contextmanager
    def _conn(self):
        active = _ACTIVE.get()
        if active:
            if active[0] != self.db_path:
                raise ValueError('Cross-database nested queue transaction')
            yield active[1]
            return
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        token = _ACTIVE.set((self.db_path, conn))
        try:
            conn.execute('BEGIN IMMEDIATE')
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            _ACTIVE.reset(token)
            conn.close()

    def _init_db(self):
        with self._conn() as c:
            c.execute('CREATE TABLE IF NOT EXISTS jobs(job_id TEXT PRIMARY KEY,research_question TEXT NOT NULL,question_hash TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,started_at TEXT,completed_at TEXT,expires_at TEXT,retry_count INTEGER DEFAULT 0,max_retries INTEGER DEFAULT 2,error_message TEXT,plan_json TEXT,report_json TEXT,cancel_requested INTEGER DEFAULT 0)')
            c.execute('CREATE TABLE IF NOT EXISTS audit_log(event_id TEXT PRIMARY KEY,job_id TEXT,actor TEXT NOT NULL,action TEXT NOT NULL,details_json TEXT,timestamp TEXT NOT NULL)')
            for table, columns in {'jobs': {'owner_id': 'TEXT', 'execution_token': 'TEXT', 'lease_until': 'TEXT', 'deadline_at': 'TEXT', 'attempt_count': 'INTEGER DEFAULT 0', 'evidence_json': 'TEXT', 'revision': 'INTEGER DEFAULT 0'}, 'audit_log': {'previous_hash': 'TEXT', 'event_hash': 'TEXT'}}.items():
                existing = {r[1].lower() for r in c.execute('PRAGMA table_info(' + table + ')')}
                for name, kind in columns.items():
                    if name not in existing:
                        c.execute('ALTER TABLE ' + table + ' ADD COLUMN ' + name + ' ' + kind)
            c.execute('CREATE TABLE IF NOT EXISTS research_integrity(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_question_hash ON jobs(question_hash)')
            if not c.execute("SELECT 1 FROM research_integrity WHERE key='head'").fetchone():
                rows = list(c.execute('SELECT * FROM audit_log ORDER BY rowid'))
                if any((r['event_hash'] for r in rows)):
                    raise ValueError('Missing existing audit anchor')
                anchor = digest([self._event_body(r) for r in rows])
                c.execute("INSERT INTO research_integrity VALUES('legacy',?)", (anchor,))
                c.execute("INSERT INTO research_integrity VALUES('head',?)", (anchor,))
            self._verify(c)

    def bind_owner(self):
        self.owner_id = uuid.uuid4().hex

    def _event_body(self, r):
        return {k: r[k] for k in ['event_id', 'job_id', 'actor', 'action', 'details_json', 'timestamp']}

    def _verify(self, c):
        rows = list(c.execute('SELECT * FROM audit_log ORDER BY rowid'))
        legacy = [self._event_body(r) for r in rows if not r['event_hash']]
        anchor = c.execute("SELECT value FROM research_integrity WHERE key='legacy'").fetchone()[0]
        if digest(legacy) != anchor:
            raise ValueError('Legacy audit snapshot changed; origin was never externally authenticated')
        head = anchor
        for r in rows:
            if not r['event_hash']:
                continue
            if r['previous_hash'] != head or r['event_hash'] != digest([head, self._event_body(r)]):
                raise ValueError('Research audit integrity mismatch')
            head = r['event_hash']
        if head != c.execute("SELECT value FROM research_integrity WHERE key='head'").fetchone()[0]:
            raise ValueError('Research audit head mismatch')
        return head

    def _record_audit_raw(self, c, job_id, actor, action, details):
        if c.execute('SELECT COUNT(*) FROM audit_log').fetchone()[0] >= MAX_AUDIT_EVENTS:
            raise ValueError('Local audit storage quota reached')
        if job_id and c.execute('SELECT COUNT(*) FROM audit_log WHERE job_id=?', (job_id,)).fetchone()[0] >= MAX_JOB_EVENTS:
            raise ValueError('Per-job event quota reached')
        head = self._verify(c)
        body = dict(event_id='audit-' + uuid.uuid4().hex, job_id=job_id, actor=actor, action=action, details_json=json.dumps(details, sort_keys=True), timestamp=now().isoformat())
        hashed = digest([head, body])
        c.execute('INSERT INTO audit_log(event_id,job_id,actor,action,details_json,timestamp,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?)', tuple(body.values()) + (head, hashed))
        c.execute("UPDATE research_integrity SET value=? WHERE key='head'", (hashed,))

    def record_audit(self, job_id, actor, action, details):
        with self._conn() as c:
            self._record_audit_raw(c, job_id, actor, action, details)

    def _recover_stranded_jobs(self):
        with self._conn() as c:
            for row in list(c.execute("SELECT * FROM jobs WHERE status='RUNNING'")):
                if not all(row[k] for k in ('execution_token','owner_id','lease_until','deadline_at','expires_at')) or expired(row['lease_until']) or expired(row['deadline_at']) or expired(row['expires_at']):
                    c.execute("UPDATE jobs SET status='FAILED',execution_token=NULL,owner_id=NULL,error_message='Interrupted by system restart or expired execution lease; manual review/resume required.',revision=revision+1 WHERE job_id=? AND status='RUNNING'", (row['job_id'],))
                    self._record_audit_raw(c, row['job_id'], 'system', 'restart_recovery', {'previous_status': 'RUNNING', 'new_status': 'FAILED', 'automatic_resume': False})

    def submit_job(self, research_question, max_retries=2):
        question = research_question.strip()
        if not 3 <= len(question) <= 2000 or not 0 <= max_retries <= 2:
            raise ValueError('Invalid question/retry budget')
        current = now()
        qhash = digest(' '.join(question.lower().split()))
        # Prepare outside the writer lock; only the transaction decides deduplication.
        candidate = ResearchJob(research_question=question, created_at=current.isoformat(), expires_at=(current + datetime.timedelta(hours=24)).isoformat(), max_retries=max_retries)
        with self._conn() as c:
            existing = c.execute("SELECT job_id FROM jobs WHERE question_hash=? AND created_at>=? AND status NOT IN ('FAILED','CANCELLED','EXPIRED') ORDER BY created_at DESC LIMIT 1", (qhash, (current - datetime.timedelta(hours=1)).isoformat())).fetchone()
            if existing:
                self._record_audit_raw(c, existing[0], 'queue', 'duplicate_suppressed', {'question': question})
                return (self.get_job(existing[0]), False)
            if c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0] >= MAX_QUEUE_JOBS:
                raise ValueError('Local queue storage quota reached; archive reviewed work explicitly')
            c.execute('INSERT INTO jobs(job_id,research_question,question_hash,status,created_at,expires_at,max_retries) VALUES(?,?,?,?,?,?,?)', (candidate.job_id, question, qhash, 'QUEUED', candidate.created_at, candidate.expires_at, max_retries))
            self._record_audit_raw(c, candidate.job_id, 'user', 'job_submitted', {'question': question})
            return (candidate, True)

    def _row(self, c, job_id):
        row = c.execute('SELECT * FROM jobs WHERE job_id=?', (job_id,)).fetchone()
        if not row:
            raise ValueError('Unknown research job')
        return row

    def get_job(self, job_id):
        with self._conn() as c:
            self._verify(c)
            self._recover_stranded_jobs()
            r = c.execute('SELECT * FROM jobs WHERE job_id=?', (job_id,)).fetchone()
            if not r:
                return None
            data = {k: r[k] for k in ['job_id', 'research_question', 'status', 'created_at', 'started_at', 'completed_at', 'expires_at', 'retry_count', 'max_retries', 'error_message']}
            data['cancel_requested'] = bool(r['cancel_requested'])
            try:
                data['plan'] = ResearchPlan.model_validate_json(r['plan_json']) if r['plan_json'] else None
                data['report'] = ResearchReport.model_validate_json(r['report_json']) if r['report_json'] else None
            except ValueError:
                message = 'Malformed stored research data; original record retained for review'
                if r['error_message'] != message:
                    c.execute('UPDATE jobs SET status=?,execution_token=NULL,owner_id=NULL,error_message=?,revision=revision+1 WHERE job_id=?', ('CANCELLED' if r['cancel_requested'] else 'FAILED', message, job_id))
                    self._record_audit_raw(c, job_id, 'system', 'malformed_record_quarantined', {})
                data.update(status='CANCELLED' if r['cancel_requested'] else 'FAILED', plan=None, report=None, error_message=message)
            if data['report'] and data['report'].report_hash != compute_report_hash(data['report']):
                data['report'] = data['report'].model_copy(update={'review_status': HumanReviewStatus.CHANGES_REQUESTED, 'review_notes': 'Legacy or modified report content is unsealed; original database record retained for review', 'executive_summary': '[UNSEALED LEGACY DATA ? NOT VERIFIED] ' + data['report'].executive_summary})
            report = data['report']
            if report and report.review_status in (HumanReviewStatus.APPROVED, HumanReviewStatus.REJECTED):
                event = c.execute("SELECT * FROM audit_log WHERE job_id=? AND action='report_reviewed' ORDER BY rowid DESC LIMIT 1", (job_id,)).fetchone()
                details = json.loads(event['details_json']) if event else {}
                expected = {'decision': report.review_status.value, 'report_hash': report.report_hash, 'review_version': report.review_version, 'reviewed_at': report.reviewed_at, 'review_notes_hash': digest(report.review_notes), 'job_revision': r['revision']}
                valid = (event and event['event_hash'] and event['actor'] == report.reviewer_id
                         and isinstance(report.reviewer_id, str) and report.reviewer_id.strip()
                         and report.reviewed_at and r['status'] == 'COMPLETED'
                         and not r['cancel_requested'] and r['expires_at'] and not expired(r['expires_at'])
                         and all(details.get(k) == v for k, v in expected.items()))
                if not valid:
                    # Keep forensic bytes intact; never expose an unbound legacy/stale approval.
                    version = max(report.review_version, details.get('review_version', 0)) + 1
                    data['report'] = report.model_copy(update={'review_status': HumanReviewStatus.CHANGES_REQUESTED, 'review_version': version, 'review_notes': 'Review metadata or lifecycle does not match the local audit journal; original database record retained for review'})
            data['audit_events'] = [self._event(row) for row in c.execute('SELECT * FROM audit_log WHERE job_id=? ORDER BY rowid', (job_id,))]
            return ResearchJob(**data)

    def _event(self, r):
        return AuditEvent(event_id=r['event_id'], job_id=r['job_id'], actor=r['actor'], action=r['action'], details={**json.loads(r['details_json'] or '{}'), 'integrity_scope': 'LOCAL_CHAIN_ONLY' if r['event_hash'] else 'LEGACY_UNVERIFIED'}, timestamp=r['timestamp'])

    def list_jobs(self, status=None, limit=50):
        if not 1 <= limit <= 100:
            raise ValueError('List limit must be 1..100')
        with self._conn() as c:
            rows = c.execute('SELECT job_id FROM jobs' + (' WHERE status=?' if status else '') + ' ORDER BY created_at DESC LIMIT ?', (status.value, limit) if status else (limit,)).fetchall()
            return [self.get_job(r[0]) for r in rows]

    def update_job_status(self, job_id, status, error_message=None, expected_token=None):
        with self._conn() as c:
            row = self._row(c, job_id)
            if row['status'] == 'CANCELLED' and status != JobStatus.CANCELLED:
                return
            if status == JobStatus.COMPLETED:
                raise ValueError('Completion requires a conditional report commit')
            if status in (JobStatus.FAILED, JobStatus.EXPIRED) and (row['status'] != 'RUNNING' or row['execution_token'] != expected_token or (not expected_token)):
                raise ValueError('Stale execution transition')
            if status == JobStatus.RUNNING:
                if row['status'] != 'QUEUED':
                    raise ValueError('Only queued diagnostic work may be marked running')
                token = uuid.uuid4().hex if self.owner_id else None
                lease = (now() + datetime.timedelta(seconds=30)).isoformat() if token else None
                c.execute('UPDATE jobs SET status=?,started_at=?,execution_token=?,owner_id=?,lease_until=?,deadline_at=?,revision=revision+1 WHERE job_id=?', (status.value, now().isoformat(), token, self.owner_id, lease, (now()+datetime.timedelta(seconds=60)).isoformat(), job_id))
            else:
                if row['status'] == 'COMPLETED' and status == JobStatus.PAUSED:
                    raise ValueError('Completed job cannot be paused')
                c.execute('UPDATE jobs SET status=?,error_message=?,execution_token=NULL,owner_id=NULL,revision=revision+1 WHERE job_id=?', (status.value, error_message, job_id))
            self._record_audit_raw(c, job_id, 'orchestrator', 'status_changed', {'new_status': status.value, 'error': error_message})

    def request_cancel(self, job_id):
        with self._conn() as c:
            row = self._row(c, job_id)
            if row['report_json']:
                try:
                    old = ResearchReport.model_validate_json(row['report_json'])
                    old.review_version += 1
                    old.review_status = HumanReviewStatus.CHANGES_REQUESTED
                    old.review_notes = 'Job cancelled; no current local approval'
                    c.execute('UPDATE jobs SET report_json=? WHERE job_id=?', (old.model_dump_json(), job_id))
                except ValueError:
                    pass
            c.execute("UPDATE jobs SET cancel_requested=1,status='CANCELLED',execution_token=NULL,owner_id=NULL,revision=revision+1 WHERE job_id=?", (job_id,))
            self._record_audit_raw(c, job_id, 'user', 'cancel_requested', {})

    def check_cancel_requested(self, job_id):
        with self._conn() as c:
            return bool(self._row(c, job_id)['cancel_requested'])

    def claim(self, job_id):
        with self._conn() as c:
            self._recover_stranded_jobs()
            row = self._row(c, job_id)
            if row['cancel_requested'] or row['status'] in ('CANCELLED', 'COMPLETED', 'EXPIRED', 'RUNNING'):
                return None
            if not row['expires_at'] or expired(row['expires_at']):
                c.execute("UPDATE jobs SET status='EXPIRED',error_message='Job expired',revision=revision+1 WHERE job_id=?", (job_id,))
                self._record_audit_raw(c, job_id, 'orchestrator', 'status_changed', {'new_status': 'EXPIRED'})
                return None
            if row['attempt_count'] >= row['max_retries'] + 1:
                return None
            token = uuid.uuid4().hex
            current = now()
            c.execute("UPDATE jobs SET status='RUNNING',started_at=?,owner_id=?,execution_token=?,lease_until=?,deadline_at=?,attempt_count=attempt_count+1,retry_count=?,revision=revision+1 WHERE job_id=?", (current.isoformat(), self.owner_id, token, (current + datetime.timedelta(seconds=30)).isoformat(), (current + datetime.timedelta(seconds=60)).isoformat(), row['attempt_count'], job_id))
            self._record_audit_raw(c, job_id, 'orchestrator', 'status_changed', {'new_status': 'RUNNING', 'attempt': row['attempt_count'] + 1})
            return token

    def guard(self, job_id, token):
        with self._conn() as c:
            r = self._row(c, job_id)
            if not token or r['execution_token'] != token or r['status'] != 'RUNNING' or r['cancel_requested']:
                return False
            if not all(r[k] for k in ('owner_id','lease_until','deadline_at','expires_at')) or expired(r['lease_until']) or expired(r['deadline_at']) or expired(r['expires_at']):
                self.update_job_status(job_id, JobStatus.EXPIRED, 'Execution deadline/lease expired', expected_token=token)
                return False
            c.execute('UPDATE jobs SET lease_until=? WHERE job_id=?', ((now() + datetime.timedelta(seconds=30)).isoformat(), job_id))
            return True

    def save_plan(self, job_id, plan, token=None):
        with self._conn() as c:
            if token and (not self.guard(job_id, token)):
                return False
            row = self._row(c, job_id)
            if not 1 <= plan.max_sources <= 10 or not 0 <= plan.timeout_seconds <= 60:
                raise ValueError('Invalid plan budget')
            deadline = (now() + datetime.timedelta(seconds=plan.timeout_seconds)).isoformat()
            deadline = min(deadline, row['deadline_at'] or deadline)
            c.execute('UPDATE jobs SET plan_json=?,deadline_at=? WHERE job_id=?', (plan.model_dump_json(), deadline, job_id))
            self._record_audit_raw(c, job_id, 'planner', 'plan_saved', {'plan_id': plan.plan_id})
            return True

    def save_evidence(self, job_id, evidence, token):
        with self._conn() as c:
            if not self.guard(job_id, token):
                return False
            c.execute('UPDATE jobs SET evidence_json=? WHERE job_id=?', (json.dumps({k: v.model_dump() for k, v in evidence.items()}), job_id))
            return True

    def save_report(self, job_id, report, token=None):
        with self._conn() as c:
            row = self._row(c, job_id)
            if token is None and row['status'] not in ('QUEUED', 'COMPLETED'):
                raise ValueError('Draft editing cannot bypass active or terminal execution state')
            if report.job_id != job_id:
                raise ValueError('Report belongs to another job')
            if token and (not self.guard(job_id, token)):
                return False
            if token:
                from .agents import IndependentValidatorAgent
                from .models import EvidenceRecord
                sealed = json.loads(row['evidence_json'] or '{}')
                IndependentValidatorAgent().validate(report.model_copy(deep=True), {k: EvidenceRecord.model_validate(v) for k, v in sealed.items()})
            previous_version = ResearchReport.model_validate_json(row['report_json']).review_version if row['report_json'] else -1
            report = report.model_copy(deep=True)
            report.review_version = previous_version + 1
            report.review_status = HumanReviewStatus.PENDING_REVIEW
            report.reviewer_id = None
            report.review_notes = None
            report.reviewed_at = None
            report.report_hash = compute_report_hash(report)
            c.execute('UPDATE jobs SET report_json=?,revision=revision+1 WHERE job_id=?', (report.model_dump_json(), job_id))
            self._record_audit_raw(c, job_id, 'drafter', 'report_saved', {'report_hash': report.report_hash, 'review_status': 'PENDING_REVIEW'})
            if token:
                c.execute("UPDATE jobs SET status='COMPLETED',completed_at=?,execution_token=NULL,owner_id=NULL WHERE job_id=?", (now().isoformat(), job_id))
                self._record_audit_raw(c, job_id, 'orchestrator', 'status_changed', {'new_status': 'COMPLETED'})
            return True

    def fail(self, job_id, token, error):
        with self._conn() as c:
            if self.guard(job_id, token):
                self.update_job_status(job_id, JobStatus.FAILED, str(error)[:2000], expected_token=token)

    def update_report_review(self, job_id, status, reviewer_id, notes, expected_hash=None, expected_review_version=None):
        from .agents import IndependentValidatorAgent
        from .models import EvidenceRecord
        if (not isinstance(reviewer_id, str) or not reviewer_id.strip() or len(reviewer_id) > 128
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in reviewer_id)):
            raise ValueError('Explicit reviewer label required; labels are not authentication')
        if status not in (HumanReviewStatus.APPROVED, HumanReviewStatus.REJECTED):
            raise ValueError('Explicit approval or rejection decision required')
        with self._conn() as c:
            row = self._row(c, job_id)
            job = self.get_job(job_id)
            r = job.report
            if not row['expires_at'] or expired(row['expires_at']) or not r or job.status != JobStatus.COMPLETED:
                raise ValueError('Completed, nonempty validated report required')
            if expected_review_version is not None and expected_review_version != r.review_version:
                raise ValueError('Stale or replayed review version')
            current = compute_report_hash(r)
            if r.report_hash != current or (expected_hash is not None and expected_hash != current):
                raise ValueError('Stale or mismatched report digest')
            if status == HumanReviewStatus.APPROVED:
                if not r.findings or not r.source_references:
                    raise ValueError('Nonempty evidence required for approval')
                stored = json.loads(row['evidence_json'] or '{}')
                evidence = {k: EvidenceRecord.model_validate(v) for k, v in stored.items()}
                IndependentValidatorAgent().validate(r.model_copy(deep=True), evidence)
            r.review_version += 1
            r.review_status = status
            r.reviewer_id = reviewer_id.strip()
            r.review_notes = notes
            r.reviewed_at = now().isoformat()
            c.execute('UPDATE jobs SET report_json=?,revision=revision+1 WHERE job_id=?', (r.model_dump_json(), job_id))
            self._record_audit_raw(c, job_id, reviewer_id.strip(), 'report_reviewed', {'decision': status.value, 'report_hash': current, 'scope': 'LOCAL_OFFLINE_REVIEW_ONLY', 'review_version': r.review_version, 'reviewed_at': r.reviewed_at, 'review_notes_hash': digest(r.review_notes), 'job_revision': row['revision'] + 1})

    def get_audit_trail(self, limit=100):
        if not 1 <= limit <= 100:
            raise ValueError('Audit limit must be 1..100')
        with self._conn() as c:
            self._verify(c)
            return [self._event(r) for r in c.execute('SELECT * FROM audit_log ORDER BY rowid DESC LIMIT ?', (limit,))]
