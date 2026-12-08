"""Offline model governance. Local labels are not human authentication or model activation."""
import datetime, hashlib, json, os, sqlite3
from contextlib import contextmanager
from .models import ModelRegistryRecord, ApprovalStatus, EvaluationReport, BenchmarkCategory

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "model_registry.db")

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()

def identity(record):
    return digest({k:getattr(record,k) for k in ("model_id","base_model","version","artifact_sha256","source_metadata","dataset_lineage","training_config")})

def evaluation_digest(report):
    return digest(report.model_dump(exclude={"evidence_digest","attestation"}))

def now():
    return datetime.datetime.now(datetime.timezone.utc)

def reviewer_label(reviewer, notes):
    if not isinstance(reviewer,str) or not reviewer.strip() or len(reviewer)>128 or any(not c.isprintable() for c in reviewer):
        raise ValueError("Explicit valid local reviewer label required; labels do not authenticate a human")
    if not isinstance(notes,str) or not notes.strip() or len(notes)>2000:
        raise ValueError("Explicit review notes required")
    return reviewer.strip()

class ModelRegistry:
    def __init__(self, db_path=DEFAULT_DB_PATH, evaluation_verifier=None):
        self.db_path=os.path.abspath(db_path)
        # The verifier is trusted application configuration, never a request field or source label.
        self.evaluation_verifier=evaluation_verifier
        os.makedirs(os.path.dirname(self.db_path),exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self):
        c=sqlite3.connect(self.db_path,timeout=10);c.row_factory=sqlite3.Row
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.commit()
        except BaseException:
            c.rollback();raise
        finally:c.close()

    def _init_db(self):
        with self._conn() as c:
            c.execute("CREATE TABLE IF NOT EXISTS models(model_id TEXT PRIMARY KEY,base_model TEXT NOT NULL,version TEXT NOT NULL,source_metadata_json TEXT,dataset_lineage_json TEXT,training_config_json TEXT,eval_results_json TEXT,approval_status TEXT NOT NULL,rollback_reference TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,reviewed_by TEXT,review_notes TEXT)")
            existing={r[1] for r in c.execute("PRAGMA table_info(models)")}
            for name,kind in {'artifact_sha256':'TEXT','revision':'INTEGER NOT NULL DEFAULT 0','evaluation_digest':'TEXT','reviewed_at':'TEXT','approval_binding':'TEXT'}.items():
                if name not in existing:c.execute('ALTER TABLE models ADD COLUMN '+name+' '+kind)
            c.execute('CREATE TABLE IF NOT EXISTS model_audit(seq INTEGER PRIMARY KEY,model_id TEXT,action TEXT,payload TEXT,previous_hash TEXT,event_hash TEXT)')
            c.execute('CREATE TABLE IF NOT EXISTS model_integrity(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
            if not c.execute("SELECT 1 FROM model_integrity WHERE key='head'").fetchone():
                if c.execute('SELECT 1 FROM model_audit').fetchone():raise ValueError('Missing audit anchor')
                c.execute("INSERT INTO model_integrity VALUES('head','GENESIS')")
                legacy=[dict(r) for r in c.execute('SELECT * FROM models ORDER BY model_id')]
                self._audit(c,None,'legacy_snapshot',{'scope':'UNVERIFIED_EXISTING_METADATA','digest':digest(legacy)})
            self._verify(c)

    def _verify(self,c):
        head='GENESIS'
        for r in c.execute('SELECT * FROM model_audit ORDER BY seq'):
            if r['previous_hash']!=head or r['event_hash']!=digest([head,r['model_id'],r['action'],r['payload']]):raise ValueError('Model audit integrity mismatch')
            head=r['event_hash']
        if c.execute("SELECT value FROM model_integrity WHERE key='head'").fetchone()[0]!=head:raise ValueError('Model audit head mismatch')
        return head

    def _audit(self,c,model_id,action,payload):
        head=self._verify(c);body=canonical(payload);hashed=digest([head,model_id,action,body])
        c.execute('INSERT INTO model_audit(model_id,action,payload,previous_hash,event_hash) VALUES(?,?,?,?,?)',(model_id,action,body,head,hashed))
        c.execute("UPDATE model_integrity SET value=? WHERE key='head'",(hashed,))

    def _row(self,c,model_id):
        r=c.execute('SELECT * FROM models WHERE model_id=?',(model_id,)).fetchone()
        if r is None:raise ValueError('Unknown model')
        return r

    def _record(self,r):
        data={k:r[k] for k in ['model_id','base_model','version','approval_status','rollback_reference','created_at','updated_at','reviewed_by','review_notes','artifact_sha256','revision','evaluation_digest','reviewed_at']}
        for key in ['source_metadata','dataset_lineage','training_config','eval_results']:data[key]=json.loads(r[key+'_json'] or '{}')
        return ModelRegistryRecord(**data)

    def _bound_report(self,record,experimental=False):
        report=EvaluationReport.model_validate(record.eval_results)
        if (not record.artifact_sha256 or report.model_id!=record.model_id or report.model_version!=record.version
            or report.artifact_sha256!=record.artifact_sha256 or report.identity_digest!=identity(record)
            or report.evidence_digest!=evaluation_digest(report) or report.evidence_digest!=record.evaluation_digest):
            raise ValueError('Evaluation identity, artifact, version or digest mismatch')
        evaluated=datetime.datetime.fromisoformat(report.evaluated_at)
        if evaluated.tzinfo is None or not -300 <= (now()-evaluated).total_seconds() <= 86400:raise ValueError('Expired or invalid evaluation time')
        if not report.sample_results or set(report.category_scores)!={v.value for v in BenchmarkCategory}:raise ValueError('Incomplete evaluation')
        if not all(0<=x.score<=1 for x in report.sample_results):raise ValueError('Invalid sample scores')
        scores=report.sample_results
        if report.overall_score!=round(sum(s.score for s in scores)/len(scores),3) or report.overall_pass_rate!=round(sum(s.passed for s in scores)/len(scores),3):raise ValueError('Aggregate score mismatch')
        ids=[s.sample_id for s in scores]
        if len(ids)!=len(set(ids)):raise ValueError('Duplicate evaluation samples')
        for category in BenchmarkCategory:
            samples=[s for s in scores if s.category==category];stats=report.category_scores[category.value]
            if not samples or stats.category!=category or stats.total_samples!=len(samples) or stats.passed_samples!=sum(s.passed for s in samples) or stats.average_score!=round(sum(s.score for s in samples)/len(samples),3) or stats.pass_rate!=round(sum(s.passed for s in samples)/len(samples),3):raise ValueError('Category score mismatch')
        if report.evaluation_mode=='MOCK_REFERENCE' and report.actual_inference is False and not experimental:return report
        if report.evaluation_mode!='LOCAL_EXPERIMENT' or not report.actual_inference or self.evaluation_verifier is None:raise ValueError('Trusted experimental evaluation unavailable; mock/source labels cannot authorize approval')
        try:verified=self.evaluation_verifier(report.model_copy(deep=True)) is True
        except Exception:verified=False
        if not verified:raise ValueError('Untrusted experimental attestation')
        return report

    def _current(self,c,row,allow_legacy=False):
        event=c.execute("SELECT action,payload FROM model_audit WHERE model_id=? AND action IN ('registered','evaluated','review') ORDER BY seq DESC LIMIT 1",(row['model_id'],)).fetchone()
        if event is None:
            if allow_legacy and row['revision']==0:return
            raise ValueError('Unbound legacy model state')
        payload=json.loads(event['payload']);status={'registered':'DRAFT','evaluated':'EVALUATED'}.get(event['action'],payload.get('decision'))
        if payload.get('revision')!=row['revision'] or status!=row['approval_status'] or payload.get('identity_digest')!=identity(self._record(row)):
            raise ValueError('Stale or modified model state differs from audit journal')

    def register_model(self,record):
        record=record.model_copy(deep=True);record.approval_status=ApprovalStatus.DRAFT
        record.approval_scope=ModelRegistryRecord.model_fields["approval_scope"].default
        record.created_at=record.updated_at=now().isoformat();record.revision=0;record.reviewed_by=None;record.review_notes=None;record.reviewed_at=None;record.eval_results={};record.evaluation_digest=None
        if not record.model_id.strip() or not record.version.strip():raise ValueError('Model identity/version required')
        with self._conn() as c:
            try:c.execute('INSERT INTO models(model_id,base_model,version,source_metadata_json,dataset_lineage_json,training_config_json,eval_results_json,approval_status,rollback_reference,created_at,updated_at,reviewed_by,review_notes,artifact_sha256,revision) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(record.model_id,record.base_model,record.version,canonical(record.source_metadata),canonical(record.dataset_lineage),canonical(record.training_config),'{}','DRAFT',record.rollback_reference,record.created_at,record.updated_at,None,None,record.artifact_sha256,0))
            except sqlite3.IntegrityError as e:raise ValueError('Model already registered; use a new version identity') from e
            self._audit(c,record.model_id,'registered',{'identity_digest':identity(record),'revision':0})
        return record

    def _view(self,c,row):
        record=self._record(row)
        if record.approval_status in (ApprovalStatus.EVALUATED,ApprovalStatus.APPROVED):
            try:
                self._current(c,row)
                self._bound_report(record,experimental=record.approval_status==ApprovalStatus.APPROVED)
                if record.approval_status==ApprovalStatus.APPROVED:
                    expected={'reviewer':record.reviewed_by,'notes':record.review_notes,'reviewed_at':record.reviewed_at,'revision':record.revision,'evaluation_digest':record.evaluation_digest,'identity_digest':identity(record),'decision':'APPROVED','actor_authenticated':False}
                    event=c.execute("SELECT payload FROM model_audit WHERE model_id=? AND action='review' ORDER BY seq DESC LIMIT 1",(record.model_id,)).fetchone()
                    if not row['approval_binding'] or json.loads(row['approval_binding'])!=expected or not event or json.loads(event[0])!=expected:raise ValueError('Unbound or stale approval metadata')
                    reviewer_label(record.reviewed_by,record.review_notes)
            except (ValueError,TypeError,KeyError):
                record.approval_status=ApprovalStatus.DRAFT;record.review_notes='Untrusted, stale or legacy evaluation/approval metadata. Original database record retained; fresh bound review required.'
        return record

    def get_model(self,model_id):
        with self._conn() as c:
            self._verify(c);row=c.execute('SELECT * FROM models WHERE model_id=?',(model_id,)).fetchone()
            return self._view(c,row) if row else None

    def list_models(self,status=None):
        with self._conn() as c:
            self._verify(c);records=[self._view(c,r) for r in c.execute('SELECT * FROM models ORDER BY created_at DESC')]
            return [r for r in records if status is None or r.approval_status==status]

    def attach_evaluation(self,model_id,report):
        with self._conn() as c:
            self._verify(c);row=self._row(c,model_id);self._current(c,row,allow_legacy=True);record=self._record(row)
            if report.registry_revision!=record.revision:raise ValueError('Stale evaluation revision')
            record.eval_results=report.model_dump();record.evaluation_digest=report.evidence_digest;self._bound_report(record)
            c.execute("UPDATE models SET eval_results_json=?,evaluation_digest=?,approval_status='EVALUATED',revision=revision+1,reviewed_by=NULL,review_notes=NULL,reviewed_at=NULL,approval_binding=NULL,updated_at=? WHERE model_id=?",(report.model_dump_json(),report.evidence_digest,now().isoformat(),model_id))
            self._audit(c,model_id,'evaluated',{'identity_digest':identity(record),'evaluation_digest':report.evidence_digest,'revision':record.revision+1,'mode':report.evaluation_mode,'actual_inference':report.actual_inference})

    def approve_model(self,model_id,reviewer,notes,expected_revision=None,expected_evaluation_digest=None):
        reviewer=reviewer_label(reviewer,notes)
        with self._conn() as c:
            self._verify(c);row=self._row(c,model_id);self._current(c,row);record=self._record(row)
            if record.approval_status!=ApprovalStatus.EVALUATED or expected_revision is None or expected_revision!=record.revision or not expected_evaluation_digest or expected_evaluation_digest!=record.evaluation_digest:raise ValueError('Eligible evaluated state and exact current revision/evaluation digest required')
            report=self._bound_report(record,experimental=True)
            if report.overall_pass_rate!=1.0 or not all(s.passed for s in report.sample_results):raise ValueError('Evaluation contains failed required checks')
            binding={'reviewer':reviewer,'notes':notes,'reviewed_at':now().isoformat(),'revision':record.revision+1,'evaluation_digest':record.evaluation_digest,'identity_digest':identity(record),'decision':'APPROVED','actor_authenticated':False}
            c.execute("UPDATE models SET approval_status='APPROVED',reviewed_by=?,review_notes=?,reviewed_at=?,approval_binding=?,revision=revision+1,updated_at=? WHERE model_id=?",(reviewer,notes,binding['reviewed_at'],canonical(binding),binding['reviewed_at'],model_id))
            self._audit(c,model_id,'review',binding)

    def reject_model(self,model_id,reviewer,notes):
        reviewer=reviewer_label(reviewer,notes)
        with self._conn() as c:
            self._verify(c);row=self._row(c,model_id);self._current(c,row,allow_legacy=True);timestamp=now().isoformat()
            c.execute("UPDATE models SET approval_status='REJECTED',reviewed_by=?,review_notes=?,reviewed_at=?,approval_binding=NULL,revision=revision+1,updated_at=? WHERE model_id=?",(reviewer,notes,timestamp,timestamp,model_id))
            self._audit(c,model_id,'review',{'decision':'REJECTED','reviewer':reviewer,'notes':notes,'revision':row['revision']+1,'actor_authenticated':False,'reviewed_at':timestamp,'identity_digest':identity(self._record(row))})

    def rollback_model(self,model_id):
        with self._conn() as c:
            self._verify(c);record=self._record(self._row(c,model_id))
            if not record.rollback_reference:return None
            row=c.execute('SELECT * FROM models WHERE model_id=?',(record.rollback_reference,)).fetchone()
            previous=self._view(c,row) if row else None
            if previous is None or previous.approval_status!=ApprovalStatus.APPROVED:return None
            self._audit(c,model_id,'rollback_reference_reviewed',{'target':previous.model_id,'target_revision':previous.revision,'action':'REFERENCE_ONLY_NO_ACTIVATION'})
            return previous

    def audit_trail(self):
        with self._conn() as c:
            self._verify(c);return [dict(r) for r in c.execute('SELECT * FROM model_audit ORDER BY seq')]
