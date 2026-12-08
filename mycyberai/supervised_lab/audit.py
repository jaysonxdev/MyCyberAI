"""Versioned local audit hash chain. No external anchor or authenticated actor identity is implied."""
from __future__ import annotations
import hashlib,json,os,sqlite3,uuid
from contextlib import contextmanager
from datetime import datetime,timezone
from .models import AuditAction,AuditRecord,AuditVerificationResult
from .transactions import database_connection

GENESIS_HASH = '0' * 64

class AuditJournal:
    def __init__(self, db_path='data/supervised_lab.db'):
        self.db_path=db_path
        os.makedirs(os.path.dirname(db_path) or '.',exist_ok=True)
        with self.connection(write=True) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS supervised_audit_journal (
                sequence_number INTEGER PRIMARY KEY AUTOINCREMENT,audit_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,session_id TEXT,user_id TEXT,action TEXT NOT NULL,
                correlation_id TEXT NOT NULL,reason_code TEXT NOT NULL,details_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL,entry_hash TEXT NOT NULL,hash_version INTEGER NOT NULL DEFAULT 2)""")
            columns={r['name'] for r in db.execute('PRAGMA table_info(supervised_audit_journal)')}
            if 'hash_version' not in columns:
                # Old hashes did not cover actors; never silently re-attest them.
                db.execute('ALTER TABLE supervised_audit_journal ADD COLUMN hash_version INTEGER NOT NULL DEFAULT 1')
    def connect(self):
        db=sqlite3.connect(self.db_path,check_same_thread=False,timeout=10)
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA foreign_keys=ON')
        return db
    @contextmanager
    def connection(self, *, write=False):
        with database_connection(self.db_path,self.connect,write=write) as db:
            yield db
    @staticmethod
    def _compute_hash(**fields):
        return hashlib.sha256(json.dumps(fields,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
    def verify_integrity(self):
        with self.connection() as db:
            rows=db.execute('SELECT * FROM supervised_audit_journal ORDER BY sequence_number').fetchall()
            previous=GENESIS_HASH
            for index,row in enumerate(rows,1):
                fields=dict(row);actual=fields.pop('entry_hash')
                issue=None
                if fields['hash_version']!=2:
                    issue='Legacy audit rows do not authenticate actors; explicit review and fresh authorization required'
                elif fields['sequence_number']!=index or fields['previous_hash']!=previous:
                    issue='Sequence or previous hash mismatch'
                elif self._compute_hash(**fields)!=actual:
                    issue='Entry hash mismatch: audit content, actor, or identity was modified'
                if issue:
                    return AuditVerificationResult(total_records=len(rows),is_valid=False,tampered=fields['hash_version']==2,
                        tampered_sequence_number=row['sequence_number'],mismatch_details=issue,
                        verified_at=datetime.now(timezone.utc).isoformat())
                previous=actual
            return AuditVerificationResult(total_records=len(rows),is_valid=True,tampered=False,
                verified_at=datetime.now(timezone.utc).isoformat())
    def record_event(self,action,reason_code,correlation_id=None,session_id=None,user_id=None,details=None):
        with self.connection(write=True) as db:
            verification=self.verify_integrity()
            if not verification.is_valid:
                raise ValueError('Audit integrity unavailable: '+verification.mismatch_details)
            last=db.execute('SELECT sequence_number,entry_hash FROM supervised_audit_journal ORDER BY sequence_number DESC LIMIT 1').fetchone()
            fields=dict(sequence_number=last['sequence_number']+1 if last else 1,
                audit_id='aud-'+uuid.uuid4().hex,timestamp=datetime.now(timezone.utc).isoformat(),
                session_id=session_id,user_id=user_id,action=action.value,
                correlation_id=correlation_id or 'corr-'+uuid.uuid4().hex,reason_code=reason_code,
                details_json=json.dumps(details or {},sort_keys=True),
                previous_hash=last['entry_hash'] if last else GENESIS_HASH,hash_version=2)
            fields['entry_hash']=self._compute_hash(**fields)
            columns=','.join(fields)
            db.execute('INSERT INTO supervised_audit_journal ('+columns+') VALUES ('+','.join('?' for _ in fields)+')',list(fields.values()))
            return self._record(fields)
    @staticmethod
    def _record(row):
        return AuditRecord(audit_id=row['audit_id'],sequence_number=row['sequence_number'],timestamp=row['timestamp'],
            session_id=row['session_id'],user_id=row['user_id'],action=AuditAction(row['action']),
            correlation_id=row['correlation_id'],reason_code=row['reason_code'],details=json.loads(row['details_json']),
            previous_hash=row['previous_hash'],entry_hash=row['entry_hash'])
    def get_session_records(self,session_id):
        with self.connection() as db:
            return [self._record(r) for r in db.execute('SELECT * FROM supervised_audit_journal WHERE session_id=? ORDER BY sequence_number',(session_id,))]
