"""Authenticated local ledger with a separate private key and durable checkpoint.

Trust boundary: the attacker may alter the audit DB, but not this runtime or the
ACL-restricted key/anchor directory. Same-account software can read the key
and re-sign or replace state (AL1). This is not privileged/production isolation.
Local signatures do not authenticate people.
"""
from contextlib import closing, contextmanager
import datetime
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import stat

GENESIS = 'GENESIS_ROOT_00000000000000000000000000000000'
ZERO_MAC = '0' * 64
LOG = logging.getLogger('mycyberai.unified_agents')

class AuditIntegrityError(PermissionError):
    pass

class AuditEventDenied(AuditIntegrityError):
    """Pre-transaction policy denial, not a finding of ledger tampering."""

class AuditUnavailable(AuditIntegrityError):
    """Transient storage contention; never evidence of tampering."""


def busy(error):
    code = getattr(error,'sqlite_errorcode',0)
    return isinstance(error,sqlite3.OperationalError) and (code & 255 in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)
        or 'locked' in str(error).lower() or 'busy' in str(error).lower())


def bounded_sql(db,statement,parameters=()):
    # Three SQLite busy-timeout windows, bounded without an unbounded polling loop.
    for attempt in range(3):
        try:return db.execute(statement,parameters)
        except sqlite3.OperationalError as error:
            if not busy(error):raise
            if attempt==2:raise AuditUnavailable('AUDIT_TEMPORARILY_UNAVAILABLE') from None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

def mac(key, purpose, value):
    return hmac.new(key, b'MyCyberAI.audit.v1\0' + purpose.encode('ascii') + b'\0' + canonical(value), hashlib.sha256).hexdigest()

class AuthenticatedAudit:
    def __init__(self, database):
        self.database = Path(database).absolute()
        if '..' in self.database.parts or str(self.database).startswith('\\\\'):
            raise AuditIntegrityError('UNSAFE_AUDIT_PATH')
        path_id = hashlib.sha256(os.path.normcase(str(self.database)).encode('utf-8')).hexdigest()[:24]
        configured = os.environ.get('LOCALAPPDATA') if os.name == 'nt' else os.environ.get('XDG_STATE_HOME', str(Path.home()/'.local/state'))
        self.authority_configured = bool(configured)
        self.authority_parent = Path(configured).absolute() if configured else self.database.parent
        self.base = self.authority_parent / 'MyCyberAI-AuditAuthority-v1'
        self.root = self.base / path_id
        self.key_path = self.root / 'audit.key'
        self.anchor_path = self.root / 'anchor.sqlite3'
        self.quarantine_path = self.root / 'INTEGRITY_QUARANTINED'
        self.stop_path = self.root / 'EMERGENCY_STOP_ENGAGED'
        self.last_state = None
        self._windows = None
        self._writers = None

    def _platform(self):
        if self._windows is None:
            from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
            self._windows = WindowsIntegrity()
            self._writers = self._windows.system_writers() | {self._windows.identity()['sid']}

    def _new_private_directory(self, path):
        # New owned objects only; never change an existing directory's ACL.
        self._safe(path.parent, trusted_parent=True)
        if os.name != 'nt':
            path.mkdir(mode=0o700)
        else:
            import ctypes as C
            from ctypes import wintypes as W
            self._platform();guard = self._windows;descriptor = C.c_void_p()
            convert = guard.a.ConvertStringSecurityDescriptorToSecurityDescriptorW
            convert.argtypes = [W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p];convert.restype = W.BOOL
            sid = guard.identity()['sid']
            if not convert('O:'+sid+'D:P(A;OICI;GA;;;'+sid+')(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)',1,C.byref(descriptor),None):
                raise AuditIntegrityError('PRIVATE_DIRECTORY_PROVISIONING_UNAVAILABLE')
            class Attributes(C.Structure):
                _fields_ = [('length',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
            create = guard.k.CreateDirectoryW
            create.argtypes = [W.LPCWSTR,C.POINTER(Attributes)];create.restype = W.BOOL
            attributes = Attributes(C.sizeof(Attributes),descriptor,False)
            try:
                if not create(str(path),C.byref(attributes)):
                    raise AuditIntegrityError('PRIVATE_DIRECTORY_PROVISIONING_UNAVAILABLE')
            finally:
                guard.free(descriptor)
        self._safe(path, private=True)

    def _safe(self, path, private=False, trusted_parent=False):
        for item in (path, *path.parents):
            info = item.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise AuditIntegrityError('LINKED_AUDIT_STORAGE')
        info = path.stat()
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)) or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
            raise AuditIntegrityError('NONREGULAR_AUDIT_STORAGE')
        if private or trusted_parent:
            if os.name == 'nt':
                self._platform()
                self._windows.acl(path, self._writers, readers=self._writers if private else None, ancestor=not private)
                for ancestor in path.parents:
                    self._windows.acl(ancestor, self._writers, ancestor=True)
            elif (private and (info.st_uid != os.geteuid() or info.st_mode & 0o077)) or (trusted_parent and (info.st_uid not in (0,os.geteuid()) or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise AuditIntegrityError('UNPROTECTED_AUDIT_STORAGE')
            else:
                for ancestor in path.parents:
                    mode = ancestor.stat()
                    # Sticky temporary parents do not let other users replace an owned child.
                    if mode.st_uid not in (0, os.geteuid()) or (mode.st_mode & 0o022 and not mode.st_mode & stat.S_ISVTX):
                        raise AuditIntegrityError('UNPROTECTED_AUDIT_ANCESTOR')
        return info.st_dev, info.st_ino

    def engage_stop_latch(self):
        """A one-way ACL-restricted latch can deny, never grant, authority."""
        self._safe(self.root,private=True)
        try:
            fd=os.open(self.stop_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'wb') as stream:
                stream.write(b'v1: emergency stop engaged\n');stream.flush();os.fsync(stream.fileno())
        except FileExistsError:
            self._safe(self.stop_path,private=True);return False
        self._safe(self.stop_path,private=True);return True

    def stop_latched(self):
        if not self.stop_path.exists():return False
        try:self._safe(self.stop_path,private=True)
        except Exception:return True
        return True

    def _key(self):
        if not self.authority_configured:
            raise AuditIntegrityError('AUDIT_AUTHORITY_ROOT_UNCONFIGURED')
        if not self.root.exists():
            raise AuditIntegrityError('LEGACY_UNVERIFIED_NO_ANCHOR')
        self._safe(self.root, private=True)
        try:
            self._safe(self.key_path, private=True)
            if self.key_path.stat().st_size != 32:
                raise AuditIntegrityError('INVALID_INTEGRITY_KEY')
            key = self.key_path.read_bytes()
        except OSError as exc:
            raise AuditIntegrityError('INTEGRITY_KEY_UNAVAILABLE') from exc
        if len(key) != 32:
            raise AuditIntegrityError('INVALID_INTEGRITY_KEY')
        return key

    def provision(self):
        """Local first creation only. Never enroll or re-sign an existing history."""
        if not self.authority_configured:
            raise AuditIntegrityError('AUDIT_AUTHORITY_ROOT_UNCONFIGURED')
        self._safe(self.authority_parent, trusted_parent=True)
        identity = self._safe(self.database)
        if self.root.exists():
            raise AuditIntegrityError('EXISTING_TRUST_STORE_NOT_REPROVISIONED')
        with closing(sqlite3.connect(self.database.as_uri()+'?mode=rw', uri=True, check_same_thread=False)) as db:
            if db.execute('SELECT COUNT(*) FROM audit_receipts').fetchone()[0]:
                raise AuditIntegrityError('LEGACY_HISTORY_REQUIRES_SEPARATE_MIGRATION')
        if not self.base.exists():
            self._new_private_directory(self.base)
        self._safe(self.base, private=True)
        self._new_private_directory(self.root)
        key = secrets.token_bytes(32)
        fd = os.open(self.key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(key);stream.flush();os.fsync(stream.fileno())
        self._safe(self.key_path, private=True)
        fd = os.open(self.anchor_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600);os.close(fd)
        self._safe(self.anchor_path, private=True)
        state = dict(version=1, ledger_id=secrets.token_hex(32), database=os.path.normcase(str(self.database)),
                     device=identity[0], inode=identity[1], count=0, head=GENESIS, last_mac=ZERO_MAC,
                     quarantined=False, stop_engaged=False)
        with closing(sqlite3.connect(self.anchor_path,check_same_thread=False)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL, authentication TEXT NOT NULL)')
            db.execute('CREATE TABLE authenticated_receipts(sequence INTEGER PRIMARY KEY, ledger_rowid INTEGER NOT NULL, receipt_hash TEXT NOT NULL, authentication TEXT NOT NULL)')
            db.execute('CREATE TABLE integrity_failures(id INTEGER PRIMARY KEY, at TEXT NOT NULL, reason TEXT NOT NULL, authentication TEXT NOT NULL)')
            db.execute('INSERT INTO checkpoint VALUES(1,?,?)', (canonical(state).decode('ascii'),mac(key,'checkpoint',state)))
        # A race inserting legacy data during provisioning cannot be silently enrolled.
        valid, _, reason = self.verify()
        if not valid:
            raise AuditIntegrityError(reason)

    def _state(self, db, key, schema='audit_trust'):
        row = db.execute('SELECT state,authentication FROM '+schema+'.checkpoint WHERE id=1').fetchone()
        if row is None or not isinstance(row[0], str) or len(row[0]) > 8192:
            raise AuditIntegrityError('INVALID_CHECKPOINT')
        try:
            state = json.loads(row[0])
            expected = {'version','ledger_id','database','device','inode','count','head','last_mac','quarantined','stop_engaged'}
            if (not isinstance(state, dict) or set(state) != expected or state['version'] != 1
                    or type(state['count']) is not int or state['count'] < 0
                    or type(state['quarantined']) is not bool or type(state['stop_engaged']) is not bool
                    or not isinstance(row[1], str) or not hmac.compare_digest(row[1],mac(key,'checkpoint',state))):
                raise AuditIntegrityError('CHECKPOINT_AUTHENTICATION_FAILED')
        except (ValueError,TypeError,KeyError) as exc:
            raise AuditIntegrityError('INVALID_CHECKPOINT') from exc
        if state['database'] != os.path.normcase(str(self.database)):
            raise AuditIntegrityError('DATABASE_BINDING_MISMATCH')
        return state

    def _save(self, db, key, state, schema='audit_trust'):
        db.execute('UPDATE '+schema+'.checkpoint SET state=?,authentication=? WHERE id=1',
                   (canonical(state).decode('ascii'),mac(key,'checkpoint',state)))
        if db.execute('SELECT changes()').fetchone()[0] != 1:
            raise AuditIntegrityError('CHECKPOINT_MISSING')

    def _rows(self, db, key, state):
        if state['quarantined']:
            raise AuditIntegrityError('AUDIT_QUARANTINED_REQUIRES_LOCAL_RECOVERY')
        if self._safe(self.database) != (state['device'],state['inode']):
            raise AuditIntegrityError('AUDIT_DATABASE_REPLACED')
        from .models import AuditReceipt, AgentMode
        with closing(db.execute('SELECT rowid AS ledger_rowid,* FROM audit_receipts ORDER BY rowid')) as rows, closing(db.execute('SELECT * FROM audit_trust.authenticated_receipts ORDER BY sequence')) as anchor:
            previous = ZERO_MAC;head = GENESIS;count = 0
            for row in rows:
                saved = anchor.fetchone();count += 1
                if saved is None or saved['sequence'] != count or saved['ledger_rowid'] != row['ledger_rowid']:
                    raise AuditIntegrityError('AUDIT_COUNT_OR_ORDER_MISMATCH')
                fields = dict(row)
                expected_mac = mac(key,'receipt',dict(ledger_id=state['ledger_id'],sequence=count,previous_mac=previous,row=fields))
                if not hmac.compare_digest(saved['authentication'],expected_mac) or saved['receipt_hash'] != row['receipt_hash']:
                    raise AuditIntegrityError('AUDIT_RECORD_AUTHENTICATION_FAILED')
                receipt = AuditReceipt(receipt_id=row['receipt_id'],timestamp=row['timestamp'],agent_mode=AgentMode(row['agent_mode']),
                    action=row['action'],target=row['target'],operator=row['operator'],status=row['status'],details=json.loads(row['details_json']),previous_hash=row['previous_hash'])
                if row['previous_hash'] != head or receipt.compute_hash() != row['receipt_hash']:
                    raise AuditIntegrityError('AUDIT_PUBLIC_CHAIN_MISMATCH')
                previous = expected_mac;head = row['receipt_hash']
            if anchor.fetchone() is not None or (count,head,previous) != (state['count'],state['head'],state['last_mac']):
                raise AuditIntegrityError('AUDIT_HISTORY_INCOMPLETE_OR_ROLLED_BACK')
            self.last_state = dict(state)

    def _record_failure(self, reason):
        # Write only to trusted storage, never repair or replace the compromised ledger.
        LOG.error('Audit integrity failure: %s', reason)
        try:
            # A restrictive ACL-restricted latch needs no key and can never grant trust.
            self._safe(self.root, private=True)
            try:
                fd = os.open(self.quarantine_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd,'wb') as stream:
                    stream.write(b'v1: integrity recovery required\n');stream.flush();os.fsync(stream.fileno())
            except FileExistsError:
                pass
            self._safe(self.quarantine_path, private=True)
        except Exception:
            LOG.error('Audit quarantine persistence unavailable; verification remains denied')
        try:
            key = self._key();self._safe(self.anchor_path, private=True)
            with closing(sqlite3.connect(self.anchor_path.as_uri()+'?mode=rw',uri=True,timeout=0.1,check_same_thread=False)) as db, db:
                db.execute('BEGIN IMMEDIATE')
                state = self._state(db,key,'main')
                if state['quarantined']:
                    return
                at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                db.execute('INSERT INTO integrity_failures(at,reason,authentication) VALUES(?,?,?)',
                           (at,reason,mac(key,'failure',dict(ledger_id=state['ledger_id'],at=at,reason=reason))))
                state['quarantined'] = True;self._save(db,key,state,'main')
        except Exception:
            # Missing/wrong key or invalid anchor cannot authorize replacement evidence.
            pass

    @contextmanager
    def transaction(self):
        # Per-operation owned handles are never shared; allow deterministic cross-thread teardown.
        self.last_state = None
        try:
            key = self._key();self._safe(self.anchor_path, private=True)
            if self.quarantine_path.exists():
                raise AuditIntegrityError('AUDIT_QUARANTINED_REQUIRES_LOCAL_RECOVERY')
            self._safe(self.database)
            with closing(sqlite3.connect(self.database.as_uri()+'?mode=rw',uri=True,timeout=0.1,check_same_thread=False)) as db, db:
                db.row_factory = sqlite3.Row
                bounded_sql(db,'ATTACH DATABASE ? AS audit_trust',(self.anchor_path.as_uri()+'?mode=rw',))
                # SQLite's rollback-journal multi-database transaction includes both files.
                for schema in ('main','audit_trust'):
                    if bounded_sql(db,'PRAGMA '+schema+'.journal_mode').fetchone()[0] != 'delete':
                        raise AuditIntegrityError('UNSUPPORTED_AUDIT_JOURNAL_MODE')
                    bounded_sql(db,'PRAGMA '+schema+'.synchronous=FULL')
                bounded_sql(db,'BEGIN IMMEDIATE')
                state = self._state(db,key)
                self._rows(db,key,state)
                yield db
                # Recheck all rows before commit, including any effects of untrusted DB triggers.
                self._rows(db,key,self._state(db,key))
                if self._safe(self.database) != (state['device'],state['inode']):
                    raise AuditIntegrityError('AUDIT_DATABASE_REPLACED')
                db.commit()
                if self._safe(self.database) != (state['device'],state['inode']):
                    raise AuditIntegrityError('AUDIT_DATABASE_REPLACED')
        except Exception as exc:
            self.last_state = None
            if isinstance(exc,AuditUnavailable) or busy(exc):
                LOG.warning('Audit storage temporarily unavailable; operation denied')
                raise AuditUnavailable('AUDIT_TEMPORARILY_UNAVAILABLE') from None
            reason = str(exc) if isinstance(exc,AuditIntegrityError) else 'AUDIT_STORAGE_OR_FORMAT_UNAVAILABLE'
            self._record_failure(reason)
            raise AuditIntegrityError(reason) from exc

    def record(self, db, rowid, receipt):
        key = self._key();state = self._state(db,key)
        row = db.execute('SELECT rowid AS ledger_rowid,* FROM audit_receipts WHERE rowid=?',(rowid,)).fetchone()
        expected = dict(ledger_rowid=rowid,receipt_id=receipt.receipt_id,timestamp=receipt.timestamp,
            agent_mode=receipt.agent_mode.value,action=receipt.action,target=receipt.target,operator=receipt.operator,
            status=receipt.status,details_json=json.dumps(receipt.details),previous_hash=receipt.previous_hash,
            receipt_hash=receipt.receipt_hash)
        if row is None or dict(row) != expected:
            raise AuditIntegrityError('AUDIT_APPEND_CONTENT_CHANGED')
        sequence = state['count']+1
        authentication = mac(key,'receipt',dict(ledger_id=state['ledger_id'],sequence=sequence,previous_mac=state['last_mac'],row=dict(row)))
        db.execute('INSERT INTO audit_trust.authenticated_receipts VALUES(?,?,?,?)',(sequence,rowid,row['receipt_hash'],authentication))
        state.update(count=sequence,head=row['receipt_hash'],last_mac=authentication,
                     stop_engaged=state['stop_engaged'] or row['action']=='EMERGENCY_KILL_SWITCH_ACTIVATED')
        self._save(db,key,state)

    def verify(self):
        try:
            with self.transaction():
                pass
            return True, self.last_state['count'], None
        except AuditIntegrityError as exc:
            # Legacy count is diagnostic only; never an authentication decision.
            count = 0
            try:
                with closing(sqlite3.connect(self.database.as_uri()+'?mode=ro',uri=True,timeout=0.1,check_same_thread=False)) as db:
                    count = db.execute('SELECT COUNT(*) FROM audit_receipts').fetchone()[0]
            except (sqlite3.Error,OSError):
                pass
            return False, count, str(exc)
