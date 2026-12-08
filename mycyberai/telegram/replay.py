"""Explicitly provisioned, bounded, one-use callback intents. No network or approvals."""
import hashlib
import math
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time
from contextlib import closing,contextmanager

class ReplayUnavailable(Exception):pass
class CallbackDenied(Exception):pass

class ReplayStore:
    TTL=300
    RETENTION=86400
    MAX_INTENTS=2000
    MAX_AUDIT=10000
    def __init__(self,path,user,chat,clock=time.time,session=None):
        if type(user) is not int or user<=0 or type(chat) is not int or chat==0:raise ReplayUnavailable('Invalid configured principal')
        self.path=self.local_path(path);self.user=user;self.chat=chat;self.clock=clock
        self._file_identity=self.identity(self.path)
        with self.connection() as db:
            row=self.metadata(db)
            if row['user_id']!=user or row['chat_id']!=chat or (session and session!=row['session']):raise ReplayUnavailable('Replay session mismatch')
            self.session=row['session'];self.database_id=row['database_id']
    @staticmethod
    def local_path(path):
        if not path or str(path)==':memory:':raise ReplayUnavailable('Durable replay store required')
        value=Path(path)
        if '..' in value.parts or str(value).startswith('\\\\'):raise ReplayUnavailable('Local replay path required')
        return value.absolute()
    @staticmethod
    def identity(path):
        for item in [path,*path.parents]:
            info=item.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:raise ReplayUnavailable('Linked replay storage refused')
        info=path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ReplayUnavailable('Regular private replay file required')
        ReplayStore.private(path)
        return info.st_dev,info.st_ino
    @staticmethod
    def private(path):
        if os.name=='nt':
            from deployment.teacher_candidate.windows_integrity import WindowsIntegrity,TRUSTED
            guard=WindowsIntegrity();allowed=TRUSTED|{guard.identity()['sid']};guard.acl(path,allowed,readers=allowed)
        elif path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077:raise ReplayUnavailable('Private owned replay storage required')
    @classmethod
    def provision(cls,path,user,chat,clock=time.time):
        # Explicit local setup only: never invoked by inbound data or a missing-file fallback.
        value=cls.local_path(path)
        if type(user) is not int or user<=0 or type(chat) is not int or chat==0:raise ReplayUnavailable('Invalid principal')
        if not value.exists():
            cls.private(value.parent)
            fd=os.open(value,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        cls.identity(value)
        with closing(sqlite3.connect(value,timeout=5)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("""CREATE TABLE IF NOT EXISTS tg_replay_policy (
                id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, database_id TEXT NOT NULL,
                session TEXT NOT NULL,user_id INTEGER NOT NULL,chat_id INTEGER NOT NULL,
                high_water INTEGER NOT NULL,last_time REAL NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS tg_callback_intents (
                token_hash TEXT PRIMARY KEY,session TEXT NOT NULL,user_id INTEGER NOT NULL,chat_id INTEGER NOT NULL,
                action TEXT NOT NULL,context TEXT NOT NULL,message_id INTEGER,expires REAL NOT NULL,used INTEGER NOT NULL DEFAULT 0)""")
            db.execute('CREATE TABLE IF NOT EXISTS tg_consumed_callbacks (callback_hash TEXT PRIMARY KEY, consumed REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS tg_replay_audit (id INTEGER PRIMARY KEY,at REAL NOT NULL,event TEXT NOT NULL,reason TEXT NOT NULL)')
            row=db.execute('SELECT user_id,chat_id FROM tg_replay_policy WHERE id=1').fetchone()
            if row and row!=(user,chat):raise ReplayUnavailable('Existing replay owner cannot be reassigned')
            # Preserve legacy records; import a conservative update watermark without rewriting them.
            legacy=db.execute("SELECT 1 FROM sqlite_master WHERE name='telegram_seen_updates'").fetchone()
            high=db.execute('SELECT COALESCE(MAX(update_id),-1) FROM telegram_seen_updates').fetchone()[0] if legacy else -1
            db.execute('INSERT OR IGNORE INTO tg_replay_policy VALUES(1,1,?,?,?,?,?,?)',(secrets.token_hex(16),secrets.token_hex(16),user,chat,high,float(clock())))
        return cls(path,user,chat,clock)
    @contextmanager
    def connection(self):
        if self.identity(self.path)!=self._file_identity:raise ReplayUnavailable('Replay file replaced')
        with closing(sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=5)) as db,db:
            db.row_factory=sqlite3.Row
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise ReplayUnavailable('Replay integrity check failed')
            db.execute('BEGIN IMMEDIATE')
            yield db
    @staticmethod
    def metadata(db):
        row=db.execute('SELECT * FROM tg_replay_policy WHERE id=1').fetchone()
        if not row or row['version']!=1 or not row['session'] or not row['database_id']:raise ReplayUnavailable('Replay store not provisioned')
        return row
    def now(self,db):
        row=self.metadata(db)
        if hasattr(self,'database_id') and (row['database_id']!=self.database_id or row['session']!=self.session or row['user_id']!=self.user or row['chat_id']!=self.chat):raise ReplayUnavailable('Replay policy changed')
        now=float(self.clock())
        if not math.isfinite(now) or now<row['last_time']:raise ReplayUnavailable('Replay clock moved backwards')
        db.execute('UPDATE tg_replay_policy SET last_time=? WHERE id=1',(now,))
        db.execute('DELETE FROM tg_callback_intents WHERE expires<=?',(now,))
        db.execute('DELETE FROM tg_consumed_callbacks WHERE consumed<?',(now-self.RETENTION,))
        db.execute('DELETE FROM tg_replay_audit WHERE at<?',(now-self.RETENTION,))
        return now
    def audit(self,db,now,event,reason):
        if db.execute('SELECT COUNT(*) FROM tg_replay_audit').fetchone()[0]>=self.MAX_AUDIT:raise ReplayUnavailable('Replay audit quota reached')
        db.execute('INSERT INTO tg_replay_audit(at,event,reason) VALUES(?,?,?)',(now,event,reason))
    def issue(self,action,context,message_id=None,ttl=TTL):
        if not isinstance(action,str) or not 1<=len(action)<=512 or any(ord(c)<32 for c in action):raise CallbackDenied('Invalid server action')
        if not isinstance(context,str) or not context or not 0<ttl<=self.TTL:raise CallbackDenied('Invalid callback context or expiry')
        if message_id is not None and (type(message_id) is not int or message_id<=0):raise CallbackDenied('Invalid message binding')
        token='cb1:'+secrets.token_urlsafe(32)
        with self.connection() as db:
            now=self.now(db)
            if db.execute('SELECT COUNT(*) FROM tg_callback_intents').fetchone()[0]>=self.MAX_INTENTS:raise ReplayUnavailable('Callback quota reached')
            db.execute('INSERT INTO tg_callback_intents VALUES(?,?,?,?,?,?,?,?,0)',(self.digest(token),self.session,self.user,self.chat,action,context,message_id,now+ttl))
            self.audit(db,now,'ISSUED','SERVER_INTENT')
        return token
    @staticmethod
    def digest(value):return hashlib.sha256(value.encode()).hexdigest()
    def bind_message(self,tokens,message_id):
        if type(message_id) is not int or message_id<=0:raise CallbackDenied('Invalid delivered message')
        with self.connection() as db:
            now=self.now(db)
            for token in tokens:
                row=db.execute('SELECT * FROM tg_callback_intents WHERE token_hash=?',(self.digest(token),)).fetchone()
                if not row or row['session']!=self.session or row['used'] or row['expires']<=now or row['message_id'] not in (None,message_id):raise CallbackDenied('Cannot rebind callback')
                db.execute('UPDATE tg_callback_intents SET message_id=? WHERE token_hash=?',(message_id,self.digest(token)))
    def denied(self,reason):
        with self.connection() as db:
            now=self.now(db);self.audit(db,now,'DENIED',reason)

    def consume(self,update_id,callback_id,token,message_id,context):
        with self.connection() as db:
            now=self.now(db);policy=self.metadata(db)
            if type(update_id) is not int or update_id<0 or update_id<=policy['high_water']:return False,'DUPLICATE_OR_STALE_UPDATE',None
            if callback_id:
                if not isinstance(token,str) or not token.startswith('cb1:') or len(token)!=47:return False,'UNBOUND_CALLBACK',None
                row=db.execute('SELECT * FROM tg_callback_intents WHERE token_hash=?',(self.digest(token),)).fetchone()
                if not row:return False,'UNKNOWN_OR_EXPIRED_CALLBACK',None
                if row['session']!=self.session or row['user_id']!=self.user or row['chat_id']!=self.chat:return False,'CALLBACK_SESSION_MISMATCH',None
                if row['used'] or db.execute('SELECT 1 FROM tg_consumed_callbacks WHERE callback_hash=?',(self.digest(callback_id),)).fetchone():return False,'DUPLICATE_CALLBACK',None
                try:current_context=context(row['action'])
                except CallbackDenied:return False,'STALE_CALLBACK_CONTEXT',None
                except PermissionError:return False,'ACTION_AUTHORIZATION_DENIED',None
                if row['message_id']!=message_id or row['context']!=current_context:return False,'CALLBACK_BINDING_MISMATCH',None
                if db.execute('SELECT COUNT(*) FROM tg_consumed_callbacks').fetchone()[0]>=self.MAX_AUDIT:raise ReplayUnavailable('Callback consumption quota reached')
                db.execute('UPDATE tg_callback_intents SET used=1 WHERE token_hash=?',(self.digest(token),))
                db.execute('INSERT INTO tg_consumed_callbacks VALUES(?,?)',(self.digest(callback_id),now));action=row['action']
            else:action=None
            db.execute('UPDATE tg_replay_policy SET high_water=? WHERE id=1',(update_id,))
            self.audit(db,now,'CONSUMED','CALLBACK' if callback_id else 'MESSAGE')
        return True,'AUTHORIZED',(action,row['context']) if callback_id else None
