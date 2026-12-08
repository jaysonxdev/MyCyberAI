"""Durable nonce-context reservation, private to a protected provider role.

Never stores secret keys. Native ACL/rollback protection is supplied by the
protected provider; workers and model must have no direct access to this file.
"""
import hashlib
import secrets
import sqlite3
from contextlib import closing
from .protocol import hex_value


class SerialContextLedger:
    def __init__(self, path, state_guard, *, enabled=False):
        if not enabled or state_guard is None or state_guard(path) is not True:
            raise PermissionError('Protected serial context ledger disabled')
        self.path,self.guard=path,state_guard
        with closing(sqlite3.connect(path,timeout=.1)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE IF NOT EXISTS contexts(key_id TEXT,context_digest TEXT,PRIMARY KEY(key_id,context_digest))')
            db.commit()

    def reserve(self,key_id,context):
        hex_value(key_id)
        if type(context) is not bytes or len(context)!=32 or self.guard(self.path) is not True:
            raise PermissionError('Serial context ownership/size')
        with closing(sqlite3.connect(self.path,timeout=.1)) as db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT count(*) FROM contexts').fetchone()[0]>=4096:
                raise PermissionError('Serial context history full; no automatic reset')
            try:db.execute('INSERT INTO contexts VALUES(?,?)',(key_id,hashlib.sha256(context).hexdigest()))
            except sqlite3.IntegrityError as error:raise PermissionError('Serial context reuse rejected') from error
            db.commit()
        return True

    def issue(self,key_id):
        context=secrets.token_bytes(32)
        self.reserve(key_id,context)
        return context
