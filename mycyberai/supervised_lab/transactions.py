"""One SQLite transaction shared by Phase 10 store and audit operations."""
import os
from contextlib import contextmanager
from contextvars import ContextVar

_current = ContextVar('supervised_transaction', default=None)

@contextmanager
def database_connection(path, factory, *, write=False):
    key = os.path.normcase(os.path.abspath(path))
    active = _current.get()
    if active is not None:
        if active[0] != key:
            raise ValueError('Supervised store and audit must share one database')
        yield active[1]
        return
    conn = factory()
    token = _current.set((key, conn))
    try:
        with conn:
            conn.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield conn
    finally:
        _current.reset(token)
        conn.close()

def transaction_active():
    return _current.get() is not None
