import sqlite3
from contextlib import contextmanager, closing
from pathlib import Path
from uuid import uuid4
class Store:
    def __init__(self, path):
        self.path = path
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            yield db
    def initialize(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY, title TEXT NOT NULL, mode TEXT NOT NULL,
                    created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL REFERENCES conversations(id),
                    role TEXT NOT NULL CHECK(role IN ('user','assistant')),
                    content TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'complete',
                    created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
            ''')
            db.executescript('''CREATE TABLE IF NOT EXISTS image_attachments(
                id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversations(id),
                message_id INTEGER REFERENCES messages(id), data BLOB NOT NULL, width INTEGER, height INTEGER);''')
            # Additive, idempotent migration: keep every existing chat/message.
            columns = {row['name'] for row in db.execute('PRAGMA table_info(conversations)')}
            if 'teaching_level' not in columns:
                db.execute("ALTER TABLE conversations ADD COLUMN teaching_level TEXT NOT NULL DEFAULT 'beginner'")
            if 'technical_depth' not in columns:
                db.execute("ALTER TABLE conversations ADD COLUMN technical_depth TEXT NOT NULL DEFAULT 'advanced'")
            if 'explanation_depth' not in columns:
                db.execute("ALTER TABLE conversations ADD COLUMN explanation_depth TEXT NOT NULL DEFAULT 'deep'")
            message_columns = {row['name'] for row in db.execute('PRAGMA table_info(messages)')}
            if 'finish_reason' not in message_columns:
                db.execute("ALTER TABLE messages ADD COLUMN finish_reason TEXT NOT NULL DEFAULT 'stop'")
            if 'model' not in message_columns:
                db.execute('ALTER TABLE messages ADD COLUMN model TEXT')
            db.execute('''CREATE TABLE IF NOT EXISTS lesson_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_id TEXT NOT NULL,
                source TEXT NOT NULL CHECK(source IN ('catalog_lesson','kali_curriculum')),
                section_index INTEGER NOT NULL CHECK(section_index >= 0),
                note TEXT NOT NULL,
                created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))''')
            db.execute('''CREATE TABLE IF NOT EXISTS lesson_study_state (
                tool_id TEXT NOT NULL,
                source TEXT NOT NULL CHECK(source IN ('kali_curriculum')),
                opened_at TEXT,
                last_opened_at TEXT,
                open_count INTEGER NOT NULL DEFAULT 0 CHECK(open_count >= 0),
                reviewed_at TEXT,
                PRIMARY KEY (tool_id, source))''')
            db.execute('''CREATE TABLE IF NOT EXISTS lesson_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_id TEXT NOT NULL,
                source TEXT NOT NULL CHECK(source IN ('kali_curriculum')),
                kind TEXT NOT NULL CHECK(kind IN ('opened','reviewed')),
                created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))''')
    def setting(self, key, default=None):
        try:
            with self.connect() as db:
                db.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
                row = db.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
                if row is None:
                    return default
                val = row['value']
                try:
                    import json
                    return json.loads(val)
                except (json.JSONDecodeError, TypeError):
                    return val
        except sqlite3.OperationalError:
            return default
    def set_setting(self, key, value):
        import json
        encoded = json.dumps(value) if not isinstance(value, str) else value
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            db.execute('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)', (key, encoded))
    def set_explanation_depth(self, ident, depth):
        with self.connect() as db:
            db.execute('UPDATE conversations SET explanation_depth=? WHERE id=?', (depth, ident))
    def set_depth(self, ident, depth):
        with self.connect() as db:
            db.execute("UPDATE conversations SET technical_depth=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?", (depth, ident))
    def conversations(self):
        with self.connect() as db:
            return [dict(r) for r in db.execute('SELECT * FROM conversations ORDER BY updated_at DESC')]
    def create(self, mode, teaching_level='intermediate', technical_depth='advanced', explanation_depth='deep'):
        ident = str(uuid4())
        with self.connect() as db:
            db.execute('INSERT INTO conversations(id,title,mode,teaching_level,technical_depth,explanation_depth) VALUES (?,?,?,?,?,?)', (ident, 'New conversation', mode, teaching_level, technical_depth, explanation_depth))
        return self.get(ident)
    def get(self, ident):
        with self.connect() as db:
            row = db.execute('SELECT * FROM conversations WHERE id=?', (ident,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result['messages'] = [dict(r) for r in db.execute('SELECT * FROM messages WHERE conversation_id=? ORDER BY id', (ident,))]
            for message in result['messages']:
                message['images']=[r[0] for r in db.execute('SELECT id FROM image_attachments WHERE message_id=? ORDER BY id',(message['id'],))]
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chat_demonstrations'").fetchone():
                    message['demonstrations']=[r[0] for r in db.execute('SELECT session FROM chat_demonstrations WHERE message=? AND conversation=?',(message['id'],ident))]
            return result
    def rename(self, ident, title):
        with self.connect() as db:
            db.execute('UPDATE conversations SET title=? WHERE id=?', (title, ident))
    def set_level(self, ident, teaching_level):
        with self.connect() as db:
            db.execute("UPDATE conversations SET teaching_level=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?", (teaching_level, ident))
    def add(self, ident, role, content, status='complete', finish_reason='stop', images=(), *, model=None):
        with self.connect() as db:
            if role == 'user':
                count = db.execute("SELECT count(*) FROM messages WHERE conversation_id=? AND role='user'", (ident,)).fetchone()[0]
                if count == 0:
                    db.execute('UPDATE conversations SET title=? WHERE id=?', (' '.join(content.split())[:64], ident))
            cursor=db.execute('INSERT INTO messages(conversation_id,role,content,status,finish_reason,model) VALUES (?,?,?,?,?,?)', (ident, role, content, status, finish_reason, model))
            for image_id in images:
                updated=db.execute('UPDATE image_attachments SET message_id=? WHERE id=? AND conversation_id=? AND message_id IS NULL',(cursor.lastrowid,image_id,ident))
                if updated.rowcount!=1:raise ValueError('Attachment unavailable or already used')
            db.execute("UPDATE conversations SET updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?", (ident,))

        return cursor.lastrowid

    def attach_image(self, ident, data, width, height):
        key=str(uuid4())
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT count(*) FROM image_attachments WHERE conversation_id=?',(ident,)).fetchone()[0]>=30:
                raise ValueError('Conversation image capacity reached')
            if db.execute('SELECT coalesce(sum(length(data)),0) FROM image_attachments').fetchone()[0]+len(data)>128*1024*1024:
                raise ValueError('Image storage capacity reached')
            db.execute('INSERT INTO image_attachments VALUES (?,?,NULL,?,?,?)',(key,ident,data,width,height))
        return key
    def image(self, ident, key):
        with self.connect() as db:
            return db.execute('SELECT * FROM image_attachments WHERE conversation_id=? AND id=?',(ident,key)).fetchone()

    def append_lesson_note(self, tool_id, source, section_index, note):
        from .lesson_progress import HISTORY_LIMIT, HistoryFull
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            count = db.execute('SELECT count(*) FROM lesson_notes').fetchone()[0]
            if count >= HISTORY_LIMIT:
                raise HistoryFull()
            cursor = db.execute(
                'INSERT INTO lesson_notes(tool_id, source, section_index, note) VALUES (?,?,?,?)',
                (tool_id, source, section_index, note))
            row = db.execute('SELECT * FROM lesson_notes WHERE id=?', (cursor.lastrowid,)).fetchone()
            return dict(row)

    def lesson_notes(self, tool_id=None, limit=50):
        with self.connect() as db:
            if tool_id is None:
                rows = db.execute('SELECT * FROM lesson_notes ORDER BY id DESC LIMIT ?', (int(limit),))
            else:
                rows = db.execute(
                    'SELECT * FROM lesson_notes WHERE tool_id=? ORDER BY id DESC LIMIT ?',
                    (tool_id, int(limit)))
            return [dict(row) for row in rows]

    def lesson_study_state(self, tool_id=None):
        with self.connect() as db:
            if tool_id is None:
                rows = db.execute('SELECT * FROM lesson_study_state ORDER BY tool_id')
            else:
                rows = db.execute(
                    'SELECT * FROM lesson_study_state WHERE tool_id=? ORDER BY source',
                    (tool_id,))
            return [dict(row) for row in rows]

    def lesson_activity(self, tool_id=None, limit=50):
        with self.connect() as db:
            if tool_id is None:
                rows = db.execute('SELECT * FROM lesson_activity ORDER BY id DESC LIMIT ?', (int(limit),))
            else:
                rows = db.execute(
                    'SELECT * FROM lesson_activity WHERE tool_id=? ORDER BY id DESC LIMIT ?',
                    (tool_id, int(limit)))
            return [dict(row) for row in rows]

    def record_lesson_visit(self, tool_id, source, kind):
        """Update the one reading-log row and append an event when the log has room.

        The activity table is never trimmed. When it is full the current status
        still updates and the caller is told the new event was not appended.
        """
        from .lesson_progress import ACTIVITY_LIMIT
        if source != 'kali_curriculum':
            raise ValueError('Only the simulated curriculum keeps a reading log')
        if kind not in {'opened', 'reviewed'}:
            raise ValueError('Unknown reading-log event')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = db.execute("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')").fetchone()[0]
            current = db.execute(
                'SELECT * FROM lesson_study_state WHERE tool_id=? AND source=?',
                (tool_id, source)).fetchone()
            if current is None:
                open_count = 1
                reviewed_at = now if kind == 'reviewed' else None
                db.execute(
                    '''INSERT INTO lesson_study_state
                       (tool_id, source, opened_at, last_opened_at, open_count, reviewed_at)
                       VALUES (?,?,?,?,?,?)''',
                    (tool_id, source, now, now, open_count, reviewed_at))
            elif kind == 'opened':
                db.execute(
                    '''UPDATE lesson_study_state
                       SET opened_at=?, last_opened_at=?, open_count=?
                       WHERE tool_id=? AND source=?''',
                    (current['opened_at'] or now, now, int(current['open_count']) + 1, tool_id, source))
            else:
                opened_at = current['opened_at'] or now
                open_count = int(current['open_count'])
                if current['opened_at'] is None:
                    open_count = max(open_count, 1)
                db.execute(
                    '''UPDATE lesson_study_state
                       SET opened_at=?, last_opened_at=?, open_count=?, reviewed_at=?
                       WHERE tool_id=? AND source=?''',
                    (opened_at, current['last_opened_at'] or now, open_count, now, tool_id, source))
            logged = db.execute('SELECT count(*) FROM lesson_activity').fetchone()[0] < ACTIVITY_LIMIT
            if logged:
                db.execute(
                    'INSERT INTO lesson_activity(tool_id, source, kind, created_at) VALUES (?,?,?,?)',
                    (tool_id, source, kind, now))
            row = db.execute(
                'SELECT * FROM lesson_study_state WHERE tool_id=? AND source=?',
                (tool_id, source)).fetchone()
            return dict(row), logged

    def delete_conversation(self, ident):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM conversations WHERE id=?',(ident,)).fetchone():return False
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chat_demonstrations'").fetchone():
                for row in db.execute('SELECT session FROM chat_demonstrations WHERE conversation=?',(ident,)).fetchall():
                    db.execute("UPDATE supervised_sessions SET state='STOPPED',owner='HUMAN',approved='',expiry=0 WHERE id=?",(row['session'],))
                    db.execute('DELETE FROM chat_demo_updates WHERE session=?',(row['session'],))
                db.execute('DELETE FROM chat_demonstrations WHERE conversation=?',(ident,))
            # Attachments have one conversation owner in the current schema;
            # never garbage-collect by matching bytes or another owner's ID.
            db.execute('DELETE FROM image_attachments WHERE conversation_id=?',(ident,))
            db.execute('DELETE FROM messages WHERE conversation_id=?',(ident,))
            db.execute('DELETE FROM conversations WHERE id=?',(ident,))
        return True
