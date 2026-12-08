"""SQLite research history for Phase 3 (its own file next to the app database; schema versioned by PRAGMA user_version).

All queries are parameterised; table and column names are fixed strings. History is append-only (triggers abort UPDATE and DELETE).
Caps stop growth without deleting anything. Reading never creates the file.
"""
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA_VERSION = 1
MAX_DOCUMENTS = 200
MAX_CHUNKS = 3000
MAX_HISTORY = 5000
MAX_SUMMARIES = 2000
MAX_CLAIM_RESULTS = 20000


class ResearchFull(Exception):
    """A reviewed cap was reached. Nothing was deleted."""


class SchemaTooNew(Exception):
    pass


_SCHEMA = '''
CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY, title TEXT NOT NULL, file TEXT NOT NULL,
    doc_sha256 TEXT NOT NULL UNIQUE, norm_sha256 TEXT NOT NULL,
    topic TEXT NOT NULL, topic_score INTEGER NOT NULL, topic_confidence TEXT NOT NULL, topic_matched TEXT NOT NULL,
    near_dup_of TEXT, near_dup_similarity REAL,
    n_chunks INTEGER NOT NULL, n_lines INTEGER NOT NULL,
    ingested_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
CREATE TABLE IF NOT EXISTS chunks (
    chunk_id TEXT PRIMARY KEY, doc_id TEXT NOT NULL REFERENCES documents(doc_id),
    ord INTEGER NOT NULL, section TEXT NOT NULL, line_start INTEGER NOT NULL, line_end INTEGER NOT NULL,
    text TEXT NOT NULL, chunk_sha256 TEXT NOT NULL, norm_sha256 TEXT NOT NULL, norm_text TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS chunks_doc ON chunks(doc_id, ord);
CREATE INDEX IF NOT EXISTS chunks_norm ON chunks(norm_sha256);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL,
    created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
CREATE TRIGGER IF NOT EXISTS history_no_update BEFORE UPDATE ON history BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS history_no_delete BEFORE DELETE ON history BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
CREATE TABLE IF NOT EXISTS summaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT, summary_hash TEXT NOT NULL, claim_count INTEGER NOT NULL,
    facts INTEGER NOT NULL, uncertain INTEGER NOT NULL, unsupported INTEGER NOT NULL, body TEXT NOT NULL,
    created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
CREATE TABLE IF NOT EXISTS claim_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT, summary_id INTEGER NOT NULL REFERENCES summaries(id),
    claim TEXT NOT NULL, verdict TEXT NOT NULL CHECK(verdict IN ('supported','uncertain','unsupported')),
    topic TEXT NOT NULL, reasons TEXT NOT NULL, evidence TEXT NOT NULL);
'''


class ResearchDB:
    def __init__(self, path):
        self.path = str(path)

    def exists(self):
        return Path(self.path).is_file()

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            yield db

    def initialize(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version > SCHEMA_VERSION:
                raise SchemaTooNew('The research database is newer than this application understands.')
            db.executescript(_SCHEMA)
            db.execute('PRAGMA user_version=%d' % SCHEMA_VERSION)  # an integer constant, never user input

    def schema_version(self):
        if not self.exists():
            return None
        with self.connect() as db:
            return db.execute('PRAGMA user_version').fetchone()[0]

    # ---- writes ----
    def add_history(self, event, subject, detail=None):
        with self.connect() as db:
            if db.execute('SELECT COUNT(*) FROM history').fetchone()[0] >= MAX_HISTORY:
                raise ResearchFull('Research history is full.')
            db.execute('INSERT INTO history(event, subject, detail) VALUES (?,?,?)', (event, str(subject)[:80], json.dumps(detail or {}, sort_keys=True)[:2000]))

    def has_history(self, event, subject, detail=None):
        with self.connect() as db:
            return db.execute('SELECT 1 FROM history WHERE event=? AND subject=? AND detail=? LIMIT 1',
                              (event, str(subject)[:80], json.dumps(detail or {}, sort_keys=True)[:2000])).fetchone() is not None

    def add_document(self, doc, chunks):
        with self.connect() as db:
            if db.execute('SELECT COUNT(*) FROM documents').fetchone()[0] >= MAX_DOCUMENTS:
                raise ResearchFull('The document table is full.')
            if db.execute('SELECT COUNT(*) FROM chunks').fetchone()[0] + len(chunks) > MAX_CHUNKS:
                raise ResearchFull('The chunk table is full.')
            db.execute('''INSERT INTO documents(doc_id,title,file,doc_sha256,norm_sha256,topic,topic_score,topic_confidence,topic_matched,
                          near_dup_of,near_dup_similarity,n_chunks,n_lines) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                       (doc['doc_id'], doc['title'], doc['file'], doc['doc_sha256'], doc['norm_sha256'], doc['topic'], doc['topic_score'],
                        doc['topic_confidence'], json.dumps(doc['topic_matched']), doc.get('near_dup_of'), doc.get('near_dup_similarity'),
                        len(chunks), doc['n_lines']))
            db.executemany('''INSERT INTO chunks(chunk_id,doc_id,ord,section,line_start,line_end,text,chunk_sha256,norm_sha256,norm_text)
                              VALUES (?,?,?,?,?,?,?,?,?,?)''',
                           [(c['chunk_id'], doc['doc_id'], c['ord'], c['section'], c['line_start'], c['line_end'], c['text'], c['chunk_sha256'],
                             c['norm_sha256'], c.get('norm_text', '')) for c in chunks])

    def add_summary(self, summary, results):
        with self.connect() as db:
            if db.execute('SELECT COUNT(*) FROM summaries').fetchone()[0] >= MAX_SUMMARIES:
                raise ResearchFull('The summary table is full.')
            if db.execute('SELECT COUNT(*) FROM claim_results').fetchone()[0] + len(results) > MAX_CLAIM_RESULTS:
                raise ResearchFull('The claim table is full.')
            cur = db.execute('INSERT INTO summaries(summary_hash,claim_count,facts,uncertain,unsupported,body) VALUES (?,?,?,?,?,?)',
                             (summary['summary_hash'], summary['claims_total'], len(summary['facts']), len(summary['uncertain']),
                              len(summary['unsupported']), json.dumps(summary, sort_keys=True)))
            db.executemany('INSERT INTO claim_results(summary_id,claim,verdict,topic,reasons,evidence) VALUES (?,?,?,?,?,?)',
                           [(cur.lastrowid, r['claim'], r['verdict'], r['topic'], json.dumps(r['reasons']), json.dumps(r['evidence'], sort_keys=True))
                            for r in results])
            return cur.lastrowid

    # ---- reads (never create the file) ----
    def _rows(self, sql, params=()):
        if not self.exists():
            return []
        with self.connect() as db:
            return [dict(r) for r in db.execute(sql, params).fetchall()]

    def documents(self):
        rows = self._rows('SELECT * FROM documents ORDER BY ingested_at, doc_id')
        for row in rows:
            row['topic_matched'] = json.loads(row['topic_matched'])
        return rows

    def document(self, doc_id):
        rows = [r for r in self.documents() if r['doc_id'] == doc_id]
        return rows[0] if rows else None

    def document_by_hash(self, digest):
        rows = self._rows('SELECT * FROM documents WHERE doc_sha256=?', (digest,))
        return rows[0] if rows else None

    def chunks(self, doc_id=None):
        if doc_id is None:
            return self._rows('SELECT * FROM chunks ORDER BY doc_id, ord')
        return self._rows('SELECT * FROM chunks WHERE doc_id=? ORDER BY ord', (doc_id,))

    def chunk_overlap(self, doc_id):
        """{other doc id: number of chunks with identical normalised text} for one document."""
        rows = self._rows('''SELECT b.doc_id AS other, COUNT(*) AS n FROM chunks a JOIN chunks b ON a.norm_sha256=b.norm_sha256 AND a.doc_id<>b.doc_id
                             WHERE a.doc_id=? GROUP BY b.doc_id ORDER BY b.doc_id''', (doc_id,))
        return {r['other']: r['n'] for r in rows}

    def history(self, limit=50):
        return self._rows('SELECT id,event,subject,detail,created_at FROM history ORDER BY id DESC LIMIT ?', (int(limit),))

    def summaries(self, limit=20):
        return self._rows('SELECT id,summary_hash,claim_count,facts,uncertain,unsupported,created_at FROM summaries ORDER BY id DESC LIMIT ?', (int(limit),))

    def summary(self, summary_id):
        rows = self._rows('SELECT id,body,created_at FROM summaries WHERE id=?', (int(summary_id),))
        if not rows:
            return None
        body = json.loads(rows[0]['body'])
        body['id'] = rows[0]['id']
        body['created_at'] = rows[0]['created_at']
        return body

    def topic_history(self):
        """Per topic: documents ingested, claims checked, last activity. A mix of OBSERVED counts; the topic names are HEURISTIC."""
        topics = {}
        for row in self._rows('SELECT topic, COUNT(*) AS n, MAX(ingested_at) AS last FROM documents GROUP BY topic'):
            topics[row['topic']] = {'topic': row['topic'], 'documents': row['n'], 'claims_checked': 0, 'last_activity': row['last']}
        for row in self._rows('''SELECT c.topic AS topic, COUNT(*) AS n, MAX(s.created_at) AS last FROM claim_results c
                                 JOIN summaries s ON s.id=c.summary_id GROUP BY c.topic'''):
            item = topics.setdefault(row['topic'], {'topic': row['topic'], 'documents': 0, 'claims_checked': 0, 'last_activity': row['last']})
            item['claims_checked'] = row['n']
            item['last_activity'] = max(filter(None, (item['last_activity'], row['last'])))
        return sorted(topics.values(), key=lambda t: (t['last_activity'] or '', t['topic']), reverse=True)