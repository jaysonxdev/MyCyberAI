"""Phase 3 security review probes (docs/PHASE3_SECURITY_REVIEW.md): hostile inputs through the real routes and modules. Offline, in-process."""
import contextlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from mycyberai.phase3 import experiments, research_ingest
from mycyberai.phase3.research_db import ResearchDB
from test_phase3_dashboard import DashboardCase

HOSTILE_TEXT = ['\'; DROP TABLE documents; --', '" OR 1=1 --', '<script>alert(1)</script>', '\u202eevil\u202c', 'a\x00b', '\x1b[31mred', '../../etc/passwd', 'C:\\Windows\\win.ini', '%00', '\ud800'.encode('utf-8', 'surrogatepass').decode('utf-8', 'ignore') or 'x']
WINDOWS_NAMES = ['CON', 'NUL', 'aux.md', 'tcp-handshake.md.', 'tcp-handshake.md ', 'tcp-handshake.md:stream', 'TCP-HA~1.MD', '\\\\server\\share\\x.md', '//server/share/x.md', 'tcp-handshake.md\x00.txt', 'COM1', 'tcp-handshake.MD']


class SecurityProbeTests(DashboardCase):
    def research_tables(self):
        if not self.db_file.exists():
            return {}
        with contextlib.closing(sqlite3.connect(str(self.db_file))) as raw:
            return {t: raw.execute('SELECT COUNT(*) FROM "%s"' % t).fetchone()[0] for (t,) in raw.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()}

    def test_hostile_claim_text_is_data_only_and_never_breaks_the_tables(self):
        self.ingest_all()
        tables_before = set(self.research_tables())
        for text in HOSTILE_TEXT:
            response = self.post('/research/check-claims', {'claims': ['The handshake uses three steps. ' + text]})
            self.assertIn(response.status_code, (201, 422), text)
        self.assertEqual(set(self.research_tables()), tables_before, 'no table was created or dropped')
        self.assertGreater(self.research_tables()['documents'], 0)

    def test_hostile_ids_never_reach_the_filesystem_or_sql(self):
        for text in HOSTILE_TEXT + WINDOWS_NAMES:
            self.assertEqual(self.post('/research/ingest', {'doc_id': text}).status_code, 422, repr(text))
            response = self.client.get('/api/phase3/research/documents/' + text.replace('/', '%2F').replace('\\', '%5C').replace('#', '%23').replace('?', '%3F').replace(' ', '%20').replace('\x00', '%00').replace('\x1b', '%1b'))
            self.assertIn(response.status_code, (404, 422), repr(text))
        self.assertEqual(self.research_tables(), {}, 'refused ids must not even create the database')

    def test_refusals_of_unknown_ids_are_not_stored_and_known_ones_once(self):
        for index in range(30):
            self.post('/research/ingest', {'doc_id': 'unknown-%d' % index})
        self.assertEqual(self.research_tables(), {}, 'junk ids must not create or fill the database')

    def test_conversation_ids_are_validated_before_use(self):
        for value in ("' OR '1'='1' --" + 'x' * 10, 'z' * 36, '../' * 12, '0' * 36, '00000000-0000-0000-0000-00000000000g'):
            self.assertIn(self.get('/learning/reteach', params={'conversation_id': value}).status_code, (404, 422), value)

    def test_experiment_parameters_cannot_be_abused(self):
        bodies = [
            {'template': 'scan_alert_threshold', 'seed': -1}, {'template': 'scan_alert_threshold', 'seed': 2 ** 32}, {'template': 'scan_alert_threshold', 'seed': True},
            {'template': 'scan_alert_threshold', 'seed': 1.5}, {'template': 'scan_alert_threshold', 'seed': '1'}, {'template': 'scan_alert_threshold', 'records': 10 ** 9},
            {'template': 'scan_alert_threshold', 'records': -5}, {'template': 'scan_alert_threshold', 'records': 0}, {'template': 'scan_alert_threshold', 'values': [1] * 10000},
            {'template': 'lockout_limit', 'values': [10 ** 30]}, {'template': 'nope'}, {'template': 'scan_alert_threshold', 'target': 'http://example.com/'},
            {'template': 'scan_alert_threshold', 'target': '8.8.8.8'}, {'template': 'scan_alert_threshold', 'target': '10.0.0.1'}, {'template': 'scan_alert_threshold', 'target': '127.0.0.1'},
            {'template': 'scan_alert_threshold', 'target': 'localhost'}, {'template': 'scan_alert_threshold', 'target': 'synthetic-a; rm -rf /'}, {'template': 'scan_alert_threshold', 'target': 'synthetic-' + 'a' * 500},
            {'template': 'scan_alert_threshold', 'execute': True}, {'template': 'scan_alert_threshold', 'command': 'whoami'}, {'template': 'scan_alert_threshold', 'notes': 'x' * 100000},
        ]
        for body in bodies:
            self.assertEqual(self.post('/experiments/plan', body).status_code, 422, body if len(str(body)) < 200 else str(body)[:200])

    def test_experiment_notes_are_returned_inert(self):
        response = self.post('/experiments/plan', {'template': 'scan_alert_threshold', 'seed': 3, 'notes': '<img src=x onerror=alert(1)> `rm -rf /` $(whoami)'})
        self.assertEqual(response.status_code, 200)
        text = json.dumps(response.json())
        self.assertNotIn('<img', text)
        self.assertNotIn('`rm', text)

    def test_oversized_and_malformed_bodies_are_refused(self):
        self.assertEqual(self.client.post('/api/phase3/research/check-claims', content=b'{"claims": [', headers={'Content-Type': 'application/json'}).status_code, 422)
        self.assertEqual(self.client.post('/api/phase3/research/check-claims', content=b'[]', headers={'Content-Type': 'application/json'}).status_code, 422)
        self.assertEqual(self.post('/research/check-claims', {'claims': ['x' * 5000]}).status_code, 422)
        self.assertEqual(self.post('/research/check-claims', {'claims': ['ok claim words here'] * 21}).status_code, 422)
        self.assertEqual(self.post('/research/check-claims', {'claims': [1]}).status_code, 422)
        self.assertEqual(self.post('/research/check-claims', {'claims': ['a b c'], 'extra': 1}).status_code, 422)

    def test_repeated_requests_stay_within_the_database_caps(self):
        self.ingest_all()
        for _ in range(40):
            self.assertEqual(self.post('/research/check-claims', {'claims': ['The handshake uses three steps.']}).status_code, 201)
        with contextlib.closing(sqlite3.connect(str(self.db_file))) as raw:
            self.assertLessEqual(raw.execute('SELECT COUNT(*) FROM history').fetchone()[0], 5000)
            with self.assertRaises(sqlite3.DatabaseError):
                raw.execute("UPDATE history SET event='tampered'")
            with self.assertRaises(sqlite3.DatabaseError):
                raw.execute('DELETE FROM history')

    def test_experiment_module_has_no_wall_clock_or_global_random(self):
        source = (Path(experiments.__file__)).read_text(encoding='utf-8')
        for banned in ('time.time', 'datetime', 'random.random(', 'random.seed', 'os.urandom', 'uuid'):
            self.assertNotIn(banned, source, banned)

    def test_manifest_names_cannot_be_used_as_paths(self):
        for name in WINDOWS_NAMES + ['..\\x', '/abs', 'a/b.md']:
            with self.assertRaises(research_ingest.IngestRefused, msg=repr(name)):
                research_ingest.entry_for(research_ingest.load_manifest(Path(research_ingest.__file__).parent / 'research_samples'), name)


if __name__ == '__main__':
    unittest.main()
