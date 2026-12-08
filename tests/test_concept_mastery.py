import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai import concept_mastery as cm
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.storage import Store
from test_app import FakeModel


class StateTests(unittest.TestCase):
    def test_state_rules(self):
        self.assertEqual(cm.state_of([]), 'not_started')
        self.assertEqual(cm.state_of(['lesson_viewed', 'lesson_viewed']), 'in_progress')
        self.assertEqual(cm.state_of(['lesson_viewed', 'quiz_correct']), 'understood')
        self.assertEqual(cm.state_of(['quiz_incorrect']), 'confused')
        self.assertEqual(cm.state_of(['quiz_correct', 'reteach_requested']), 'confused')
        self.assertEqual(cm.state_of(['reteach_requested', 'quiz_correct']), 'understood')
        self.assertEqual(cm.state_of(['quiz_incorrect', 'lesson_viewed']), 'confused')


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(str(Path(self.temp.name) / 'm.sqlite3'))
        self.store.initialize()

    def tearDown(self):
        self.temp.cleanup()

    def test_nothing_started_recommends_first_curriculum_topic(self):
        p = cm.progress(self.store)
        self.assertEqual([t['state'] for t in p['topics']], ['not_started'] * len(cm.curriculum()))
        self.assertEqual(p['summary']['not_started'], len(cm.curriculum()))
        self.assertEqual(len(cm.curriculum()), 17)
        n = cm.recommend_next(self.store)
        self.assertEqual((n['topic'], n['reason'], n['action']), ('linux', 'START_NEXT', 'start'))
        self.assertEqual([p['graded'], p['mastery_claimed'], p['execution_enabled']], [False] * 3)

    def test_recommendation_order_confused_then_in_progress_then_next(self):
        cm.record(self.store, 'linux', 'quiz_correct')
        self.assertEqual(cm.recommend_next(self.store)['topic'], 'networking')
        cm.record(self.store, 'python', 'lesson_viewed')
        self.assertEqual((cm.recommend_next(self.store)['topic'], cm.recommend_next(self.store)['reason']), ('python', 'CONTINUE_IN_PROGRESS'))
        cm.record(self.store, 'web', 'reteach_requested')
        n = cm.recommend_next(self.store)
        self.assertEqual((n['topic'], n['reason'], n['action']), ('web', 'REVIEW_CONFUSED', 'review'))
        cm.record(self.store, 'web', 'quiz_correct')
        self.assertEqual(cm.recommend_next(self.store)['topic'], 'python')

    def test_all_understood(self):
        for topic, _ in cm.curriculum():
            cm.record(self.store, topic, 'quiz_correct')
        n = cm.recommend_next(self.store)
        self.assertEqual((n['topic'], n['reason']), (None, 'ALL_UNDERSTOOD'))

    def test_rejects_unknown_topic_and_event(self):
        for topic, event in (('nonsense', 'lesson_viewed'), ('linux', 'graded_a'), ('linux', 'x.x')):
            with self.assertRaises(ValueError):
                cm.record(self.store, topic, event)

    def test_append_only_triggers(self):
        import sqlite3
        cm.record(self.store, 'linux', 'lesson_viewed')
        with self.store.connect() as db:
            for sql in ('UPDATE concept_events SET event="quiz_correct"', 'DELETE FROM concept_events'):
                with self.assertRaises(sqlite3.DatabaseError):
                    db.execute(sql)
        self.assertEqual(cm.progress(self.store)['topics'][0]['views'], 1)

    def test_columns_hold_no_personal_data(self):
        cm.ensure(self.store)
        with self.store.connect() as db:
            self.assertEqual([r['name'] for r in db.execute('PRAGMA table_info(concept_events)')], ['id', 'topic', 'event', 'created_at'])

    def test_event_cap(self):
        with self.store.connect() as db:
            cm.ensure(self.store)
            db.executemany('INSERT INTO concept_events(topic,event) VALUES (?,?)', [('linux', 'lesson_viewed')] * cm.MAX_EVENTS)
        with self.assertRaises(cm.EventsFull):
            cm.record(self.store, 'linux', 'lesson_viewed')

    def test_existing_progress_tables_are_untouched(self):
        cm.record(self.store, 'linux', 'quiz_correct')
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM lesson_activity').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM lesson_study_state').fetchone()[0], 0)


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.client = TestClient(create_app(Settings(database=str(Path(self.temp.name) / 'r.sqlite3')), FakeModel()))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def test_routes(self):
        self.assertEqual(self.client.get('/api/concepts/next').json()['topic'], 'linux')
        r = self.client.post('/api/concepts/events', json={'topic': 'linux', 'event': 'reteach_requested'})
        self.assertEqual(r.status_code, 201)
        self.assertFalse(r.json()['mastery_claimed'])
        self.assertEqual(self.client.get('/api/concepts/next').json()['reason'], 'REVIEW_CONFUSED')
        first = self.client.get('/api/concepts/progress').json()['topics'][0]
        self.assertEqual((first['state'], first['reteach_requests']), ('confused', 1))
        self.assertEqual(self.client.post('/api/concepts/events', json={'topic': 'nope', 'event': 'lesson_viewed'}).status_code, 422)
        self.assertEqual(self.client.post('/api/concepts/events', json={'topic': 'linux', 'event': 'bad'}).status_code, 422)
        self.assertEqual(self.client.put('/api/concepts/events', json={}).status_code, 405)


if __name__ == '__main__':
    unittest.main()