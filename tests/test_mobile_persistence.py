import concurrent.futures
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mycyberai.mobile_companion.storage import MobileStorageManager
from mycyberai.mobile_companion.adapter import attach_mobile_companion_to_app

class MobilePersistence(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.path=Path(self.temp.name)/'app.sqlite3'
    def manager(self,profile_id='local_companion_user'):
        service=MobileStorageManager(db_path=self.path,profile_id=profile_id)
        self.addCleanup(service.close)
        return service
    def sql(self, statement, parameters=(), *, fetch=False):
        with closing(sqlite3.connect(self.path)) as connection, connection, closing(connection.cursor()) as cursor:
            cursor.execute(statement,parameters)
            return cursor.fetchone() if fetch else None
    def test_recreation_updates_multiple_lessons_and_bookmarks(self):
        s=self.manager();s.mark_lesson_started('one');s.record_quiz_score('one',73);s.toggle_bookmark('one')
        s.mark_lesson_started('two');s.record_quiz_score('one',96);s.record_exercise_completed('fixture')
        restored=self.manager();self.assertEqual(restored.get_resume_lesson_id(),'two');self.assertEqual(restored.profile.progress_map['one'].quiz_score_percent,96)
        self.assertTrue(restored.profile.progress_map['one'].is_bookmarked);self.assertEqual(restored.profile.completed_exercise_ids,['fixture'])
    def test_stale_instances_merge_and_profiles_remain_isolated(self):
        a,b=self.manager(),self.manager();a.mark_lesson_started('one');b.toggle_bookmark('two')
        self.assertEqual(set(a.profile.progress_map),{'one','two'});self.assertFalse(self.manager('other').profile.progress_map)
        before=self.manager('other').profile.model_dump();self.assertFalse(self.manager('other').import_profile_bundle(a.export_profile_bundle()))
        self.assertEqual(self.manager('other').profile.model_dump(),before)
    def test_failed_transaction_rolls_back_and_invalid_update_is_atomic(self):
        s=self.manager();s.record_quiz_score('one',73)
        self.sql("CREATE TRIGGER fail_mobile BEFORE UPDATE ON mobile_learning_profiles BEGIN SELECT RAISE(ABORT,'injected commit failure'); END")
        with self.assertRaises(sqlite3.DatabaseError):s.record_quiz_score('one',99)
        self.assertEqual(self.manager().profile.progress_map['one'].quiz_score_percent,73)
        self.sql('DROP TRIGGER fail_mobile')
        with self.assertRaises(ValueError):s.update_progress('new','completed',999)
        self.assertNotIn('new',s.profile.progress_map)
    def test_corrupted_and_unknown_schema_rows_are_preserved(self):
        self.manager().mark_lesson_started('one')
        for version,payload,checksum in [(99,'{}','invented'),(1,'{truncated','invented')]:
            self.sql('UPDATE mobile_learning_profiles SET schema_version=?,payload=?,checksum=?',(version,payload,checksum))
            s=self.manager()
            with self.assertRaises(ValueError):s.profile
            with self.assertRaises(ValueError):s.toggle_bookmark('one')
            self.assertEqual(self.sql('SELECT schema_version,payload,checksum FROM mobile_learning_profiles',fetch=True),(version,payload,checksum))
    def test_parallel_managers_preserve_all_updates(self):
        self.manager()
        def update(i):
            s=self.manager();s.record_quiz_score('lesson-'+str(i),80+i);s.toggle_bookmark('lesson-'+str(i))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(update,range(12)))
        self.assertEqual(len(self.manager().profile.progress_map),12);self.assertEqual(len(self.manager().get_bookmarked_lesson_ids()),12)
    def test_adapter_restart_isolation_and_corruption_errors(self):
        def app(path):
            a=FastAPI();attach_mobile_companion_to_app(a,db_path=path);self.addCleanup(a.state.mobile_storage.close);return a
        first=TestClient(app(self.path));self.assertEqual(first.post('/api/mobile/profile/progress',json={'lesson_id':'one','status':'in_progress','quiz_score_percent':91}).status_code,200)
        second=TestClient(app(self.path));self.assertEqual(second.get('/api/mobile/profile').json()['progress_map']['one']['quiz_score_percent'],91)
        self.assertEqual(second.post('/api/mobile/profile/progress',json={'lesson_id':'two','status':'completed','quiz_score_percent':999}).status_code,422)
        self.assertNotIn('two',second.get('/api/mobile/profile').json()['progress_map'])
        first.post('/api/mobile/sync/toggle',json={'enabled':True});self.assertFalse(second.get('/api/mobile/sync/status').json()['sync_enabled'])
        self.assertFalse(TestClient(app(Path(self.temp.name)/'other.sqlite3')).get('/api/mobile/profile').json()['progress_map'])
        self.sql("UPDATE mobile_learning_profiles SET checksum='corrupted'")
        self.assertEqual(second.get('/api/mobile/profile').status_code,503)
