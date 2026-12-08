"""Deterministic resource ownership checks; no garbage collection or cleanup suppression."""
import inspect
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from mycyberai.mobile_companion.storage import MobileStorageManager

class Ownership(unittest.TestCase):
    def test_connections_and_cursors_close_on_every_operation(self):
        connections=[];cursors=[];original=sqlite3.connect
        class Cursor(sqlite3.Cursor):
            def __init__(self,*args,**kwargs):
                super().__init__(*args,**kwargs);self.closed=False;cursors.append(self)
            def close(self):
                self.closed=True;return super().close()
        class Connection(sqlite3.Connection):
            def __init__(self,*args,**kwargs):
                super().__init__(*args,**kwargs);self.closed=False
                self.role=next((frame.function for frame in inspect.stack() if frame.filename.endswith('mobile_companion\\storage.py') or frame.filename.endswith('mobile_companion/storage.py')),'unknown')
                connections.append(self)
            def cursor(self,*args,**kwargs):
                kwargs['factory']=Cursor;return super().cursor(*args,**kwargs)
            def execute(self,*args,**kwargs):return self.cursor().execute(*args,**kwargs)
            def close(self):
                self.closed=True;return super().close()
        def connect(*args,**kwargs):return original(*args,**kwargs,factory=Connection)
        with tempfile.TemporaryDirectory() as directory:
            try:
                with patch('sqlite3.connect',connect):
                    store=MobileStorageManager(db_path=Path(directory)/'profile.sqlite3')
                    store.mark_lesson_started('fixture');store.profile
                    with self.assertRaises(ValueError):store.record_quiz_score('fixture',999)
                observed=dict(connections=[dict(role=c.role,closed=c.closed) for c in connections],cursor_closed=[c.closed for c in cursors])
                print('OWNERSHIP '+json.dumps(observed))
            finally:
                # Only this separate diagnostic owns these references; capture BEFORE cleanup.
                for cursor in cursors:
                    if not cursor.closed:cursor.close()
                for connection in connections:
                    if not connection.closed:connection.close()
            self.assertTrue(all(c['closed'] for c in observed['connections']))
            self.assertTrue(all(observed['cursor_closed']))

    def test_service_context_shutdown_releases_windows_file_and_reopens(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'profile.sqlite3'
            with MobileStorageManager(db_path=path) as service:
                service.record_quiz_score('fixture',91)
            service.close()
            with self.assertRaisesRegex(RuntimeError,'closed'):service.profile
            with self.assertRaisesRegex(RuntimeError,'closed'):service.mark_lesson_started('other')
            renamed=path.with_name('renamed.sqlite3');path.rename(renamed)
            with MobileStorageManager(db_path=renamed) as reopened:
                self.assertEqual(reopened.profile.progress_map['fixture'].quiz_score_percent,91)
            renamed.unlink()
            self.assertFalse(renamed.exists())

    def test_exception_interrupt_and_failed_initialization_release_handles(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'profile.sqlite3';service=MobileStorageManager(db_path=path)
            service.record_quiz_score('fixture',73)
            with patch.object(service,'_validated',side_effect=KeyboardInterrupt('injected interruption')):
                with self.assertRaises(KeyboardInterrupt):service.record_quiz_score('fixture',99)
            self.assertEqual(service.profile.progress_map['fixture'].quiz_score_percent,73)
            service.close();path.unlink()
            path.write_bytes(b'corrupted sqlite fixture')
            with self.assertRaises(sqlite3.DatabaseError):MobileStorageManager(db_path=path)
            self.assertEqual(path.read_bytes(),b'corrupted sqlite fixture')
            path.unlink()

    def test_close_waits_for_inflight_transaction_without_stale_handles(self):
        import concurrent.futures
        import threading
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'profile.sqlite3';service=MobileStorageManager(db_path=path)
            entered=threading.Event();release=threading.Event();closing_started=threading.Event()
            original=service._validated
            def validate(text):
                entered.set()
                if not release.wait(5):raise TimeoutError('Test synchronization did not release')
                return original(text)
            def shutdown():
                closing_started.set();service.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                with patch.object(service,'_validated',side_effect=validate):
                    update=pool.submit(service.record_quiz_score,'fixture',91)
                    try:
                        self.assertTrue(entered.wait(5));close=pool.submit(shutdown)
                        self.assertTrue(closing_started.wait(5));self.assertFalse(close.done())
                    finally:release.set()
                    update.result(5);close.result(5)
            with MobileStorageManager(db_path=path) as reopened:
                self.assertEqual(reopened.profile.progress_map['fixture'].quiz_score_percent,91)
            path.unlink()

    def test_app_shutdown_preserves_previous_lifespan_and_closes_store(self):
        from contextlib import asynccontextmanager
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from mycyberai.mobile_companion.adapter import attach_mobile_companion_to_app
        with tempfile.TemporaryDirectory() as directory:
            events=[]
            @asynccontextmanager
            async def original(app):
                events.append('start')
                try:yield
                finally:events.append('stop')
            app=FastAPI(lifespan=original);path=Path(directory)/'profile.sqlite3'
            attach_mobile_companion_to_app(app,db_path=path)
            attach_mobile_companion_to_app(app,db_path=path)
            with TestClient(app) as client:
                self.assertEqual(client.get('/api/mobile/profile').status_code,200)
            self.assertEqual(events,['start','stop'])
            with self.assertRaisesRegex(RuntimeError,'closed'):app.state.mobile_storage.profile
            path.unlink()
