import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.storage import Store

class ConversationDeletion(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=str(Path(self.tmp.name)/'test.db');self.store=Store(self.path);self.store.initialize()

    def test_transaction_images_and_other_conversation_preserved(self):
        a=self.store.create('teacher')['id'];b=self.store.create('teacher')['id']
        image=self.store.attach_image(a,b'same bytes',1,1);other=self.store.attach_image(b,b'same bytes',1,1)
        self.store.add(a,'user','delete me',images=[image]);self.store.add(b,'user','keep me',images=[other])
        before=self.store.get(b)
        self.assertTrue(self.store.delete_conversation(a));self.assertIsNone(self.store.image(a,image))
        self.assertEqual(self.store.get(b),before);self.assertIsNotNone(self.store.image(b,other))
        self.assertFalse(self.store.delete_conversation(a));self.assertFalse(self.store.delete_conversation("' OR 1=1 --"))

    def test_database_failure_rolls_back_everything(self):
        a=self.store.create('teacher')['id'];image=self.store.attach_image(a,b'fixture',1,1);self.store.add(a,'user','retain',images=[image])
        before=self.store.get(a)
        with self.store.connect() as db:
            db.executescript("CREATE TRIGGER fail_delete BEFORE DELETE ON messages BEGIN SELECT RAISE(ABORT,'fixture failure'); END;")
        with self.assertRaises(sqlite3.DatabaseError):self.store.delete_conversation(a)
        self.assertEqual(self.store.get(a),before);self.assertIsNotNone(self.store.image(a,image))

    def test_api_failures_local_boundary_and_repeat(self):
        app=create_app(Settings(database=self.path))
        with TestClient(app) as c:
            ident=c.post('/api/conversations',json={}).json()['id']
            self.assertEqual(c.delete('/api/conversations/'+ident,headers={'Origin':'https://evil.example'}).status_code,403)
            with patch.object(app.state.store,'delete_conversation',side_effect=sqlite3.OperationalError('SECRET')):
                response=c.delete('/api/conversations/'+ident);self.assertEqual(response.status_code,500);self.assertNotIn('SECRET',response.text)
            self.assertEqual(c.get('/api/conversations/'+ident).status_code,200)
            self.assertEqual(c.delete('/api/conversations/'+ident).status_code,200)
            self.assertEqual(c.delete('/api/conversations/'+ident).status_code,404)

    def test_active_stream_cancelled_before_delete(self):
        started=threading.Event();closed=threading.Event()
        class Slow:
            async def stream(self,messages):
                try:
                    started.set();yield 'partial';await asyncio.sleep(10);yield 'late'
                finally:closed.set()
        with TestClient(create_app(Settings(database=self.path),Slow())) as c:
            ident=c.post('/api/conversations',json={}).json()['id']
            with ThreadPoolExecutor(1) as pool:
                future=pool.submit(c.post,'/api/conversations/'+ident+'/messages',json={'message':'Explain BGP route reflectors'})
                self.assertTrue(started.wait(30))
                result=c.delete('/api/conversations/'+ident)
                self.assertEqual(result.status_code,200);self.assertTrue(closed.is_set())
                try:future.result(timeout=2)
                except Exception:pass # Transport may report cancellation, not a done event.
            self.assertEqual(c.get('/api/conversations/'+ident).status_code,404)
            with self.store.connect() as db:self.assertEqual(db.execute('SELECT count(*) FROM messages').fetchone()[0],0)
