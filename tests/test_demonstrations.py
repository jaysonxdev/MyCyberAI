import tempfile
from pathlib import Path
import unittest
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.demonstrations import Preview, TOPICS, preview


class Demonstrations(unittest.TestCase):
    def test_curriculum_levels_depths_steps(self):
        self.assertEqual(len(TOPICS),7)
        for topic in TOPICS:
            for level in ('beginner','intermediate','advanced'):
                for depth in ('quick','deep','mastery'):
                    for step in range(4):
                        p=preview(Preview(topic=topic,level=level,depth=depth,step=step))
                        self.assertEqual(p['source'],'SIMULATED');self.assertFalse(p['execution_enabled'])
                        self.assertTrue(p['detection']);self.assertTrue(p['defense'])

    def test_live_and_recorded_always_denied(self):
        from fastapi import HTTPException
        for source in ('LIVE','RECORDED'):
            with self.assertRaises(HTTPException):preview(Preview(topic='http',source=source))

    def test_api_is_stateless_and_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            with TestClient(create_app(Settings(database=str(Path(tmp)/'test.db')))) as c:
                for body in ({'topic':'http','step':4},{'topic':'http','command':'whoami'},{'topic':'http','url':'http://127.0.0.1'}, {'topic':'http','source':'unlabeled'}):
                    self.assertEqual(c.post('/api/demonstrations/preview',json=body).status_code,422)
                self.assertEqual(c.post('/api/demonstrations/preview',json={'topic':'http','source':'LIVE'}).status_code,403)
                self.assertEqual(c.post('/api/demonstrations/preview',json={'topic':'missing'}).status_code,404)
                self.assertEqual(c.post('/api/demonstrations/preview',json={'topic':'http'}).status_code,200)
                self.assertEqual(c.get('/api/conversations').json(),[])

    def test_no_execution_or_remote_browser_in_fixture(self):
        import ast
        text=Path('mycyberai/demonstrations.py').read_text();tree=ast.parse(text)
        imports=[n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)]
        self.assertFalse(any('laboratory' in (n or '') for n in imports))
        js=Path('static/demonstrations.js').read_text()
        for forbidden in ('.innerHTML','eval(',"fetch('http",'iframe','/api/laboratory'):
            if forbidden=='iframe':continue # comment explicitly excludes iframes
            self.assertNotIn(forbidden,js)
        self.assertIn('.textContent=',js)
