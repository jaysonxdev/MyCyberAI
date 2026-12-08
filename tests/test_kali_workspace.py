import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.kali_workspace import BrowserFixture, approved_url, diagnostic_result

class KaliWorkspaceTests(unittest.TestCase):
    def test_failure_classification_never_claims_verification(self):
        for code in ('host_key_mismatch','authentication_failed','timeout','disconnected','ok'):
            d=diagnostic_result(code);self.assertIsNone(d['last_verified_at']);self.assertEqual(d['ssh_transport'],'DISCONNECTED')
            self.assertEqual(d['evidence'],'OFFLINE_CLASSIFICATION')

    def test_url_scope_and_redirect_denial(self):
        self.assertTrue(approved_url('https://www.kali.org/docs/'))
        for url in ('http://127.0.0.1','http://169.254.169.254','https://192.168.1.1','file:///etc/passwd','https://www.kali.org.evil/docs/','https://www.kali.org/docs/?x=1','https://user@www.kali.org/docs/'):
            self.assertFalse(approved_url(url))
        with self.assertRaises(ValueError):BrowserFixture(lambda *a:None).redirect('https://www.kali.org/docs/')

    def test_stop_and_audit_failure(self):
        records=[];f=BrowserFixture(lambda *a:records.append(a));generation=f.start(True,'https://www.kali.org/docs/')
        self.assertEqual(f.observe(generation)['label'],'SIMULATED');f.stop()
        with self.assertRaises(ValueError):f.observe(generation)
        f.audit=lambda *a:(_ for _ in ()).throw(OSError('unavailable'))
        with self.assertRaises(OSError):f.start(True,'https://www.kali.org/docs/')
        self.assertEqual(f.state,'DISCONNECTED')
        f.state='OBSERVATION_ONLY'
        with self.assertRaises(OSError):f.stop()
        self.assertEqual(f.state,'DISCONNECTED')

    def test_routes_block_without_spawn_even_if_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Settings(database=str(Path(tmp)/'test.db'),kali_ssh_enabled=True))
            with TestClient(app) as c,patch.object(app.state.knowledge.ssh,'connect') as connect:
                d=c.get('/api/kali-workspace/status').json();self.assertEqual(d['connection']['evidence'],'CONFIGURATION_ONLY')
                self.assertIsNone(d['connection']['last_verified_at'])
                self.assertEqual(c.post('/api/kali-workspace/connection/check',json={}).status_code,403)
                self.assertEqual(c.post('/api/kali-workspace/browser/session',json={'consent':True,'destination':'https://www.kali.org/docs/'}).status_code,403)
                self.assertEqual(c.post('/api/kali-workspace/browser/session',json={'consent':False}).status_code,403)
                connect.assert_not_called()
                self.assertEqual(c.post('/api/kali-workspace/disconnect',json={}).json()['state'],'DISCONNECTED')
                audit=c.get('/api/kali-workspace/status').json()['audit'];self.assertEqual(len(audit),4)
                with app.state.store.connect() as db:
                    with self.assertRaises(Exception):db.execute('DELETE FROM browser_interface_audit')
