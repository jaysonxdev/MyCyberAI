import tempfile
from pathlib import Path
import unittest
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings

ORIGIN='http://localhost:3000'

class RestrictedCORS(unittest.TestCase):
    def client(self,origins=(),credentials=False):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        c=TestClient(create_app(Settings(database=str(Path(tmp.name)/'test.db'),cors_origins=origins,cors_credentials=credentials)),base_url='http://127.0.0.1:8000')
        c.__enter__();self.addCleanup(c.__exit__,None,None,None);return c

    def test_default_denial_and_same_origin(self):
        c=self.client()
        self.assertEqual(c.post('/api/conversations',json={},headers={'Origin':'http://127.0.0.1:8000'}).status_code,201)
        self.assertEqual(c.post('/api/conversations',json={},headers={'Origin':ORIGIN}).status_code,403)
        self.assertEqual(c.get('/',headers={'Sec-Fetch-Site':'cross-site'}).status_code,403)

    def test_exact_approved_and_rejected_origins(self):
        c=self.client((ORIGIN,'http://127.0.0.1:3000'))
        for origin in (ORIGIN,'http://127.0.0.1:3000'):
            r=c.post('/api/conversations',json={},headers={'Origin':origin,'Sec-Fetch-Site':'cross-site'})
            self.assertEqual(r.status_code,201);self.assertEqual(r.headers['access-control-allow-origin'],origin)
            self.assertNotIn('access-control-allow-credentials',r.headers)
        for origin in ('null','','https://evil.example','http://localhost:3001','http://evil.localhost:3000',ORIGIN+'/',ORIGIN+', https://evil.example'):
            r=c.post('/api/conversations',json={},headers={'Origin':origin});self.assertEqual(r.status_code,403)
            self.assertNotIn('access-control-allow-origin',r.headers)

    def test_preflight_method_header_bounds(self):
        c=self.client((ORIGIN,));headers={'Origin':ORIGIN,'Access-Control-Request-Method':'PATCH','Access-Control-Request-Headers':'content-type,authorization'}
        r=c.options('/api/conversations/id',headers=headers);self.assertEqual(r.status_code,200)
        self.assertEqual(r.headers['access-control-allow-origin'],ORIGIN)
        for field,value in [('Access-Control-Request-Method','PUT'),('Access-Control-Request-Headers','X-Unapproved')]:
            self.assertEqual(c.options('/api/conversations',headers={**headers,field:value}).status_code,400)
        self.assertEqual(c.options('/api/conversations',headers={**headers,'Origin':'null'}).status_code,403)

    def test_credentials_explicit_no_wildcard(self):
        c=self.client((ORIGIN,),True)
        r=c.get('/api/conversations',headers={'Origin':ORIGIN,'Cookie':'untrusted=fixture'})
        self.assertEqual(r.headers['access-control-allow-origin'],ORIGIN);self.assertEqual(r.headers['access-control-allow-credentials'],'true')
        self.assertIn('Origin',r.headers['vary'])

    def test_origin_is_not_authorization_or_host_override(self):
        c=self.client((ORIGIN,))
        # Disabled live demo remains forbidden, even with an invented bearer token.
        r=c.post('/api/demonstrations/preview',json={'topic':'http','source':'LIVE'},headers={'Origin':ORIGIN,'Authorization':'Bearer not-a-permission'})
        self.assertEqual(r.status_code,403);self.assertEqual(r.headers['access-control-allow-origin'],ORIGIN)
        self.assertEqual(c.get('/',headers={'Origin':ORIGIN,'Host':'evil.example'}).status_code,403)
        self.assertEqual(c.get('/',headers=[('Origin',ORIGIN),('Origin','null')]).status_code,403)

    def test_invalid_configuration_rejected(self):
        for origin in ('*','null','https://*.localhost:3000','http://localhost:3000/path','http://user@localhost:3000','http://127.0.0.2:3000','http://localhost:99999','http://localhost:0','http://localhost:03000','http://localhost:3000?x=1'):
            with self.subTest(origin=origin),self.assertRaises(ValueError):Settings(cors_origins=(origin,))

    def test_external_link_home_navigation_only(self):
        c=self.client()
        headers={'Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document'}
        self.assertEqual(c.get('/?utm_source=chatgpt.com',headers=headers).status_code,200)
        self.assertEqual(c.get('/api/conversations',headers=headers).status_code,403)
        self.assertEqual(c.post('/',headers=headers).status_code,403)
        self.assertEqual(c.get('/',headers={**headers,'Sec-Fetch-Dest':'iframe'}).status_code,403)
        self.assertEqual(c.get('/',headers={**headers,'Origin':'https://evil.example'}).status_code,403)
        self.assertEqual(c.get('/',headers={**headers,'Host':'evil.example'}).status_code,403)

    def test_referer_fallback_and_same_site_not_same_origin(self):
        c=self.client()
        for headers in ({'Referer':'https://evil.example/form'},
                        {'Referer':'http://localhost:3000/form'},
                        {'Sec-Fetch-Site':'same-site'},
                        {'Sec-Fetch-Site':'same-origin'},
                        {'Sec-Fetch-Site':'none'}):
            self.assertEqual(c.post('/api/conversations',json={},headers=headers).status_code,403)
        self.assertEqual(c.get('/api/conversations').json(),[])
        self.assertEqual(c.get('/api/conversations',headers={'Sec-Fetch-Site':'same-site'}).status_code,403)
        self.assertEqual(c.post('/api/conversations',json={},headers={'Referer':'http://127.0.0.1:8000/','Sec-Fetch-Site':'same-origin'}).status_code,201)

    def test_malformed_and_duplicate_provenance(self):
        c=self.client()
        for header,value in [('Referer','not-a-url'),('Referer','http://localhost:bad/'),('Referer','http://user@localhost/'),('Sec-Fetch-Site','cross-site, same-origin'),('Sec-Fetch-Mode','CORS'),('Sec-Fetch-Dest','unknown')]:
            self.assertEqual(c.post('/api/conversations',json={},headers={header:value}).status_code,403)
        for header in ('Referer','Sec-Fetch-Site','Sec-Fetch-Mode','Sec-Fetch-Dest'):
            self.assertEqual(c.post('/api/conversations',json={},headers=[(header,'same-origin'),(header,'same-origin')]).status_code,403)

    def test_upload_and_preflight_do_not_bypass_boundary(self):
        from unittest.mock import patch
        c=self.client((ORIGIN,))
        ident=c.post('/api/conversations',json={}).json()['id']
        with patch('mycyberai.api.normalize_image') as decoder:
            for headers in ({'Origin':'http://localhost:3001'}, {'Referer':'https://evil.example/'}, {'Sec-Fetch-Site':'same-site'}):
                self.assertEqual(c.post(f'/api/conversations/{ident}/images',content=b'bad',headers=headers).status_code,403)
            decoder.assert_not_called()
        r=c.options('/api/demonstrations/preview',headers={'Origin':ORIGIN,'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'content-type'})
        self.assertEqual(r.status_code,200)
        self.assertEqual(c.post('/api/demonstrations/preview',json={'topic':'http','source':'LIVE'},headers={'Origin':ORIGIN}).status_code,403)
        self.assertEqual(c.get('/api/conversations').json()[0]['id'],ident)

    def test_link_navigation_with_external_referrer_only_home(self):
        c=self.client();headers={'Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document','Referer':'https://chatgpt.com/'}
        self.assertEqual(c.get('/?utm_source=chatgpt.com',headers=headers).status_code,200)
        self.assertEqual(c.get('/api/conversations',headers=headers).status_code,403)
        self.assertEqual(c.get('/static/app.js',headers=headers).status_code,403)
