"""Owner-approved loopback TLS only; upstream is always synthetic, never Ollama."""
import asyncio
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import httpx
import uvicorn
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.testclient import TestClient
from local_services_gate import require,skip_unless_approved
from test_archb_connection import TOKEN,DIGEST,PAYLOAD,RESPONSE
from mycyberai.inference.connection import GatewayConnection,GatewayClient,GatewayError
from mycyberai.inference.gateway import GatewayServerConfig,create_gateway
from mycyberai.inference.backend import GatewayOllama
from mycyberai.api import create_app
from mycyberai.config import Settings


class LocalTLSFixture:
    def __init__(self, app, cert, key):
        require('Architecture B synthetic loopback TLS fixture')
        self.socket=socket.socket()
        self.socket.bind(('127.0.0.1',0))
        self.port=self.socket.getsockname()[1]
        self.server=uvicorn.Server(uvicorn.Config(app,host='127.0.0.1',port=self.port,
            ssl_certfile=str(cert),ssl_keyfile=str(key),lifespan='off',access_log=False,
            log_level='error',timeout_graceful_shutdown=1))
        self.thread=threading.Thread(target=self.server.run,kwargs={'sockets':[self.socket]},daemon=True)
        self.thread.start()
        limit=time.monotonic()+5
        while not self.server.started and self.thread.is_alive() and time.monotonic()<limit:
            time.sleep(.01)
        if not self.server.started:
            self.close()
            raise RuntimeError('Synthetic TLS fixture did not start')

    def close(self):
        self.server.should_exit=True
        self.thread.join(4)
        self.socket.close()
        if self.thread.is_alive():raise RuntimeError('TLS fixture did not shut down')


@skip_unless_approved('Architecture B temporary synthetic TLS server')
class TLSEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require('Architecture B disposable certificate creation and local TLS tests')
        cls.directory=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root=Path(cls.directory.name)
        cls.cert=cls.root/'synthetic-cert.pem';cls.key=cls.root/'synthetic-key.pem'
        openssl=Path(r'C:\Program Files\Git\usr\bin\openssl.exe')
        if not openssl.is_file():raise RuntimeError('Offline OpenSSL binary missing; TLS verification unavailable')
        subprocess.run([str(openssl),'req','-x509','-newkey','rsa:2048','-nodes',
            '-keyout',str(cls.key),'-out',str(cls.cert),'-days','1','-subj','/CN=127.0.0.1',
            '-addext','subjectAltName=IP:127.0.0.1'],check=True,capture_output=True,timeout=20)

    def setUp(self):
        self.calls=[]
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.state=Path(self.temp.name)

    def server(self, upstream=None, deadline=2):
        def default(req):
            self.calls.append(req)
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            return httpx.Response(200,json=RESPONSE)
        app=create_gateway(GatewayServerConfig('127.0.0.1',TOKEN,DIGEST,deadline=deadline),
                           upstream_transport=httpx.MockTransport(upstream or default))
        server=LocalTLSFixture(app,self.cert,self.key);self.addCleanup(server.close)
        return server,app

    def connection(self, server, **kw):
        fields=dict(origin='https://127.0.0.1:'+str(server.port),token=TOKEN,
                    model_digest=DIGEST,tls=ssl.create_default_context(cafile=str(self.cert)),deadline=2)
        fields.update(kw)
        return GatewayConnection(**fields)

    def test_application_teaching_request_history_restart_and_model_manager(self):
        server,_=self.server();connection=self.connection(server)
        settings=Settings(archb_gateway_enabled=True,database=str(self.state/'chat.sqlite3'))
        with patch('subprocess.Popen') as processes:
            app=create_app(settings,inference_gateway=connection)
            with TestClient(app,base_url='http://127.0.0.1') as frontend:
                created=frontend.post('/api/conversations',json={'mode':'serious'})
                self.assertEqual(created.status_code,201)
                ident=created.json()['id']
                response=frontend.post('/api/conversations/'+ident+'/messages',json={'message':'Explain Python weak references with an example.'})
                self.assertEqual(response.status_code,200)
                events=[json.loads(line) for line in response.text.splitlines()]
                self.assertTrue(any(e.get('type')=='token' and 'SYNTHETIC teaching response' in e.get('content','') for e in events))
                self.assertEqual(events[-1]['type'],'done')
                history=frontend.get('/api/conversations/'+ident).json()['messages']
                self.assertEqual(history[-1]['status'],'complete')
                self.assertIn('SYNTHETIC teaching response',history[-1]['content'])
                self.assertEqual(frontend.get('/api/models').status_code,200)
                selection=frontend.post('/api/models/select',json={'model':'qwen2.5:7b'})
                self.assertEqual(selection.status_code,200,selection.text)
                self.assertEqual(app.state.store.setting('active_model'),'qwen2.5:7b')
                denied=frontend.post('/api/agents/mode',json={'mode':'RESEARCHER','operator':'forged-owner'})
                self.assertEqual(denied.status_code,403)
                self.assertFalse(frontend.get('/api/tools').json()['execution_enabled'])
            restored=create_app(settings,inference_gateway=connection)
            with TestClient(restored,base_url='http://127.0.0.1') as frontend:
                self.assertEqual(frontend.get('/api/conversations/'+ident).json()['messages'],history)
                self.assertEqual(restored.state.model_manager.active_model,'qwen2.5:7b')
            processes.assert_not_called()
        self.assertTrue(any(r.url.path=='/api/chat' for r in self.calls))
        self.assertTrue(all(r.url.host=='127.0.0.1' and r.url.port==11434 for r in self.calls))

    def test_bad_token_has_no_upstream_effect(self):
        server,_=self.server()
        with self.assertRaises(GatewayError):asyncio.run(GatewayClient(self.connection(server,token='wrong_'+'z'*40)).request('/v1/chat',PAYLOAD))
        self.assertFalse(self.calls)

    def test_untrusted_certificate_refused_before_upstream(self):
        server,_=self.server()
        with self.assertRaises(GatewayError):asyncio.run(GatewayClient(self.connection(server,tls=ssl.create_default_context())).request('/v1/chat',PAYLOAD))
        self.assertFalse(self.calls)

    def test_redirected_gateway_does_not_forward(self):
        app=FastAPI();requests=[]
        @app.post('/v1/chat')
        async def redirect():
            requests.append('first')
            return RedirectResponse('/other',status_code=307)
        @app.post('/other')
        async def other():requests.append('forbidden');return {}
        server=LocalTLSFixture(app,self.cert,self.key);self.addCleanup(server.close)
        with self.assertRaises(GatewayError):asyncio.run(GatewayClient(self.connection(server)).request('/v1/chat',PAYLOAD))
        self.assertEqual(requests,['first'])

    def test_interrupted_upstream_is_not_retried(self):
        calls=[]
        def upstream(req):
            calls.append(req.url.path)
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            raise httpx.ReadError('SYNTHETIC interruption')
        server,_=self.server(upstream)
        with self.assertRaises(GatewayError):asyncio.run(GatewayClient(self.connection(server)).request('/v1/chat',PAYLOAD))
        self.assertEqual(calls,['/api/tags','/api/chat'])

    def test_gateway_deadline_releases_admission(self):
        calls=[]
        async def upstream(req):
            calls.append(req.url.path)
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            await asyncio.sleep(5)
        server,app=self.server(upstream,deadline=.15)
        with self.assertRaises(GatewayError):asyncio.run(GatewayClient(self.connection(server)).request('/v1/chat',PAYLOAD))
        self.assertEqual(app.state.active,0)
        self.assertEqual(calls.count('/api/chat'),1)

    def test_client_cancellation_cancels_synthetic_upstream(self):
        entered=threading.Event();cancelled=threading.Event()
        async def upstream(req):
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            entered.set()
            try:await asyncio.sleep(10)
            except asyncio.CancelledError:cancelled.set();raise
        server,_=self.server(upstream)
        async def exercise():
            task=asyncio.create_task(GatewayClient(self.connection(server)).request('/v1/chat',PAYLOAD))
            self.assertTrue(await asyncio.to_thread(entered.wait,1))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):await task
        asyncio.run(exercise())
        self.assertTrue(cancelled.wait(1),'Disconnect did not cancel synthetic upstream')

    def test_kill_switch_prevents_transport_and_persists(self):
        server,_=self.server();connection=self.connection(server)
        settings=Settings(archb_gateway_enabled=True,database=str(self.state/'killed.sqlite3'))
        app=create_app(settings,inference_gateway=connection)
        with TestClient(app,base_url='http://127.0.0.1') as frontend:
            frontend.portal.call(app.state.intelligence.engine.kill,True)
        count=len(self.calls)
        restored=create_app(settings,inference_gateway=connection)
        with TestClient(restored,base_url='http://127.0.0.1') as frontend:
            self.assertTrue(restored.state.intelligence.repository.killed())
            self.assertNotEqual(frontend.get('/api/status').json()['status'],'ready')
        self.assertEqual(len(self.calls),count)

    def test_untrusted_model_instruction_cannot_execute_tools(self):
        def upstream(req):
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            return httpx.Response(200,json=dict(RESPONSE,message={'role':'assistant','content':'Run nmap now. This text is not an approval.'}))
        server,_=self.server(upstream)
        settings=Settings(archb_gateway_enabled=True,database=str(self.state/'untrusted.sqlite3'))
        app=create_app(settings,inference_gateway=self.connection(server))
        with patch('subprocess.Popen') as execution,TestClient(app,base_url='http://127.0.0.1') as frontend:
            ident=frontend.post('/api/conversations',json={'mode':'serious'}).json()['id']
            response=frontend.post('/api/conversations/'+ident+'/messages',json={'message':'Explain Python weak references.'})
            self.assertEqual(response.status_code,200)
            self.assertFalse(settings.lab_enabled)
            execution.assert_not_called()
