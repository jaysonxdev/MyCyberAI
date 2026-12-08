"""Opt-in real loopback HTTP + Ollama integration; no downloads or user DB writes."""
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
import httpx
import uvicorn
from mycyberai.api import create_app
from mycyberai.config import Settings

class LocalServer:
    def __init__(self, settings):
        self.socket = socket.socket()
        self.socket.bind(('127.0.0.1', 0))
        self.url = f'http://127.0.0.1:{self.socket.getsockname()[1]}'
        self.server = uvicorn.Server(uvicorn.Config(create_app(settings), log_level='warning'))
        self.thread = threading.Thread(target=self.server.run, kwargs={'sockets':[self.socket]}, daemon=True)
    def __enter__(self):
        self.thread.start()
        deadline=time.monotonic()+10
        while not self.server.started:
            if time.monotonic()>deadline: raise RuntimeError('Test server startup timed out')
            time.sleep(.05)
        return self.url
    def __exit__(self, *args):
        self.server.should_exit=True
        self.thread.join(timeout=15)
        self.socket.close()
        if self.thread.is_alive(): raise RuntimeError('Test server failed to shut down')

try:
    from local_services_gate import skip_unless_approved
except ImportError:
    from tests.local_services_gate import skip_unless_approved
@skip_unless_approved('test_integration (uvicorn server on a loopback socket)')
@unittest.skipUnless(os.getenv('MYCYBERAI_REAL_TEST') == '1', 'Set MYCYBERAI_REAL_TEST=1 for real Ollama verification')
class RealOllamaTests(unittest.TestCase):
    def test_real_stream_persistence_and_disconnect(self):
        with tempfile.TemporaryDirectory() as folder:
            settings=Settings(database=str(Path(folder)/'integration.sqlite3'))
            with LocalServer(settings) as url, httpx.Client(base_url=url, timeout=180) as client:
                state=client.get('/api/status').json()
                self.assertEqual(state['status'],'ready',state)
                self.assertEqual(state['model'],'qwen2.5:7b')
                for path in ['/', '/static/style.css', '/static/app.js', '/api/tools']:
                    self.assertEqual(client.get(path).status_code,200)
                ident=client.post('/api/conversations',json={'mode':'research'}).json()['id']
                events=[]
                with client.stream('POST',f'/api/conversations/{ident}/messages',json={'message':'In one short sentence, what is a TCP handshake?'}) as response:
                    self.assertEqual(response.status_code,200)
                    for line in response.iter_lines():
                        if line: events.append(json.loads(line))
                self.assertEqual(events[-1]['type'],'done',events[-1])
                tokens=[e['content'] for e in events if e['type']=='token']
                self.assertGreater(len(tokens),1,'Expected incremental Ollama chunks')
                answer=''.join(tokens)
                saved=client.get('/api/conversations/'+ident).json()
                self.assertEqual(saved['messages'][-1]['content'],answer)
                self.assertEqual(saved['messages'][-1]['status'],'complete')
                print(f'\nREAL OLLAMA: {len(tokens)} token chunks; {len(answer)} characters; persisted complete response.')
                with client.stream('POST',f'/api/conversations/{ident}/messages',json={'message':'Explain TCP in detail with several examples.'}) as response:
                    for line in response.iter_lines():
                        if line and json.loads(line)['type']=='token':
                            # While this stream is active, a second generation is rejected.
                            self.assertEqual(client.post('/chat',json={'message':'Hi'}).status_code,409)
                            break
                deadline=time.monotonic()+10
                while client.get('/api/status').json()['busy']:
                    if time.monotonic()>deadline: self.fail('Disconnect did not release generation lock')
                    time.sleep(.1)
                interrupted=client.get('/api/conversations/'+ident).json()['messages'][-1]
                self.assertEqual(interrupted['status'],'interrupted')
                self.assertTrue(interrupted['content'])
            with LocalServer(settings) as url, httpx.Client(base_url=url,timeout=10) as client:
                restored=client.get('/api/conversations/'+ident).json()
                self.assertEqual(restored['mode'],'research')
                self.assertEqual(restored['title'],saved['title'])
                self.assertEqual(restored['messages'][:2],saved['messages'])
                self.assertEqual(restored['messages'][-1]['status'],'interrupted')
                print('REAL SQLITE: conversation, title, mode, complete answer, and interrupted answer survived server restart.')
