"""Socket-free inference contract tests; synthetic transports only."""
import asyncio
import dataclasses
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import patch,MagicMock
import httpx
from fastapi.testclient import TestClient
from mycyberai.inference.connection import (GatewayConnection,GatewayClient,GatewayError,
                                           chat_payload,decode_json)
from mycyberai.inference.gateway import GatewayServerConfig,create_gateway
from mycyberai.inference.backend import GatewayOllama
from mycyberai.inference.launch import read_token
from mycyberai.config import Settings

TOKEN='SYNTHETIC_INFERENCE_ONLY_'+'x'*32
DIGEST='a'*64
PAYLOAD={'model':'qwen2.5:7b','messages':[{'role':'user','content':'Explain generators'}],
         'stream':False,'options':{'num_ctx':4096,'num_predict':512,'temperature':0}}
RESPONSE={'model':'qwen2.5:7b','message':{'role':'assistant','content':'SYNTHETIC teaching response'},
          'done':True,'done_reason':'stop'}


def config(**kw):
    values=dict(origin='https://127.0.0.1:44999',token=TOKEN,model_digest=DIGEST,tls=ssl.create_default_context())
    values.update(kw)
    return GatewayConnection(**values)


class ConnectionContracts(unittest.IsolatedAsyncioTestCase):
    def test_origins_and_tls_fail_closed(self):
        for origin in ['http://127.0.0.1:44999','https://example.com:443','https://0.0.0.0:443',
                       'https://203.0.113.1:443','https://127.0.0.1:443/path','https://x:y@127.0.0.1:443',
                       'https://127.0.0.1:443?x=1','https://127.0.0.1:443#x','https://127.0.0.1']:
            with self.subTest(origin=origin),self.assertRaises(ValueError):config(origin=origin)
        with self.assertRaises(ValueError):config(tls=ssl._create_unverified_context())
        with self.assertRaises(ValueError):config(token='')
        with self.assertRaises(ValueError):config(model_digest='model-name')
        self.assertNotIn(TOKEN,repr(config()))

    def test_strict_json_and_untrusted_roles(self):
        with self.assertRaises(ValueError):decode_json(b'{"model":1,"model":2}')
        with self.assertRaises(ValueError):decode_json(b'{"x":NaN}')
        for patch_value in [{'model':'qwen3.5:9b'},{'tools':[]},{'stream':True},
                            {'messages':[{'role':'tool','content':'run anything'}]}]:
            with self.subTest(patch_value=patch_value),self.assertRaises(ValueError):
                chat_payload(dict(PAYLOAD,**patch_value))

    async def test_client_no_proxy_no_redirect_and_valid_response(self):
        calls=[];real=httpx.AsyncClient;observed=[]
        def response(req):
            calls.append(req)
            return httpx.Response(200,json=dict(RESPONSE,model_digest=DIGEST,evidence_kind='SYNTHETIC'))
        def factory(**kw):
            observed.append(kw)
            return real(transport=httpx.MockTransport(response),**kw)
        with patch('mycyberai.inference.connection.httpx.AsyncClient',side_effect=factory):
            result=await GatewayClient(config()).request('/v1/chat',PAYLOAD)
        self.assertEqual(result['message']['content'],RESPONSE['message']['content'])
        self.assertEqual(calls[0].headers['authorization'],'Bearer '+TOKEN)
        self.assertFalse(observed[0]['trust_env']);self.assertFalse(observed[0]['follow_redirects'])

    async def test_client_refuses_redirect_without_retry(self):
        calls=[];real=httpx.AsyncClient
        def response(req):calls.append(req);return httpx.Response(302,headers={'Location':'https://198.51.100.8/'})
        with patch('mycyberai.inference.connection.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(response),**kw)):
            with self.assertRaises(GatewayError):await GatewayClient(config()).request('/v1/chat',PAYLOAD)
        self.assertEqual(len(calls),1)

    async def test_client_validates_model_digest_completion_and_labels(self):
        real=httpx.AsyncClient
        for change in [{'model_digest':'b'*64},{'done':False},{'model':'qwen3.5:9b'},
                       {'message':{'role':'assistant','content':'x','tool_calls':[{}]}},
                       {'evidence_kind':'EXPERIMENTALLY_VERIFIED'}]:
            packet=dict(RESPONSE,model_digest=DIGEST,evidence_kind='SYNTHETIC');packet.update(change)
            with self.subTest(change=change),patch('mycyberai.inference.connection.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(lambda req:httpx.Response(200,json=packet)),**kw)):
                with self.assertRaises(GatewayError):await GatewayClient(config()).request('/v1/chat',PAYLOAD)

    async def test_deadline_and_no_automatic_retry(self):
        calls=[];real=httpx.AsyncClient
        async def stalled(req):calls.append(req);await asyncio.sleep(5)
        with patch('mycyberai.inference.connection.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(stalled),**kw)):
            with self.assertRaises(GatewayError):await GatewayClient(config(deadline=.1)).request('/v1/chat',PAYLOAD)
        self.assertEqual(len(calls),1)

    async def test_adapter_cancellation_and_kill_boundary(self):
        started=asyncio.Event();calls=[];real=httpx.AsyncClient
        async def stalled(req):calls.append(req);started.set();await asyncio.Event().wait()
        model=GatewayOllama(Settings(),config(),allowed=lambda:True)
        with patch('mycyberai.inference.connection.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(stalled),**kw)):
            task=asyncio.create_task(anext(model.stream([{'role':'user','content':'teach'}])))
            await asyncio.wait_for(started.wait(),1);model.cancel_all()
            with self.assertRaises(asyncio.CancelledError):await task
            with self.assertRaises(GatewayError):await anext(model.stream([{'role':'user','content':'teach'}]))
        self.assertFalse(model._pending);self.assertEqual(len(calls),1)

    async def test_stop_before_transport(self):
        model=GatewayOllama(Settings(),config(),allowed=lambda:False)
        with patch('mycyberai.inference.connection.httpx.AsyncClient') as transport:
            with self.assertRaises(GatewayError):await anext(model.stream([{'role':'user','content':'teach'}]))
            transport.assert_not_called()

    def test_feature_gate_preserves_default_and_rejects_incomplete_config(self):
        from mycyberai.api import create_app
        self.assertFalse(Settings().archb_gateway_enabled)
        with self.assertRaises(ValueError):create_app(Settings(archb_gateway_enabled=True))
        with self.assertRaises(ValueError):create_app(Settings(),inference_gateway=config())
        with self.assertRaises(ValueError):create_app(Settings(archb_gateway_enabled=True,lab_enabled=True),inference_gateway=config())
        with self.assertRaises(ValueError):Settings(ollama_url='https://192.168.236.1:11435')

    def test_inherited_pipe_only_and_no_plaintext_file_custody(self):
        rd,wr=os.pipe();os.write(wr,TOKEN.encode());os.close(wr)
        self.assertEqual(read_token(rd),TOKEN)
        with self.assertRaises(OSError):os.fstat(rd)
        with tempfile.TemporaryFile() as f:
            duplicate=os.dup(f.fileno())
            with self.assertRaises(ValueError):read_token(duplicate)

    def test_invalid_feature_environment_fails_startup(self):
        with patch.dict(os.environ,{'MYCYBERAI_ARCHB_GATEWAY':'true'}),self.assertRaises(ValueError):Settings()

    def test_empty_credential_pipe_does_not_block(self):
        rd,wr=os.pipe()
        try:
            with self.assertRaises(ValueError):read_token(rd)
        finally:os.close(wr)

    def test_manual_gateway_launcher_preserves_tls_and_interface_scope(self):
        from mycyberai.inference.launch import main
        rd,wr=os.pipe();os.write(wr,TOKEN.encode());os.close(wr)
        args=['launch','gateway','--host','127.0.0.1','--port','11435','--model-digest',DIGEST,
              '--token-fd',str(rd),'--cert','synthetic-cert.pem','--key','synthetic-key.pem']
        with patch('sys.argv',args),patch('uvicorn.run') as server:
            main()
        kw=server.call_args.kwargs
        self.assertEqual(kw['host'],'127.0.0.1');self.assertEqual(kw['port'],11435)
        self.assertFalse(kw['proxy_headers']);self.assertFalse(kw['access_log'])
        self.assertEqual(kw['workers'],1);self.assertEqual(kw['ssl_certfile'],'synthetic-cert.pem')

    def test_manual_launcher_denies_wildcard_before_service_start(self):
        from mycyberai.inference.launch import main
        rd,wr=os.pipe();os.write(wr,TOKEN.encode());os.close(wr)
        args=['launch','gateway','--host','0.0.0.0','--port','11435','--model-digest',DIGEST,
              '--token-fd',str(rd),'--cert','synthetic-cert.pem','--key','synthetic-key.pem']
        with patch('sys.argv',args),patch('uvicorn.run') as server,self.assertRaises(ValueError):
            main()
        server.assert_not_called()

    def test_prompt_is_explicit_hidden_injection_not_owner_authentication(self):
        from mycyberai.inference.launch import prompt_token
        with patch('sys.stdin.isatty',return_value=False),self.assertRaises(ValueError):prompt_token()
        with patch('sys.stdin.isatty',return_value=True),patch('sys.stderr.isatty',return_value=True),patch('getpass.getpass',return_value=TOKEN) as prompt:
            self.assertEqual(prompt_token(),TOKEN)
            self.assertIn('not an owner password',prompt.call_args.args[0])


class GatewayContracts(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.calls=[]
        def upstream(req):
            self.calls.append(req)
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            return httpx.Response(200,json=RESPONSE)
        self.gateway=create_gateway(GatewayServerConfig('127.0.0.1',TOKEN,DIGEST),upstream_transport=httpx.MockTransport(upstream))

    async def request(self,method,path,**kw):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateway),base_url='https://127.0.0.1') as client:
            return await client.request(method,path,**kw)

    async def test_authentication_before_upstream(self):
        for headers in ({},{'Authorization':'Bearer forged'},[('Authorization','Bearer '+TOKEN),('Authorization','Bearer '+TOKEN)]):
            self.assertEqual((await self.request('POST','/v1/chat',headers=headers,json=PAYLOAD)).status_code,401)
        self.assertFalse(self.calls)

    async def test_tls_and_endpoint_scope(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.gateway),base_url='http://127.0.0.1') as client:
            self.assertEqual((await client.get('/v1/models',headers={'Authorization':'Bearer '+TOKEN})).status_code,403)
        self.assertEqual((await self.request('POST','/api/pull',headers={'Authorization':'Bearer '+TOKEN},json={})).status_code,404)
        self.assertFalse(self.calls)

    async def test_positive_synthetic_response_no_secret_forwarded(self):
        response=await self.request('POST','/v1/chat',headers={'Authorization':'Bearer '+TOKEN},json=PAYLOAD)
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json()['evidence_kind'],'SYNTHETIC')
        self.assertTrue(all('authorization' not in req.headers for req in self.calls))
        self.assertEqual([r.url.path for r in self.calls],['/api/tags','/api/chat'])

    async def test_malformed_and_oversized_input_does_not_reach_upstream(self):
        for raw in (b'{"model":1,"model":2}',b'x'*65537,b'[]'):
            response=await self.request('POST','/v1/chat',headers={'Authorization':'Bearer '+TOKEN},content=raw)
            self.assertNotEqual(response.status_code,200)
        self.assertFalse(self.calls)

    async def test_conflicting_upstream_identity_blocks_generation(self):
        calls=[]
        def upstream(req):calls.append(req);return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':'b'*64}]})
        self.gateway=create_gateway(GatewayServerConfig('127.0.0.1',TOKEN,DIGEST),upstream_transport=httpx.MockTransport(upstream))
        response=await self.request('POST','/v1/chat',headers={'Authorization':'Bearer '+TOKEN},json=PAYLOAD)
        self.assertEqual(response.status_code,502);self.assertEqual(len(calls),1)

    async def test_concurrent_requests_cannot_exceed_admission(self):
        entered=asyncio.Event();release=asyncio.Event()
        async def upstream(req):
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            entered.set();await release.wait();return httpx.Response(200,json=RESPONSE)
        self.gateway=create_gateway(GatewayServerConfig('127.0.0.1',TOKEN,DIGEST),upstream_transport=httpx.MockTransport(upstream))
        pending=asyncio.create_task(self.request('POST','/v1/chat',headers={'Authorization':'Bearer '+TOKEN},json=PAYLOAD))
        try:
            await asyncio.wait_for(entered.wait(),1)
            response=await self.request('POST','/v1/chat',headers={'Authorization':'Bearer '+TOKEN},json=PAYLOAD)
            self.assertEqual(response.status_code,429)
            self.assertEqual(self.gateway.state.active,1)
        finally:release.set()
        self.assertEqual((await pending).status_code,200)
        self.assertEqual(self.gateway.state.active,0)

    async def test_oversized_upstream_output_fails_closed(self):
        def upstream(req):
            if req.url.path=='/api/tags':return httpx.Response(200,json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            return httpx.Response(200,content=b'x'*(2*1024*1024+1))
        self.gateway=create_gateway(GatewayServerConfig('127.0.0.1',TOKEN,DIGEST),upstream_transport=httpx.MockTransport(upstream))
        response=await self.request('POST','/v1/chat',headers={'Authorization':'Bearer '+TOKEN},json=PAYLOAD)
        self.assertEqual(response.status_code,502)
