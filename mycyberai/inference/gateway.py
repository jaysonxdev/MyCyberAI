"""Narrow TLS inference gateway. Never exposes Ollama management or tool execution."""
from dataclasses import dataclass, field
import asyncio
import ipaddress
import secrets
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from .connection import (token_value, digest_value, decode_json, encode_json, chat_payload,
                         bounded_response, chat_response, GatewayError)
from .models import MAX_PROMPT_BYTES, MAX_RESPONSE_BYTES


@dataclass(frozen=True)
class GatewayServerConfig:
    bind_host: str
    token: str = field(repr=False)
    model_digest: str
    deadline: float = 30.0
    max_inflight: int = 1

    def __post_init__(self):
        address = ipaddress.ip_address(self.bind_host)
        if (str(address) != self.bind_host or address.is_unspecified or address.is_multicast
                or not (address.is_loopback or (address.version == 4 and any(address in ipaddress.ip_network(n)
                    for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))))):
            raise ValueError('Explicit loopback or private gateway interface required')
        token_value(self.token)
        digest_value(self.model_digest)
        if type(self.deadline) not in (float,int) or not 0.1 <= self.deadline <= 120:
            raise ValueError('Invalid gateway deadline')
        if type(self.max_inflight) is not int or not 1 <= self.max_inflight <= 8:
            raise ValueError('Invalid gateway concurrency limit')


async def _body(request, parse=True):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw)+len(chunk) > MAX_PROMPT_BYTES:
            raise ValueError('Request exceeds limit')
        raw.extend(chunk)
    return decode_json(bytes(raw)) if parse else bytes(raw)


async def _disconnected(request):
    while True:
        if (await request.receive())['type'] == 'http.disconnect':
            return


async def _until_disconnect(request, operation):
    pending = asyncio.create_task(operation)
    disconnect = asyncio.create_task(_disconnected(request))
    try:
        done, _ = await asyncio.wait({pending,disconnect}, return_when=asyncio.FIRST_COMPLETED)
        if pending in done:
            return await pending
        pending.cancel()
        await asyncio.gather(pending, return_exceptions=True)
        raise asyncio.CancelledError
    finally:
        pending.cancel()
        disconnect.cancel()
        await asyncio.gather(pending,disconnect,return_exceptions=True)


def create_gateway(config: GatewayServerConfig, *, upstream_transport=None):
    if type(config) is not GatewayServerConfig:
        raise ValueError('Explicit gateway configuration required')
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.active = 0
    # Injected transports are always conservatively labelled synthetic.
    evidence = 'SYNTHETIC' if upstream_transport is not None else 'OBSERVED_INFERENCE_RESPONSE'

    @app.middleware('http')
    async def boundary(request, call_next):
        if request.scope.get('scheme') != 'https':
            return JSONResponse({'detail':'TLS required'},status_code=403)
        expected = ('Bearer '+config.token).encode('ascii')
        values = request.headers.getlist('authorization')
        if len(values) != 1 or not secrets.compare_digest(values[0].encode('utf-8'),expected):
            return JSONResponse({'detail':'Unauthorized inference request'},status_code=401)
        if request.url.path not in {'/v1/models','/v1/chat'}:
            return JSONResponse({'detail':'Unsupported inference action'},status_code=404)
        response = await call_next(request)
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        return response

    async def forward(request, chat):
        if app.state.active >= config.max_inflight:
            return JSONResponse({'detail':'Inference admission limit'},status_code=429)
        app.state.active += 1
        expires = asyncio.get_running_loop().time()+config.deadline
        async def operation(payload):
            try:
                async with asyncio.timeout_at(expires):
                    async with httpx.AsyncClient(timeout=config.deadline, trust_env=False,
                            follow_redirects=False, transport=upstream_transport) as client:
                        async with client.stream('GET','http://127.0.0.1:11434/api/tags',
                                headers={'Accept-Encoding':'identity'}) as response:
                            if response.status_code != 200:
                                raise GatewayError('Upstream unavailable')
                            tags = await bounded_response(response)
                        entries = tags.get('models') if type(tags) is dict else None
                        if type(entries) is not list:
                            raise GatewayError('Invalid upstream identity')
                        matches = [m for m in entries if type(m) is dict and m.get('name') == 'qwen2.5:7b']
                        if (len(matches) != 1 or type(matches[0].get('digest')) is not str
                                or matches[0]['digest'].removeprefix('sha256:') != config.model_digest):
                            raise GatewayError('Configured model digest mismatch')
                        result={'models':[{'name':'qwen2.5:7b','digest':config.model_digest}]}
                        if chat:
                            async with client.stream('POST','http://127.0.0.1:11434/api/chat',
                                    content=encode_json(payload),headers={'Content-Type':'application/json',
                                    'Accept-Encoding':'identity'}) as response:
                                if response.status_code != 200:
                                    raise GatewayError('Upstream refused inference')
                                result=chat_response(await bounded_response(response))
                        result.update(model_digest=config.model_digest,evidence_kind=evidence)
                        encode_json(result,MAX_RESPONSE_BYTES)
                        return JSONResponse(result)
            except asyncio.CancelledError:
                raise
            except TimeoutError:
                return JSONResponse({'detail':'Inference deadline exceeded'},status_code=504)
            except (httpx.HTTPError,GatewayError,ValueError,TypeError,KeyError):
                return JSONResponse({'detail':'Inference validation or transport failed'},status_code=502)
        try:
            async with asyncio.timeout_at(expires):
                # Consume the body before the disconnect watcher owns receive().
                if chat:
                    payload = chat_payload(await _body(request))
                else:
                    if await _body(request,parse=False):
                        raise ValueError('Model status requests cannot carry a body')
                    payload = None
                return await _until_disconnect(request,operation(payload))
        except asyncio.CancelledError:
            return JSONResponse({'detail':'Inference cancelled'},status_code=499)
        except TimeoutError:
            return JSONResponse({'detail':'Inference deadline exceeded'},status_code=504)
        except (ValueError,TypeError,KeyError):
            return JSONResponse({'detail':'Invalid inference request'},status_code=400)
        finally:
            app.state.active -= 1

    @app.get('/v1/models')
    async def models(request:Request):
        return await forward(request,False)

    @app.post('/v1/chat')
    async def chat(request:Request):
        return await forward(request,True)

    return app
