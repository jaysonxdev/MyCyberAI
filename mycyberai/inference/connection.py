"""Authenticated inference protocol. No tool execution or approval authority."""
from dataclasses import dataclass, field
import asyncio
import ipaddress
import json
import re
import ssl
from urllib.parse import urlsplit
import httpx
from ..model_policy import require_runtime_model
from .models import MAX_PROMPT_BYTES, MAX_RESPONSE_BYTES


class GatewayError(RuntimeError):
    pass


def token_value(value):
    if (type(value) is not str or not 32 <= len(value) <= 512
            or any(not 33 <= ord(c) <= 126 for c in value)):
        raise ValueError('A provisioned inference credential is required')
    return value


def digest_value(value):
    if type(value) is not str or not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('Exact model artifact digest required')
    return value


def origin_value(value):
    if type(value) is not str or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError('Invalid gateway origin')
    parsed = urlsplit(value)
    try:
        address = ipaddress.ip_address(parsed.hostname or '')
        port = parsed.port
    except ValueError:
        raise ValueError('Gateway requires a literal IP and explicit port') from None
    private = any(address in ipaddress.ip_network(net) for net in
                  (('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16') if address.version == 4 else ()))
    if (parsed.scheme != 'https' or not port or parsed.username is not None
            or parsed.password is not None or parsed.path not in ('','/')
            or parsed.query or parsed.fragment or not (address.is_loopback or private)
            or address.is_unspecified or address.is_multicast):
        raise ValueError('Exact HTTPS loopback or private gateway origin required')
    host = '['+str(address)+']' if address.version == 6 else str(address)
    canonical = 'https://'+host+':'+str(port)
    if value.rstrip('/') != canonical:
        raise ValueError('Gateway origin must be canonical')
    return canonical


def tls_value(context):
    if (not isinstance(context, ssl.SSLContext) or context.verify_mode != ssl.CERT_REQUIRED
            or not context.check_hostname or context.minimum_version < ssl.TLSVersion.TLSv1_2):
        raise ValueError('Verified TLS 1.2+ with hostname checking required')
    return context


@dataclass(frozen=True)
class GatewayConnection:
    origin: str
    token: str = field(repr=False)
    model_digest: str
    tls: ssl.SSLContext = field(repr=False)
    deadline: float = 30.0

    def __post_init__(self):
        self.validate()

    def validate(self):
        origin_value(self.origin)
        token_value(self.token)
        digest_value(self.model_digest)
        tls_value(self.tls)
        if type(self.deadline) not in (int,float) or not 0.1 <= self.deadline <= 120:
            raise ValueError('Gateway deadline must be 0.1-120 seconds')


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def decode_json(raw):
    def nonfinite(value):
        raise ValueError('Nonfinite JSON value')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_object, parse_constant=nonfinite)


def encode_json(value, limit=MAX_PROMPT_BYTES):
    raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',',':')).encode('utf-8')
    if len(raw) > limit:
        raise ValueError('Inference payload exceeds limit')
    return raw


def chat_payload(value):
    if type(value) is not dict or set(value)-{'model','messages','options','format','stream'}:
        raise ValueError('Invalid chat envelope')
    require_runtime_model(value.get('model'))
    if value.get('stream') is not False:
        raise ValueError('Only bounded complete responses supported')
    messages = value.get('messages')
    if type(messages) is not list or not 1 <= len(messages) <= 128:
        raise ValueError('Invalid messages')
    for message in messages:
        if (type(message) is not dict or set(message) != {'role','content'}
                or type(message['role']) is not str or message['role'] not in {'system','user','assistant'}
                or type(message['content']) is not str):
            raise ValueError('Only text conversation messages allowed')
    options = value.get('options')
    if type(options) is not dict or set(options)-{'num_ctx','num_predict','temperature'}:
        raise ValueError('Invalid model options')
    for name, maximum in [('num_ctx',32768),('num_predict',8192)]:
        if type(options.get(name)) is not int or not 1 <= options[name] <= maximum:
            raise ValueError('Invalid generation bounds')
    if type(options.get('temperature',0)) not in (int,float) or not 0 <= options.get('temperature',0) <= 2:
        raise ValueError('Invalid temperature')
    if 'format' in value and type(value['format']) is not dict:
        raise ValueError('Invalid structured response schema')
    encode_json(value)
    return value


async def bounded_response(response):
    if response.headers.get('content-encoding','identity').lower() != 'identity':
        raise GatewayError('Compressed responses refused')
    raw = bytearray()
    async for chunk in response.aiter_bytes():
        if len(raw)+len(chunk) > MAX_RESPONSE_BYTES:
            raise GatewayError('Inference response exceeds limit')
        raw.extend(chunk)
    return decode_json(bytes(raw))


def chat_response(value):
    if type(value) is not dict:
        raise GatewayError('Invalid model response')
    require_runtime_model(value.get('model'))
    message = value.get('message')
    if (value.get('done') is not True or value.get('error')
            or type(message) is not dict or message.get('role') != 'assistant'
            or type(message.get('content')) is not str or message.get('tool_calls')):
        raise GatewayError('Incomplete or unsafe response envelope')
    reason = value.get('done_reason')
    if reason not in {'stop','length'}:
        raise GatewayError('Invalid completion state')
    return {'model':value['model'], 'message':{'role':'assistant','content':message['content']},
            'done':True,'done_reason':reason}


class GatewayClient:
    def __init__(self, connection):
        if type(connection) is not GatewayConnection:
            raise ValueError('Verified gateway configuration required')
        connection.validate()
        self.connection = connection

    async def request(self, path, payload=None):
        if path not in {'/v1/models','/v1/chat'}:
            raise GatewayError('Unsupported inference action')
        config = self.connection
        config.validate()
        body = None if payload is None else encode_json(chat_payload(payload))
        method = 'GET' if path == '/v1/models' else 'POST'
        headers = {'Authorization':'Bearer '+config.token,'Accept-Encoding':'identity',
                   'Content-Type':'application/json'}
        try:
            async with asyncio.timeout(config.deadline):
                async with httpx.AsyncClient(verify=config.tls, timeout=config.deadline,
                                             trust_env=False, follow_redirects=False) as client:
                    async with client.stream(method, origin_value(config.origin)+path,
                                              content=body, headers=headers) as response:
                        if response.status_code != 200:
                            raise GatewayError('Gateway refused inference request')
                        result = await bounded_response(response)
            if (type(result) is not dict or result.get('model_digest') != config.model_digest
                    or result.get('evidence_kind') not in {'SYNTHETIC','OBSERVED_INFERENCE_RESPONSE'}):
                raise GatewayError('Gateway model evidence mismatch')
            if path == '/v1/chat':
                result = dict(chat_response(result), model_digest=config.model_digest,
                              evidence_kind=result['evidence_kind'])
            else:
                if result.get('models') != [{'name':'qwen2.5:7b','digest':config.model_digest}]:
                    raise GatewayError('Gateway model list mismatch')
            return result
        except asyncio.CancelledError:
            raise
        except (httpx.HTTPError, TimeoutError, ValueError) as exc:
            raise GatewayError('Gateway transport or validation failed') from None
