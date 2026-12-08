"""Offline candidate duplex envelope transport. No keys, sockets or activation.
Sign/verify callbacks must use purpose-separated protected Ed25519 providers.
The v2 CHANNEL carries unchanged, independently verified v1 action approvals.
"""
import asyncio
import copy
import json
import secrets
from .live_teacher_protocol import ARGV, PROTOCOL, canonical, plan_hash

WIRE = 'mycyberai-teacher-whoami-v2'
DOMAIN = b'MyCyberAI-duplex-v2\0'


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result: raise ValueError('Duplicate JSON key')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError('Nonfinite JSON')))


class Channel:
    def __init__(self, reader, writer, sign, verify, role):
        if role not in {'host', 'guest'} or sign is None or verify is None:
            raise PermissionError('Protected duplex providers required')
        self.reader, self.writer, self.sign, self.verify, self.role = reader, writer, sign, verify, role
        self.sent = self.received = self.total = 0
        self.binding = None

    async def send(self, kind, body, limit=8192):
        payload = {'wire': WIRE, 'role': self.role, 'seq': self.sent,
                   'binding': self.binding, 'kind': kind, 'body': copy.deepcopy(body)}
        signature = await self.sign(DOMAIN + canonical(payload).encode())
        if not isinstance(signature, str) or len(signature) != 128 or any(c not in '0123456789abcdef' for c in signature):
            raise PermissionError('Protected signing unavailable')
        raw = (canonical({'payload': payload, 'signature': signature}) + '\n').encode()
        if len(raw) > limit or self.total + len(raw) > 65536: raise ValueError('Duplex byte budget')
        self.total += len(raw); self.sent += 1
        self.writer.write(raw); await self.writer.drain()

    async def receive(self, kinds, limit=8192, opening=False):
        # readuntil enforces reader's configured limit too; never accepts partial EOF.
        raw = await asyncio.wait_for(self.reader.readuntil(b'\n'), 3)
        if len(raw) > limit or self.total + len(raw) > 65536: raise ValueError('Duplex byte budget')
        self.total += len(raw)
        envelope = decode(raw)
        if type(envelope) is not dict or set(envelope) != {'payload', 'signature'}: raise ValueError('Envelope schema')
        p, sig = envelope['payload'], envelope['signature']
        if (type(p) is not dict or set(p) != {'wire','role','seq','binding','kind','body'}
            or p['wire'] != WIRE or p['role'] != ('guest' if self.role == 'host' else 'host')
            or type(p['seq']) is not int or p['seq'] != self.received
            or (not opening and p['binding'] != self.binding)
            or p['kind'] not in kinds or not isinstance(sig, str) or len(sig) != 128
            or any(c not in '0123456789abcdef' for c in sig)):
            raise PermissionError('Duplex order/scope/schema rejected')
        if await self.verify(DOMAIN + canonical(p).encode(), bytes.fromhex(sig)) is not True:
            raise PermissionError('Duplex authentication rejected')
        if p['kind'] not in {'open','result'} and len(raw)>8192: raise ValueError('Control frame bound')
        if opening:
            scope = validate_request(p['body'])
            binding = p['binding']
            if (type(binding) is not dict or set(binding) != {'session','digest','host_nonce'}
                or binding['session'] != scope['session'] or binding['digest'] != scope['digest']):
                raise PermissionError('Opening binding rejected')
            nonce(binding['host_nonce']); self.binding = binding
        self.received += 1
        return p['kind'], p['body']


def validate_request(request):
    if (type(request) is not dict or set(request) != {'protocol','operation','plan','ticket'}
        or request['protocol'] != PROTOCOL or request['operation'] not in {'execute','cancel'}):
        raise PermissionError('Fixed operation required')
    p = request['plan']
    if (p.get('protocol') != PROTOCOL or p.get('argv') != ARGV or p.get('template') != 'whoami'
        or p.get('timeout_seconds') != 5 or p.get('output_limit_bytes') != 1024
        or p.get('max_runs') != 1): raise PermissionError('Fixed action required')
    from .live_teacher_protocol import Target
    Target(**p['target']).validate()
    return {'session': p['session'], 'digest': plan_hash(p)}


def nonce(value, length=64):
    if not isinstance(value,str) or len(value)!=length or any(c not in '0123456789abcdef' for c in value):
        raise ValueError('Fresh challenge required')
    return value


async def host_exchange(channel, request, dispatch):
    """dispatch is a protected service boundary, NOT a model or generic RPC.
    It must validate scope and commit durable CAS/audit before returning a signed
    receipt. No approval creation/sign-arbitrary operation is exposed here.
    """
    scope = validate_request(request)
    async with asyncio.timeout(12):
        channel.binding = {**scope, 'host_nonce': secrets.token_hex(32)}
        await channel.send('open', request, 16384)
        _, hello = await channel.receive({'hello'})
        if type(hello) is not dict or set(hello) != {'guest_nonce'}: raise ValueError('Hello schema')
        channel.binding = {**channel.binding, 'guest_nonce': nonce(hello['guest_nonce'])}
        await channel.send('ready', {})
        count = 0
        expected = (['consume','ADMISSION','RESULT','result'] if request['operation']=='execute'
                    else ['CANCEL','result'])
        audited = None
        while True:
            kind, body = await channel.receive({'consume','audit','result'}, 16384)
            step = body.get('event') if kind=='audit' and type(body) is dict else kind
            if not expected or step != expected.pop(0): raise PermissionError('Provider lifecycle order rejected')
            if kind == 'result':
                if (type(body) is not dict or 'receipt' not in body
                    or {k:v for k,v in body.items() if k!='receipt'} != audited):
                    raise PermissionError('Final evidence differs from committed audit')
                return body
            count += 1
            if count > (4 if request['operation']=='execute' else 2): raise ValueError('Control budget')
            if dispatch is None: raise PermissionError('Independent authority unavailable')
            result = await asyncio.wait_for(dispatch(kind, copy.deepcopy(body), copy.deepcopy(request)), 2)
            if step in {'RESULT','CANCEL'}: audited = copy.deepcopy(body['body'])
            await channel.send('receipt', {'for': kind, 'value': result})


async def guest_exchange(channel, handler):
    """Root handler retains persistent replay/cancel/cleanup state across channels.
    Never create a new guest broker per connection (would lose active ownership).
    """
    async with asyncio.timeout(12):
        # Bootstrap reads open using caller-provided expected binding; a fresh
        # host nonce is extracted ONLY to verify that signed opening frame.
        _, request = await channel.receive({'open'}, 16384, opening=True)
        await channel.send('hello', {'guest_nonce': (challenge := secrets.token_hex(32))})
        channel.binding = {**channel.binding, 'guest_nonce': challenge}
        _, ready = await channel.receive({'ready'})
        if ready != {}: raise ValueError('Ready schema')
        count = 0
        async def rpc(kind, body):
            nonlocal count
            if kind not in {'consume','audit'}: raise PermissionError('No arbitrary provider RPC')
            count += 1
            if count > (4 if request['operation']=='execute' else 2): raise ValueError('Control budget')
            await channel.send(kind, body)
            _, receipt = await channel.receive({'receipt'})
            if type(receipt) is not dict or set(receipt) != {'for','value'} or receipt['for'] != kind:
                raise PermissionError('Receipt order rejected')
            return receipt['value']
        result = await handler(copy.deepcopy(request), rpc)
        await channel.send('result', result, 16384)

class AuthorityDispatch:
    """Narrow host-side router. Service callbacks MUST enforce durable atomic CAS,
    current revocation/epoch and commit audit before returning. No fallback.
    No approval creation, filesystem access or arbitrary signing API is exposed.
    """
    def __init__(self, consume=None, audit=None): self.consume,self.audit=consume,audit

    async def __call__(self, kind, body, request):
        scope=validate_request(request);plan=request['plan']
        if type(body) is not dict: raise ValueError('Provider body schema')
        if kind=='consume':
            if (request['operation']!='execute' or set(body)!={'ticket','plan','nonce'}
                or body['ticket']!=request['ticket'] or body['plan']!=plan):
                raise PermissionError('Admission scope rejected')
            nonce(body['nonce'],32)
            if self.consume is None: raise PermissionError('Admission service unavailable')
            return await self.consume(copy.deepcopy(body['ticket']),copy.deepcopy(plan),body['nonce'])
        if kind!='audit' or set(body)!={'event','body'}: raise PermissionError('Provider operation rejected')
        event,data=body['event'],body['body']
        allowed={'ADMISSION':{'session','plan_digest'},
                 'CANCEL':{'session','plan_digest','termination_confirmed'},
                 'RESULT':{'session','plan_digest','target','argv','started_at','ended_at','stdout','stderr','exit_code','evidence_kind','termination_confirmed'}}
        if (event not in allowed or type(data) is not dict or set(data)!=allowed[event]
            or data['session']!=scope['session'] or data['plan_digest']!=scope['digest']
            or (request['operation']=='cancel' and event!='CANCEL')
            or (request['operation']=='execute' and event=='CANCEL')): raise PermissionError('Audit scope rejected')
        if event=='RESULT':
            import math
            if (data['target']!=plan['target'] or data['argv']!=ARGV
                or data['evidence_kind']!='OBSERVED LIVE' or data['termination_confirmed'] is not True
                or type(data['exit_code']) is not int or not 0<=data['exit_code']<=255
                or any(type(data[k]) is not str for k in ('stdout','stderr'))
                or len(data['stdout'].encode())+len(data['stderr'].encode())>1024
                or any(type(data[k]) not in (int,float) or not math.isfinite(data[k]) for k in ('started_at','ended_at'))
                or not 0<=data['ended_at']-data['started_at']<=5): raise ValueError('Audit result bound')
        if event=='CANCEL' and type(data['termination_confirmed']) is not bool: raise ValueError('Cancellation schema')
        if self.audit is None or await self.audit(event,copy.deepcopy(data)) is not True:
            raise PermissionError('Independent audit commit unavailable')
        return {'committed':True,'event_digest':plan_hash(body)}


class RemoteProviders:
    """Per-task channel binding permits a second cancellation channel without
    changing the persistent broker's providers or sharing the active RPC stream.
    Wire receipts are authenticated by Channel; PublicAuthority additionally
    verifies the admission envelope signature, nonce, epoch and counter.
    """
    def __init__(self):
        from contextvars import ContextVar
        self.current=ContextVar('teacher_duplex_rpc',default=None)

    async def consume(self,ticket,plan,challenge):
        rpc=self.current.get()
        if rpc is None: raise PermissionError('Admission channel unavailable')
        return await rpc('consume',{'ticket':ticket,'plan':plan,'nonce':challenge})

    async def audit(self,event,body):
        rpc=self.current.get()
        if rpc is None: raise PermissionError('Audit channel unavailable')
        request={'event':event,'body':body}
        receipt=await rpc('audit',request)
        if receipt!={'committed':True,'event_digest':plan_hash(request)}:
            raise PermissionError('Audit commitment rejected')
        return True

    async def handle(self,request,rpc,broker,peer_uid):
        token=self.current.set(rpc)
        try:
            if request['operation']=='execute':return await broker.execute(request,peer_uid)
            return await broker.cancel(request,peer_uid)
        finally:self.current.reset(token)
