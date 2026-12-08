"""Signed bounded tutor frames over supplied streams; no connection or process startup."""
import asyncio
import copy
import inspect
from .contracts import canonical
from .protocol import WIRE,FRAME_DOMAIN,LIMITS,decode,exact,hex_value

KINDS={'open','hello','ready','heartbeat','propose_operation','admitted','event','operation_result',
       'artifact_chunk','artifact_end','cancel','cleanup','cleanup_result','reconcile','reconcile_result','close','error'}

async def call(fn,*args):
    result=fn(*args)
    return await result if inspect.isawaitable(result) else result

class StreamWire:
    """Adapter for already authorized stdin/stdout pipes. Never launches SSH."""
    evidence_kind='real_execution'
    def __init__(self,reader,writer,carrier_cleanup=None):self.reader,self.writer,self.carrier_cleanup=reader,writer,carrier_cleanup
    async def send(self,raw):self.writer.write(raw);await self.writer.drain()
    async def receive(self):return await self.reader.readuntil(b'\n')
    async def close(self):
        self.writer.close()
        if hasattr(self.writer,'wait_closed'):await self.writer.wait_closed()
        return self.carrier_cleanup is not None and await call(self.carrier_cleanup) is True

class MemoryWire:
    """Bounded in-memory fake. No socket, process, host or guest access."""
    evidence_kind='test_fixture'
    def __init__(self):self.queue=asyncio.Queue(8);self.peer=None;self.closed=False
    @classmethod
    def pair(cls):
        a,b=cls(),cls();a.peer=b;b.peer=a;return a,b
    async def send(self,raw):
        if self.closed or self.peer.closed:raise EOFError('Fake transport closed')
        await self.peer.queue.put(raw)
    async def receive(self):
        raw=await self.queue.get()
        if raw is None:raise EOFError('Fake transport disconnected')
        return raw
    async def close(self):
        self.closed=True
        for wire in (self,self.peer):
            try:wire.queue.put_nowait(None)
            except asyncio.QueueFull:
                wire.queue.get_nowait();wire.queue.put_nowait(None)
        return True

class Channel:
    def __init__(self,wire,sign,verify,role,*,idle_seconds=3):
        if role not in {'host','guest'} or not 0<idle_seconds<=3:raise ValueError('Channel role/deadline')
        self.wire,self.sign,self.verify,self.role=wire,sign,verify,role
        self.idle_seconds=idle_seconds;self.binding=None;self.sent=0;self.received=0;self.total=0
        self.send_lock=asyncio.Lock();self.closed=False
        self.last_verified_envelope=None
        self._close_task=None;self.transport_closed=False
    def account(self,raw,kind):
        maximum=LIMITS['frame_bytes'] if kind in {'open','propose_operation','event','artifact_chunk'} else LIMITS['control_bytes']
        if len(raw)>maximum or self.total+len(raw)>LIMITS['wire_bytes']:raise ValueError('Tutor wire budget')
        self.total+=len(raw)
    async def send(self,kind,body):
        if kind not in KINDS or self.closed:raise PermissionError('Channel unavailable/kind')
        async with self.send_lock:
            payload={'wire':WIRE,'role':self.role,'seq':self.sent,'binding':copy.deepcopy(self.binding),'kind':kind,'body':copy.deepcopy(body)}
            sig=await call(self.sign,FRAME_DOMAIN+canonical(payload).encode())
            if type(sig) is not bytes or len(sig)!=64:raise PermissionError('Protected tutor frame signer unavailable')
            raw=(canonical({'payload':payload,'signature':sig.hex()})+'\n').encode()
            self.account(raw,kind);self.sent+=1
            await asyncio.wait_for(self.wire.send(raw),1)
    async def receive(self,kinds,*,opening=False,hello=False):
        raw=await asyncio.wait_for(self.wire.receive(),self.idle_seconds)
        envelope=decode(raw);exact(envelope,{'payload','signature'});hex_value(envelope['signature'],128)
        p=exact(envelope['payload'],{'wire','role','seq','binding','kind','body'})
        if (p['wire']!=WIRE or p['role']!=('guest' if self.role=='host' else 'host')
            or type(p['seq']) is not int or p['seq']!=self.received or p['kind'] not in kinds):raise PermissionError('Tutor frame role/order/kind')
        if await call(self.verify,FRAME_DOMAIN+canonical(p).encode(),bytes.fromhex(envelope['signature'])) is not True:
            raise PermissionError('Tutor frame authentication')
        if opening:
            exact(p['binding'],{'session_id','task_digest','host_nonce'});hex_value(p['binding']['host_nonce'])
            self.binding=copy.deepcopy(p['binding'])
        elif hello:
            exact(p['binding'],{'session_id','task_digest','host_nonce','guest_nonce'});hex_value(p['binding']['guest_nonce'])
            if {k:v for k,v in p['binding'].items() if k!='guest_nonce'}!=self.binding:raise PermissionError('Challenge binding changed')
            self.binding=copy.deepcopy(p['binding'])
        elif p['binding']!=self.binding:raise PermissionError('Tutor session binding changed')
        self.account(raw,p['kind']);self.received+=1
        self.last_verified_envelope=copy.deepcopy(envelope)
        return p['kind'],p['body']
    async def close(self):
        self.closed=True
        async def stop():
            try:self.transport_closed=await asyncio.wait_for(self.wire.close(),.25) is True
            except BaseException:self.transport_closed=False
            return self.transport_closed
        if self._close_task is None:self._close_task=asyncio.create_task(stop())
        return await asyncio.shield(self._close_task)
