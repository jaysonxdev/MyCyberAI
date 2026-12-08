"""Disabled real byte-endpoint integration for supervisor readiness only.
Native peer binder supplied by protected held-process registry, never payload.
"""
import asyncio
import struct
import threading
from .protocol import decode
from .contracts import canonical

async def read_frame(endpoint):
    async def read(n):
        data=bytearray()
        while len(data)<n:
            part=await endpoint.read(n-len(data))
            if not part:raise EOFError('Profile readiness EOF')
            data.extend(part)
        return bytes(data)
    n=struct.unpack('!I',await read(4))[0]
    if not 0<n<=4096:raise ValueError('Profile frame bound')
    return decode(await read(n))

async def write_frame(endpoint,value):
    raw=canonical(value).encode()
    if not 0<len(raw)<=4096:raise ValueError('Profile frame bound')
    data=struct.pack('!I',len(raw))+raw
    while data:
        n=await endpoint.write(data)
        if type(n) is not int or not 0<n<=len(data):raise EOFError('Profile readiness short write')
        data=data[n:]

class ReadinessEndpoint:
    def __init__(self,factory,peer_binder,server=None,*,enabled=False):
        self.factory,self.binder,self.server=factory,peer_binder,server
        self.enabled=enabled;self.failed=False;self.close_confirmed=True;self.busy=False
    async def _run(self,request=None):
        if not self.enabled or self.failed or self.busy or self.factory is None or self.binder is None:
            raise PermissionError('Readiness endpoint disabled/quarantined')
        self.busy=True;endpoint=None
        try:
            async with asyncio.timeout(1):
                endpoint=self.factory();self.close_confirmed=False
                if self.server is not None:
                    await endpoint.connect();message=await read_frame(endpoint)
                    if self.binder(endpoint,'client') is not True:raise PermissionError('Wrong custody peer')
                    reply=self.server.status(message)
                    await write_frame(endpoint,reply);return reply
                if self.binder(endpoint,'server') is not True:raise PermissionError('Wrong supervisor peer')
                await write_frame(endpoint,request);reply=await read_frame(endpoint)
                if self.binder(endpoint,'server') is not True:raise PermissionError('Supervisor peer changed')
                return reply
        except BaseException:self.failed=True;raise
        finally:
            try:
                if endpoint is not None:
                    self.close_confirmed=await endpoint.close() is True
                    if not self.close_confirmed:
                        self.failed=True
                        raise PermissionError('Readiness endpoint cleanup unconfirmed')
            finally:self.busy=False
    async def serve_once(self):return await self._run()
    def exchange(self,request):
        # Service guard is synchronous even inside its asyncio RPC dispatcher.
        # Each owned worker has a bounded async I/O loop and closes its endpoint.
        result=[];error=[]
        def run():
            try:result.append(asyncio.run(self._run(request)))
            except BaseException as e:error.append(e)
        worker=threading.Thread(target=run,name='owned-profile-readiness',daemon=True)
        worker.start();worker.join(1.5)
        if worker.is_alive():
            self.failed=True;self.close_confirmed=False
            raise PermissionError('Readiness worker cleanup unconfirmed; owned watchdog must reconcile')
        if error:raise error[0]
        if not self.close_confirmed:raise PermissionError('Readiness endpoint close unconfirmed')
        return result[0]
