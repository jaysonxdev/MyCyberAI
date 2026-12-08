"""Disabled bounded private local RPC, using actual peer-reader injection.
No service registration, generic signing, decryption or key export operation.
"""
import asyncio
import json
import struct
from .contracts import canonical
from .protocol import decode


class CustodyRPC:
    def __init__(self,pipe_factory,role_boundary,peer_binder,*,enabled=False):
        self.factory,self.boundary,self.binder=pipe_factory,role_boundary,peer_binder
        self.enabled=enabled;self.endpoint=None;self.failed=False
    async def _read(self,size):
        raw=bytearray()
        while len(raw)<size:
            part=await self.endpoint.read(size-len(raw))
            if not part:raise EOFError('Private RPC EOF')
            raw.extend(part)
        return bytes(raw)
    async def once(self):
        if not self.enabled or self.failed:raise PermissionError('Custody RPC disabled/quarantined')
        if self.binder is None:raise PermissionError('Actual pipe peer binder missing')
        try:
            self.endpoint=self.factory.create('control')
            async with asyncio.timeout(1):await self.endpoint.connect()
            async with asyncio.timeout(1):
                size=struct.unpack('!I',await self._read(4))[0]
                if not 0<size<=32768:raise ValueError('Private RPC frame bound')
                raw=await self._read(size)
                # Binding happens after the actual read needed for Windows pipe
                # token identification; it must establish SID/image/start/job.
                self.binder(self.endpoint,self.boundary)
                response=self.boundary.dispatch(decode(raw))
                encoded=canonical({'result':response}).encode()
                if len(encoded)>32768:raise ValueError('Private RPC reply bound')
                frame=struct.pack('!I',len(encoded))+encoded;offset=0
                while offset<len(frame):
                    count=await self.endpoint.write(frame[offset:])
                    if type(count) is not int or not 0<count<=len(frame)-offset:raise EOFError('Private RPC short write')
                    offset+=count
        except BaseException:
            self.failed=True
            raise
        finally:
            if self.endpoint is not None:
                if await self.endpoint.close() is not True:self.failed=True
                self.endpoint=None
    async def shutdown(self):
        self.failed=True
        if self.endpoint is not None:
            closed=await self.endpoint.close();self.endpoint=None
            return closed is True
        return True
