import json
import struct
import unittest
from mycyberai.tutor.host_custody_rpc import CustodyRPC
from mycyberai.tutor.host_custody_scm import dispatch_service
from mycyberai.tutor.host_custody_entry import main as custody_main,run_enrolled


class EndpointDouble:
    def __init__(self,raw):self.raw=bytearray(raw);self.output=b'';self.closed=False
    async def connect(self):return None
    async def read(self,size):
        part=bytes(self.raw[:min(size,3)]);del self.raw[:len(part)];return part
    async def write(self,raw):self.output+=raw[:5];return min(len(raw),5)
    async def close(self):self.closed=True;return True


class RPCTests(unittest.IsolatedAsyncioTestCase):
    async def test_fragmented_typed_request_requires_peer_binding_and_closes(self):
        raw=json.dumps({'version':1,'method':'preview','parameters':{}}).encode()
        e=EndpointDouble(struct.pack('!I',len(raw))+raw);calls=[]
        class Factory:
            def create(self,kind):return e
        class Boundary:
            def dispatch(self,message):calls.append(message);return {'public':True}
        rpc=CustodyRPC(Factory(),Boundary(),lambda endpoint,boundary:calls.append('BOUND_NATIVE_DOUBLE'),enabled=True)
        await rpc.once()
        self.assertEqual(calls[0],'BOUND_NATIVE_DOUBLE');self.assertEqual(len(calls),2);self.assertTrue(e.closed)
        self.assertIn(b'public',e.output)
    async def test_oversized_and_wrong_peer_never_dispatch(self):
        calls=[]
        class Factory:
            def create(self,kind):return e
        class Boundary:
            def dispatch(self,message):calls.append(message)
        def reject(*args):raise PermissionError('Wrong native role double')
        for raw in [struct.pack('!I',32769),struct.pack('!I',2)+b'{}']:
            e=EndpointDouble(raw);rpc=CustodyRPC(Factory(),Boundary(),reject,enabled=True)
            with self.assertRaises((ValueError,PermissionError)):await rpc.once()
            self.assertTrue(e.closed);self.assertTrue(rpc.failed)
        self.assertFalse(calls)
    async def test_disabled_entrypoints_make_no_native_calls(self):
        with self.assertRaises(PermissionError):await CustodyRPC(None,None,None).once()
        with self.assertRaises(PermissionError):dispatch_service(None,None)
        with self.assertRaises(PermissionError):run_enrolled(None,None)
        with self.assertRaises(PermissionError):custody_main()
