"""Offline endpoint doubles only; never opens a serial device or pipe."""
import unittest
from mycyberai.tutor.serial_link_probe import send, receive

class Edges(unittest.IsolatedAsyncioTestCase):
    async def test_short_writes_preserve_every_byte(self):
        class E:
            data=b''
            async def write(self,b):self.data+=b[:2];return min(2,len(b))
        e=E();await send(e,b'abcdef\n');self.assertEqual(e.data,b'abcdef\n')
    async def test_invalid_write_counts_fail_without_retry(self):
        for n in (0,-1,True,None,100):
            class E:
                calls=0
                async def write(self,b):self.calls+=1;return n
            e=E()
            with self.subTest(n=n),self.assertRaises(ValueError):await send(e,b'a')
            self.assertEqual(e.calls,1)
    async def test_exact_frame_bound_and_partial_eof(self):
        class E:
            def __init__(self,b):self.b=iter(b)
            async def read(self,n):return next(self.b,b'')
        self.assertEqual(await receive(E([b'x']*511+[b'\n'])),b'x'*511+b'\n')
        with self.assertRaises(ValueError):await receive(E([b'x']*512+[b'\n']))
        with self.assertRaises(EOFError):await receive(E([b'{',b'"']))
