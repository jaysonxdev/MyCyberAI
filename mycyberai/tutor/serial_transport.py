"""Disabled, binary-clean serial carrier. No devices, keys or services opened here.

The supplied byte endpoint owns cancellation/close. Native enrollment must supply
fresh shared connection context and separate purpose-scoped secret providers.
Never feed a terminal/getty, pyserial URL or model-selected device into this API.
"""
import asyncio
import importlib.metadata
import struct
import time

from .protocol import LIMITS

MAGIC = b'MCTA\x01'
HEADER = struct.Struct('!5sBQ32sI')
DOMAIN = b'MyCyberAI-serial-AES256GCM-v1\0'


class SerialCipher:
    """AES-GCM + directional HKDF keys; context is fresh shared 32-byte nonce.

    Separate from Ed25519 protocol signatures. No handshake, key files or key
    enrollment is implied; protected native provisioning is a release gate.
    """
    def __init__(self, secret, context, role, *, enabled=False):
        if not enabled or role not in ('host', 'guest'):
            raise PermissionError('Serial crypto disabled')
        if type(secret) is not bytes or len(secret) != 32 or type(context) is not bytes or len(context) != 32:
            raise ValueError('Serial key/context size')
        if importlib.metadata.version('cryptography') != '50.0.2':
            raise PermissionError('Pinned serial crypto unavailable')
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
        self.context, self.direction = context, int(role == 'guest')
        self.keys = [AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=context,
                                info=DOMAIN + bytes([d])).derive(secret)) for d in (0, 1)]

    def encrypt(self, sequence, raw):
        header = HEADER.pack(MAGIC, self.direction, sequence, self.context, len(raw) + 16)
        return header + self.keys[self.direction].encrypt(sequence.to_bytes(12, 'big'), raw, DOMAIN + header)

    def decrypt(self, header, ciphertext, sequence):
        magic, direction, counter, context, size = HEADER.unpack(header)
        if (magic != MAGIC or direction != 1 - self.direction or counter != sequence
                or context != self.context or size != len(ciphertext)):
            raise PermissionError('Serial direction/context/replay rejected')
        return self.keys[direction].decrypt(counter.to_bytes(12, 'big'), ciphertext, DOMAIN + header)


class SerialWire:
    """One finite carrier over an already-owned asynchronous byte endpoint.

    endpoint: read(n), write(bytes)->partial count, close()->owned-close bool.
    Endpoint methods must honor cancellation and never perform detached writes.
    A native guard proves NIC-free topology, endpoint and role ownership; it is
    not the old WFP guard. Default is unavailable, including plaintext fallback.
    """
    transport_kind = 'vmware_serial_v1'
    confidentiality = 'AES256_GCM_SOURCE_ONLY_NOT_NATIVE_QUALIFIED'

    def __init__(self, endpoint, cipher, *, enabled=False, native_guard=None,
                 test_mode=False, lifetime=125, monotonic=time.monotonic):
        if not enabled or type(lifetime) not in (int, float) or not 0 < lifetime <= 125:
            raise PermissionError('Serial carrier disabled/deadline')
        if not test_mode and (native_guard is None or native_guard() is not True):
            raise PermissionError('NIC-free native serial admission unavailable')
        if type(cipher) is not SerialCipher:
            raise PermissionError('Authenticated encryption required; no plaintext')
        self.endpoint, self.cipher = endpoint, cipher
        self.evidence_kind = 'test_fixture' if test_mode else 'real_execution'
        self.guard, self.test_mode, self.monotonic = native_guard, test_mode, monotonic
        self.end = monotonic() + lifetime
        self.sent = self.received = self.total = 0
        self.closed = False
        self.close_task = None
        self.send_lock, self.receive_lock = asyncio.Lock(), asyncio.Lock()
        self.carrier_cleanup = self.close

    def remaining(self):
        if self.closed or self.monotonic() >= self.end:
            raise PermissionError('Serial carrier expired/closed')
        if not self.test_mode and self.guard() is not True:
            raise PermissionError('Serial topology/role readiness lost')
        return min(1, self.end - self.monotonic())

    def account(self, count):
        if self.total + count > LIMITS['wire_bytes']:
            raise ValueError('Encrypted serial wire budget')
        self.total += count

    async def exact_read(self, size):
        result = bytearray()
        while len(result) < size:
            chunk = await self.endpoint.read(size - len(result))
            if type(chunk) is not bytes or not chunk or len(chunk) > size - len(result):
                raise EOFError('Serial truncated/invalid read')
            result.extend(chunk)
        return bytes(result)

    async def send(self, raw):
        async with self.send_lock:
            try:
                if type(raw) is not bytes or not 0 < len(raw) <= LIMITS['frame_bytes']:
                    raise ValueError('Serial plaintext frame bound')
                packet = self.cipher.encrypt(self.sent, raw)
                self.account(len(packet)); self.sent += 1
                async with asyncio.timeout(self.remaining()):
                    offset = 0
                    while offset < len(packet):
                        count = await self.endpoint.write(packet[offset:])
                        if type(count) is not int or not 0 < count <= len(packet) - offset:
                            raise EOFError('Serial incomplete write')
                        offset += count
            except BaseException:
                await self.close()
                raise

    async def receive(self):
        async with self.receive_lock:
            try:
                async with asyncio.timeout(self.remaining()):
                    header = await self.exact_read(HEADER.size)
                    magic, direction, sequence, context, size = HEADER.unpack(header)
                    if (magic != MAGIC or direction != 1 - self.cipher.direction or sequence != self.received
                            or context != self.cipher.context or not 16 < size <= LIMITS['frame_bytes'] + 16):
                        raise ValueError('Untrusted serial header rejected')
                    self.account(HEADER.size + size)
                    raw = self.cipher.decrypt(header, await self.exact_read(size), self.received)
                    self.received += 1
                    return raw
            except BaseException:
                await self.close()
                raise

    async def close(self):
        self.closed = True
        async def stop():
            try:
                async with asyncio.timeout(.15):
                    return await self.endpoint.close() is True
            except BaseException:
                return False
        if self.close_task is None:
            self.close_task = asyncio.create_task(stop())
        return await asyncio.shield(self.close_task)
