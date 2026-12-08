r"""Regression test for the strict offline guard (run_offline_strict.py).

Background: the original guard (run_offline.py) patched socket.connect/connect_ex/getaddrinfo only.
On Windows, asyncio's ProactorEventLoop connects through the I/O completion port and never calls
socket.connect, and a numeric IP skips getaddrinfo, so an httpx.AsyncClient request to
127.0.0.1:11434 went through unblocked (one real request reached Ollama at 17:08:49 IST).

This module proves the STRICT guard blocks that path. It must run ONLY under the strict runner:

    cd <repo root>
    set PYTHONPATH=tools\offline_guard
    python tools\offline_guard\run_offline_strict.py test_strict_guard

Safety design: before every probe the guard's saved ORIGINAL functions (module-level names in the
runner, __main__._c/_ce/_gai/_cc/_sc/_ps) are replaced with tripwires. A tripwire fires only for a
guarded port (11434 or the dummy port). If the guard ever failed to block, the tripwire raises
AssertionError and records a hit INSTEAD of delegating to the real connect, so this test can never
reach the real port even when the guard is broken. The dummy port has no listener. Expected runner
summary: blocked_network_attempts > 0 (the deliberate probes).
"""
import asyncio
import os
import re
import socket
import sys
import unittest
from pathlib import Path

import httpx

M = sys.modules['__main__']
REAL = 11434
DUMMY = 59437  # nothing listens here; blocked via the runner's STRICT_EXTRA_BLOCK_PORTS mechanism
GUARDED = {REAL, DUMMY}
NAMES = ('_c', '_ce', '_gai', '_cc', '_sc', '_ps')


def _port(value):
    return value[1] if isinstance(value, tuple) and len(value) > 1 else None


class StrictGuardRegression(unittest.TestCase):
    def setUp(self):
        for name in ('_c', '_ce', '_gai', '_cc', '_sc', 'BLOCKED', '_EXTRA'):
            self.assertTrue(hasattr(M, name), 'run ONLY via run_offline_strict.py (missing %s); the old run_offline.py is not acceptable' % name)
        self.hits = []
        self.saved = {n: getattr(M, n) for n in NAMES if hasattr(M, n)}
        self.extra_before = set(M._EXTRA)
        M._EXTRA.add(DUMMY)
        hits = self.hits

        def sync_trip(orig, label, port_of):
            def trip(*a, **k):
                if port_of(a, k) in GUARDED:
                    hits.append((label, a[1:] if label.startswith('sock') else a))
                    raise AssertionError('REAL %s REACHED for a guarded port' % label)
                return orig(*a, **k)
            return trip

        def async_trip(orig, label, port_of):
            async def trip(*a, **k):
                if port_of(a, k) in GUARDED:
                    hits.append((label, a[1:]))
                    raise AssertionError('REAL %s REACHED for a guarded port' % label)
                return await orig(*a, **k)
            return trip

        s = self.saved
        M._c = sync_trip(s['_c'], 'socket.connect', lambda a, k: _port(a[1]))
        M._ce = sync_trip(s['_ce'], 'socket.connect_ex', lambda a, k: _port(a[1]))
        M._gai = sync_trip(s['_gai'], 'getaddrinfo', lambda a, k: a[1] if len(a) > 1 else k.get('port'))
        M._cc = async_trip(s['_cc'], 'asyncio.create_connection', lambda a, k: a[3] if len(a) > 3 else k.get('port'))
        M._sc = async_trip(s['_sc'], 'asyncio.sock_connect', lambda a, k: _port(a[2]))
        if '_ps' in s:
            M._ps = async_trip(s['_ps'], 'proactor.sock_connect', lambda a, k: _port(a[2]))
        self.blocked_before = len(M.BLOCKED)

    def tearDown(self):
        for n, f in self.saved.items():
            setattr(M, n, f)
        M._EXTRA.clear()
        M._EXTRA.update(self.extra_before)

    def new_blocks(self):
        return M.BLOCKED[self.blocked_before:]

    def assert_blocked_before_connect(self, port, kinds=None):
        self.assertEqual(self.hits, [], 'tripwire fired: the guard did not block port %s before the real connect' % port)
        entries = [b for b in self.new_blocks() if str(port) in b[1]]
        self.assertTrue(entries, 'guard recorded nothing for port %s: %r' % (port, M.BLOCKED[-5:]))
        if kinds:
            self.assertTrue(any(b[0] in kinds for b in entries), entries)

    def test_guard_is_the_strict_one(self):
        self.assertIn('asyncio.create_connection', open(M.__file__, encoding='utf-8').read())
        self.assertIsNot(asyncio.base_events.BaseEventLoop.create_connection, self.saved['_cc'])
        self.assertIsNot(asyncio.base_events.BaseEventLoop.sock_connect, self.saved['_sc'])

    def test_asyncio_create_connection_blocked(self):
        for port in (REAL, DUMMY):
            with self.subTest(port=port):
                async def go():
                    return await asyncio.get_running_loop().create_connection(asyncio.Protocol, '127.0.0.1', port)
                with self.assertRaises(OSError):
                    asyncio.run(go())
                self.assert_blocked_before_connect(port, ('asyncio.create_connection',))

    def test_asyncio_open_connection_blocked(self):
        for port in (REAL, DUMMY):
            with self.subTest(port=port):
                with self.assertRaises(OSError):
                    asyncio.run(asyncio.open_connection('127.0.0.1', port))
                self.assert_blocked_before_connect(port)

    def test_asyncio_sock_connect_blocked(self):
        for port in (REAL, DUMMY):
            with self.subTest(port=port):
                async def go():
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setblocking(False)
                    try:
                        await asyncio.get_running_loop().sock_connect(sock, ('127.0.0.1', port))
                    finally:
                        sock.close()
                with self.assertRaises(OSError):
                    asyncio.run(go())
                self.assert_blocked_before_connect(port, ('asyncio.sock_connect', 'proactor.sock_connect'))

    def test_httpx_async_client_blocked_exact_production_shape(self):
        # Same construction as kali_desktop.cpu_inference.KaliOllamaClient.stream.
        for port in (REAL, DUMMY):
            with self.subTest(port=port):
                async def go():
                    async with httpx.AsyncClient(timeout=httpx.Timeout(5, connect=3), trust_env=False, follow_redirects=False) as client:
                        async with client.stream('POST', 'http://127.0.0.1:%d/api/chat' % port, json={'model': 'x', 'messages': []}) as response:
                            await response.aread()
                with self.assertRaises(httpx.ConnectError):
                    asyncio.run(go())
                self.assert_blocked_before_connect(port)

    def test_httpx_sync_client_blocked(self):
        for port in (REAL, DUMMY):
            with self.subTest(port=port):
                with self.assertRaises(httpx.ConnectError):
                    with httpx.Client(timeout=3, trust_env=False) as client:
                        client.get('http://127.0.0.1:%d/api/version' % port)
                self.assert_blocked_before_connect(port, ('getaddrinfo', 'connect', 'connect_ex'))

    def test_plain_socket_blocked(self):
        for port in (REAL, DUMMY):
            with self.subTest(port=port):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    with self.assertRaises(OSError):
                        sock.connect(('127.0.0.1', port))
                    with self.assertRaises(OSError):
                        sock.connect_ex(('127.0.0.1', port))
                finally:
                    sock.close()
                self.assert_blocked_before_connect(port, ('connect', 'connect_ex'))

    def test_non_loopback_blocked_before_connect(self):
        async def go():
            await asyncio.get_running_loop().create_connection(asyncio.Protocol, '192.0.2.1', 80)
        with self.assertRaises(OSError):
            asyncio.run(go())
        self.assertTrue([b for b in self.new_blocks() if '192.0.2.1' in b[1]])

    def test_tripwire_itself_fires_if_the_guard_were_bypassed(self):
        # Self-check of this test's safety net: route create_connection straight to the tripwire
        # (as if the guard were missing). It must raise and record a hit, never connect.
        guard = asyncio.base_events.BaseEventLoop.create_connection
        asyncio.base_events.BaseEventLoop.create_connection = M._cc
        try:
            async def go():
                await asyncio.get_running_loop().create_connection(asyncio.Protocol, '127.0.0.1', DUMMY)
            with self.assertRaises(AssertionError):
                asyncio.run(go())
            self.assertEqual(len(self.hits), 1)
        finally:
            asyncio.base_events.BaseEventLoop.create_connection = guard
            del self.hits[:]
    def test_positive_control_ordinary_loopback_still_works(self):
        # The guard must block only guarded ports: an ephemeral loopback server remains reachable.
        async def go():
            async def handle(reader, writer):
                writer.write(b'pong')
                await writer.drain()
                writer.close()
            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            self.assertNotIn(port, GUARDED)
            reader, writer = await asyncio.open_connection('127.0.0.1', port)
            data = await reader.read(4)
            writer.close()
            server.close()
            await server.wait_closed()
            return data
        before = len(M.BLOCKED)
        self.assertEqual(asyncio.run(go()), b'pong')
        self.assertEqual(len(M.BLOCKED), before)
        self.assertEqual(self.hits, [])


INVOCATION = re.compile(r'(?:python[\w.\\/:-]*|py|\.exe)\s+(?:-\S+\s+)*[\w.\\/:-]*run_offline\.py', re.I)
BARE = re.compile(r'run_offline\.py')


class DocumentedCommandsDoNotUseTheOldGuard(unittest.TestCase):
    def files(self):
        here = Path(M.__file__).resolve().parent
        roots = [Path.cwd(), here]
        seen = []
        for root in roots:
            patterns = ['*.md', '*.ps1', '*.cmd', '*.bat', '*.sh', 'docs/*.md', 'kali_desktop/*.md', 'tools/offline_guard/*']
            for pattern in patterns:
                for path in root.glob(pattern):
                    if path.is_file() and path.suffix.lower() in ('.md', '.ps1', '.cmd', '.bat', '.sh', '.txt', '') and path not in seen:
                        seen.append(path)
        return seen

    def test_no_documented_test_command_invokes_the_old_runner(self):
        offenders = []
        for path in self.files():
            if path.name == 'DEVELOPMENT_JOURNAL.md':
                continue  # historical narrative of the incident
            for number, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
                if BARE.search(line) and INVOCATION.search(line):
                    offenders.append('%s:%d: %s' % (path, number, line.strip()[:120]))
        self.assertEqual(offenders, [])

    def test_suite_scripts_name_only_the_strict_runner(self):
        scripts = [p for p in self.files() if p.suffix.lower() in ('.ps1', '.cmd', '.bat', '.sh')]
        for path in scripts:
            text = path.read_text(encoding='utf-8', errors='replace')
            self.assertNotRegex(text, r'run_offline(?!_strict)\.py', str(path))


if __name__ == '__main__':
    print('Run via run_offline_strict.py, not directly.', file=sys.stderr)