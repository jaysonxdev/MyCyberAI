"""Offline unittest runner with a no-network guard. Lives outside the repo."""
import os, sys, socket, unittest, ipaddress
# t82u: refuse browser_* scripts, wildcards and JS files before anything is imported or run. Those need the owner's explicit approval
# (tests/local_services_gate, docs/TESTING.md); this runner only runs reviewed Python unittest modules by name.
def _refuse_unsafe_names(names):
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        sys.path.insert(0, here)              # only for this import; removed again so it cannot shadow anything later
        try:
            import service_scan
        finally:
            sys.path.remove(here)
        bad = service_scan.refused_suite_names(names)
    except ImportError:                       # runner copied away from its helper: refuse conservatively
        bad = [(n, 'unsafe suite name') for n in names if 'browser_' in n or any(c in n for c in '*?[]') or n.endswith(('.cjs', '.js', '.mjs'))]
    if bad:
        for name, why in bad:
            sys.stderr.write('REFUSED by the offline runner: %s (%s)\n' % (name, why))
        sys.stderr.write('Nothing was loaded or run.\n')
        sys.exit(3)
_refuse_unsafe_names(sys.argv[1:])
ROOT = os.getcwd()
sys.dont_write_bytecode = True
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
for k in list(os.environ):
    if k.startswith('MYCYBERAI_'):
        del os.environ[k]
for k in ('MYCYBERAI_KALI_SSH_ENABLED','MYCYBERAI_LAB_ENABLED','MYCYBERAI_LIVE_TEACHER_ENABLED','MYCYBERAI_RESEARCH_ONLINE','MYCYBERAI_RESEARCH_SCHEDULER'):
    os.environ[k] = '0'
sys.path[:0] = [ROOT, os.path.join(ROOT, 'tests')]
BLOCKED = []
LOOP = {'127.0.0.1', '::1', 'localhost', None, ''}
_EXTRA = {int(p) for p in os.environ.get('STRICT_EXTRA_BLOCK_PORTS', '').split(',') if p.strip()}
def _blocked_port(p):
    try: p = int(p)
    except Exception: return False
    return p == 11434 or p in _EXTRA
def _port(a):
    return a[1] if isinstance(a, tuple) and len(a) > 1 else None
def _allowed(a):
    host = a[0] if isinstance(a, tuple) else None
    if isinstance(host, bytes): host = host.decode()
    return host in LOOP and not _blocked_port(_port(a))
_c, _ce = socket.socket.connect, socket.socket.connect_ex
def connect(self, a):
    if self.family != getattr(socket, "AF_UNIX", -1) and not _allowed(a):
        BLOCKED.append(('connect', str(a))); raise OSError('network blocked by offline test guard')
    return _c(self, a)
def connect_ex(self, a):
    if self.family != getattr(socket, "AF_UNIX", -1) and not _allowed(a):
        BLOCKED.append(('connect_ex', str(a))); raise OSError('network blocked by offline test guard')
    return _ce(self, a)
_gai = socket.getaddrinfo
def getaddrinfo(host, port, *a, **k):
    h = host.decode() if isinstance(host, bytes) else host
    if h not in LOOP or _blocked_port(port):
        BLOCKED.append(('getaddrinfo', '%s:%s' % (host, port))); raise OSError('network blocked by offline test guard')
    return _gai(host, port, *a, **k)
socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = connect, connect_ex, getaddrinfo
# ---- STRICT additions: asyncio/httpx on Windows (ProactorEventLoop) bypasses socket.connect ----
import asyncio, asyncio.base_events
_cc = asyncio.base_events.BaseEventLoop.create_connection
async def create_connection(self, protocol_factory, host=None, port=None, *a, **k):
    if _blocked_port(port) or (host is not None and str(host) not in LOOP and not str(host).startswith('127.')):
        BLOCKED.append(('asyncio.create_connection', '%s:%s' % (host, port))); raise OSError('network blocked by strict offline test guard')
    return await _cc(self, protocol_factory, host, port, *a, **k)
asyncio.base_events.BaseEventLoop.create_connection = create_connection
_sc = asyncio.base_events.BaseEventLoop.sock_connect
async def sock_connect(self, sock, address):
    if sock.family != getattr(socket, 'AF_UNIX', -1) and not (isinstance(address, tuple) and str(address[0]) in LOOP and not _blocked_port(address[1])):
        BLOCKED.append(('asyncio.sock_connect', str(address))); raise OSError('network blocked by strict offline test guard')
    return await _sc(self, sock, address)
asyncio.base_events.BaseEventLoop.sock_connect = sock_connect
try:
    import asyncio.proactor_events as _pe
    if hasattr(asyncio, 'ProactorEventLoop'):
        _ps = asyncio.ProactorEventLoop.sock_connect
        async def p_sock_connect(self, sock, address):
            if sock.family != getattr(socket, 'AF_UNIX', -1) and not (isinstance(address, tuple) and str(address[0]) in LOOP and not _blocked_port(address[1])):
                BLOCKED.append(('proactor.sock_connect', str(address))); raise OSError('network blocked by strict offline test guard')
            return await _ps(self, sock, address)
        asyncio.ProactorEventLoop.sock_connect = p_sock_connect
except Exception: pass
# ---- end STRICT additions ----
mods = sys.argv[1:]
suite = unittest.defaultTestLoader.loadTestsFromNames(mods) if mods else unittest.TestSuite()
res = unittest.TextTestRunner(verbosity=1, buffer=True).run(suite)
print('SUMMARY run=%d failures=%d errors=%d skipped=%d blocked_network_attempts=%d' % (res.testsRun, len(res.failures), len(res.errors), len(res.skipped), len(BLOCKED)))
for b in BLOCKED[:20]: print('BLOCKED', b)
sys.exit(0 if res.wasSuccessful() else 1)


