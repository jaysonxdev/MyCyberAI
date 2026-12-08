"""Mock read-only adapter. No VM connection, process, socket, or device access."""
from typing import Protocol
from .updates import release_tuple

class ReadOnlyKaliAdapter(Protocol):
    async def discover(self) -> dict: ...
    async def check_version(self, tool_id: str, minimum: str) -> dict: ...

class MockKaliAdapter:
    VERSIONS={'nmap':'7.95.0','wireshark':'4.4.0','yara':'4.5.0'}
    async def discover(self):
        return {'mock':True,'connected':False,'execution_enabled':False,
                'note':'SIMULATED inventory and versions; no installed software was inspected.',
                'tools':[{'id':key,'version':value,'simulated':True} for key,value in self.VERSIONS.items()]}
    async def check_version(self, tool_id, minimum):
        available=self.VERSIONS.get(tool_id);a,b=release_tuple(available),release_tuple(minimum)
        if b is None: raise ValueError('Expected a major.minor.patch version')
        return {'mock':True,'tool_id':tool_id,'version':available,'minimum':minimum,
                'compatible':a>=b if a else False,'execution_enabled':False}
