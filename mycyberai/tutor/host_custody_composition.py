"""Disabled native composition over enrolled OS capabilities. No auto-loading.

The native build supplies held process/job/closure/metadata/handler capabilities;
neither RPC nor profile JSON can provide Python callbacks or activation flags.
"""
import copy
import asyncio
import time
from .host_roles import ProtectedHostRoles,verify_service_token,METHODS
from .host_role_pipe import CustodyPipeFactory
from .host_peer_binding import WindowsRolePeerBinder
from .host_custody_rpc import CustodyRPC
from .host_custody_enrollment import validate_enrollment,CODE_ROOT


class HostComposition:
    def __init__(self,profile,native,*,enabled=False,monotonic=time.monotonic):
        if not enabled or native is None:raise PermissionError('Native host composition disabled')
        self.profile=copy.deepcopy(validate_enrollment(profile));self.native=native
        self.clock=monotonic;self.deadline=monotonic()+60;self.completed=False;self.clean=False
        def service_guard():
            if self.completed or self.clock()>=self.deadline:return False
            evidence=native.service_evidence()
            verified=verify_service_token(evidence,profile['account_sid'],profile['service_name'],
                                        CODE_ROOT+r'\authority\python.exe',profile['runtime_digest'])
            if verified is not True or native.profile_ready() is not True:
                raise PermissionError('Held service profile lease unavailable')
            return True
        self.service_guard=service_guard
        if service_guard() is not True:raise PermissionError('Actual service evidence unavailable')
        handlers=native.typed_handlers()
        if set(handlers)!=set.union(*METHODS.values()):raise PermissionError('Incomplete/unreviewed host handlers')
        self.boundary=ProtectedHostRoles({},None,service_guard,handlers,enabled=True)
        self.factory=CustodyPipeFactory(profile['account_sid'],profile['operator_sid'],service_guard,enabled=True)
        binder=WindowsRolePeerBinder(profile['operator_sid'],profile['boot_id'],native.launch_closure_guard,enabled=True)
        def bind(endpoint,boundary):
            live=native.owned_launch_bindings()
            if not isinstance(live,dict) or set(live)-set(profile['roles']):raise PermissionError('Unknown owned role launch')
            for role,actual in live.items():
                expected=profile['roles'][role]
                for key in ('sid','image','runtime_digest'):
                    if actual.get(key)!=expected[key]:raise PermissionError('Role enrollment mismatch')
                if actual.get('boot_id')!=profile['boot_id']:raise PermissionError('Role boot changed')
            boundary.bindings=copy.deepcopy(live);binder(endpoint,boundary)
        self.rpc=CustodyRPC(self.factory,self.boundary,bind,enabled=True)
    async def once(self):
        if not self.service_guard():raise PermissionError('Custody guard/deadline lost')
        await self.rpc.once()
    async def shutdown(self):
        self.completed=True
        try:local=await self.rpc.shutdown()
        except BaseException:local=False
        # Owned cleanup and disposable-secret disposal survive readiness expiry.
        try:
            async with asyncio.timeout(5):native_clean=await self.native.cleanup_owned()
        except BaseException:native_clean=False
        self.clean=local is True and native_clean is True
        if not self.clean:raise PermissionError('Host custody cleanup unconfirmed')
        return True
