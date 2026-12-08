"""Narrow supervisor readiness contract, separate from fixed whoami RPC.

The compiled host adapter supplies an exact native peer-bound exchange. Neither
profile handles nor token handles cross this interface. No default transport.
"""
from uuid import uuid4
from pathlib import PureWindowsPath
from .host_custody_enrollment import ACCOUNT_SID
from .host_profile_supervisor import validate_profile_path
from .protocol import exact,uuid
from .contracts import canonical

class ProfileReadinessServer:
    def __init__(self,supervisor,lease,custody_peer_guard,boot_id,*,enabled=False):
        uuid(boot_id)
        self.supervisor,self.lease,self.guard,self.boot=supervisor,lease,custody_peer_guard,boot_id
        self.enabled=enabled

    def status(self,request):
        if not self.enabled or self.guard is None or self.guard() is not True:
            raise PermissionError('Exact native custody peer required')
        if len(canonical(request).encode())>4096:raise ValueError('Profile request bound')
        exact(request,{'version','nonce'})
        if type(request['version']) is not int or request['version']!=1:raise ValueError('Profile readiness version')
        uuid(request['nonce'])
        self.lease.require_ready()
        return {'version':1,'nonce':request['nonce'],'boot_id':self.boot,'sid':ACCOUNT_SID,
                'authentication_id':self.supervisor.service_authentication_id(),'profile_path':self.supervisor.path,
                'ready':True}

class CustodyProfileView:
    """Readiness only. Independent supervisor owns unload after service exit.

peer_guard must check actual held supervisor PID/start/token/closure/job, not a
message's self-declared identity. exchange has a compiled <=1-second deadline,
bounded framing and no reconnect/replay fallback. No native handle serialization.
"""
    def __init__(self,exchange,peer_guard,expected_authentication_id,profile_path,boot_id,*,enabled=False):
        import re
        if not re.fullmatch('[0-9a-f]{16}',expected_authentication_id):raise ValueError('Actual authentication ID required')
        validate_profile_path(profile_path);uuid(boot_id)
        self.exchange,self.guard=exchange,peer_guard;self.auth=expected_authentication_id
        self.path,self.boot,self.enabled,self.closed=profile_path,boot_id,enabled,False

    def require_ready(self):
        if not self.enabled or self.closed or self.exchange is None or self.guard is None or self.guard() is not True:
            raise PermissionError('Native supervisor profile view unavailable')
        nonce=str(uuid4());reply=self.exchange({'version':1,'nonce':nonce})
        if len(canonical(reply).encode())>4096:raise ValueError('Profile reply bound')
        exact(reply,{'version','nonce','boot_id','sid','authentication_id','profile_path','ready'})
        if (type(reply['version']) is not int or reply['version']!=1 or reply['nonce']!=nonce
            or reply['boot_id']!=self.boot or reply['sid']!=ACCOUNT_SID or reply['authentication_id']!=self.auth
            or PureWindowsPath(reply['profile_path'])!=PureWindowsPath(self.path) or reply['ready'] is not True
            or self.guard() is not True):raise PermissionError('Stale/unbound profile readiness receipt')
        return True

    def close(self):
        # No remote unload command: supervisor waits for actual owned service
        # exit/registry closure then independently releases its own load handle.
        self.closed=True
