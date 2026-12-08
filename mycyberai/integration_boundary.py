"""Unregistered protected-broker client. No SSH/socket/browser/process launcher.

Transport, audit and leases must come from a trusted isolated authority, never
from model/user/API inputs. Validation here is not OS enforcement or signing.
"""
import asyncio
import json
import math
import secrets
import re
from dataclasses import dataclass

class IntegrationBlocked(ValueError):pass

@dataclass(frozen=True)
class Lease:
    session: str
    plan_digest: str
    environment: str
    expires: float
    operations: frozenset[str]
    actions: frozenset[tuple[str,int]]=frozenset()
    authority_verified: bool=False
    gates_accepted: bool=False

class ProtectedBrokerClient:
    """Protocol framing and fail-closed controls for a future protected broker.

    No instance is registered in FastAPI. Live transport remains absent. A lease
    object is NOT a signature or capability; the real broker must verify both.
    """
    def __init__(self,lease,transport=None,audit=None,clock=None):
        import time
        if (not isinstance(lease,Lease) or any(not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',value) for value in (lease.session,lease.environment))
                or not re.fullmatch(r'[a-f0-9]{64}',lease.plan_digest) or type(lease.operations) is not frozenset or type(lease.actions) is not frozenset
                or type(lease.expires) not in (int,float) or not math.isfinite(lease.expires)):
            raise IntegrationBlocked('Lease schema')
        self.lease=lease;self.transport=transport;self.audit=audit
        self.clock=clock or time.time;self.state='DISCONNECTED';self.owner='AI';self.revoked=False
        self.cleanup_confirmed=False;self.lock=asyncio.Lock()
        self.last_clock=None
    def check(self,operation):
        now=self.clock()
        if (type(now) not in (int,float) or not math.isfinite(now) or self.last_clock is not None and now<self.last_clock):
            self.revoked=True;raise IntegrationBlocked('Clock invalid/rollback')
        self.last_clock=now
        if (self.revoked or self.owner!='AI' or self.lease.authority_verified is not True
                or self.lease.gates_accepted is not True or operation not in self.lease.operations
                or not now<self.lease.expires<=now+120 or self.transport is None or self.audit is None):
            raise IntegrationBlocked('Protected authority, transport, audit or gates unavailable')
    async def act(self,operation,action_id):
        # Fixed IDs map to root-controlled destination/argv manifests at broker.
        # No URL, selector, script, shell string or credentials accepted here.
        if operation not in {'session_probe','navigate','screenshot','visible_interaction','form_input','http_observation','terminal_action'} or type(action_id) is not int or not 1<=action_id<=64:
            raise IntegrationBlocked('Unsupported exact action')
        if (operation,action_id) not in self.lease.actions:raise IntegrationBlocked('Action outside approved lease')
        async with self.lock:
            self.check(operation)
            if self.state=='DISCONNECTED' and operation!='session_probe':raise IntegrationBlocked('Protected session probe required')
            if self.state in {'PAUSED','STOPPED','HUMAN_CONTROL','FAILED'}:raise IntegrationBlocked('Controller not actionable')
            nonce=secrets.token_hex(16)
            request={'protocol':'mycyberai-broker-v1','session':self.lease.session,'plan_digest':self.lease.plan_digest,
                     'environment':self.lease.environment,'operation':operation,'action_id':action_id,'nonce':nonce}
            try:
                if self.audit('REQUEST',dict(request)) is not True:raise IntegrationBlocked('Independent request receipt absent')
                self.check(operation)
                raw=await asyncio.wait_for(self.transport(json.dumps(request).encode()),10)
                self.check(operation)
                if not isinstance(raw,bytes) or len(raw)>262144:raise IntegrationBlocked('Broker output bound')
                response=json.loads(raw)
                if (type(response) is not dict or set(response)!={'nonce','session','plan_digest','environment','status','label','observation'}
                        or any(response[k]!=request[k] for k in ('nonce','session','plan_digest','environment'))
                        or response['status']!='ok' or response['label']!='OBSERVED LIVE'
                        or not isinstance(response['observation'],str) or len(response['observation'])>32000):
                    raise IntegrationBlocked('Broker result binding/schema')
                if self.audit('RESULT',dict(response)) is not True:raise IntegrationBlocked('Independent result receipt absent')
                self.check(operation)
                if operation=='session_probe':self.state='OBSERVATION_ONLY'
                return response
            except BaseException:
                self.revoked=True
                if self.state not in {'PAUSED','STOPPED','HUMAN_CONTROL'}:self.state='FAILED'
                raise
    async def control(self,operation):
        if operation not in {'pause','stop','take_control'}:raise IntegrationBlocked('Renewed authority required for Resume/handback')
        if self.state=='STOPPED' and operation!='stop':raise IntegrationBlocked('Stopped session cannot change control mode')
        # No lock wait: revoke locally before contacting a possibly hung broker.
        self.revoked=True;self.owner='HUMAN' if operation=='take_control' else self.owner
        self.state={'pause':'PAUSED','stop':'STOPPED','take_control':'HUMAN_CONTROL'}[operation]
        self.cleanup_confirmed=False
        if self.transport is None:raise IntegrationBlocked('No broker; remote cleanup UNCONFIRMED')
        try:
            binding={'session':self.lease.session,'operation':operation,'nonce':secrets.token_hex(16),
                     'plan_digest':self.lease.plan_digest,'environment':self.lease.environment}
            raw=await asyncio.wait_for(self.transport(json.dumps({'protocol':'mycyberai-broker-v1',**binding}).encode()),3)
            if not isinstance(raw,bytes) or len(raw)>4096:raise IntegrationBlocked('Control output bound')
            receipt=json.loads(raw)
            if receipt!={**binding,'enforced':True}:raise IntegrationBlocked('Remote control not confirmed')
            if receipt['enforced'] is not True:raise IntegrationBlocked('Invalid enforcement receipt')
            if not self.audit or self.audit('CONTROL',dict(receipt)) is not True:raise IntegrationBlocked('Independent control receipt missing')
            self.cleanup_confirmed=operation=='stop'
            return receipt
        except BaseException:
            self.cleanup_confirmed=False;raise
