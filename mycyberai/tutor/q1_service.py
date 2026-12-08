"""Fixed host-only active-Q1 service. No general tutor/guest execution route.
Service startup requires fresh protected context and native observations.
"""
import asyncio
import ctypes as C
import gc
import hashlib
import hmac
import secrets
from pathlib import Path,PureWindowsPath
from .q1_native import Native
from .q1_io import read_public,seal_role,BOOTSTRAP
from .q1_bootstrap import context,Event,open_control_job,Q1ProfileView,RemoteJobProof
from .host_custody_enrollment import CODE_ROOT,ACCOUNT_SID,OPERATOR_SID
from .host_custody_scm import dispatch_service
from .host_service_evidence import WindowsServiceEvidence
from .host_roles import verify_service_token
from .host_owned_launches import WindowsOwnedLaunches
from .host_peer_binding import WindowsRolePeerBinder
from .host_profile_pipe import WindowsProfilePipe,WindowsProfilePeer
from .host_readiness_endpoint import ReadinessEndpoint
from .host_role_pipe import CustodyPipeFactory
from .host_custody_rpc import CustodyRPC
from .contracts import digest
from .protocol import exact,uuid

def disposable_challenge(run_id,nonce,guard):
    """Only called after exact native operator peer admission. No key export.
    Separate memory-only test keys per purpose. Native library copies are not
    claimed securely erased; verified service exit is the final memory boundary.
    """
    if guard() is not True:raise PermissionError('Q1 private gate lost')
    import importlib.metadata
    from .provider_pins import PROVIDER_PIN
    if importlib.metadata.version('cryptography')!=PROVIDER_PIN:raise PermissionError('Q1 provider drift')
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .host_key_custody import UserDPAPI
    materials=[bytearray(secrets.token_bytes(32)) for _ in range(3)]
    try:
        message=('MyCyberAI-Q1-public|'+run_id+'|'+nonce).encode();entropy=b'MyCyberAI-Q1-DPAPI|'+run_id.encode()
        dpapi=UserDPAPI(guard,enabled=True);blob=dpapi.transform(bytes(materials[0]),entropy)
        plaintext=dpapi.transform(blob,entropy,decrypt=True)
        if not hmac.compare_digest(plaintext,materials[0]):raise PermissionError('Native Q1 DPAPI roundtrip failed')
        if guard() is not True:raise PermissionError('Q1 expired before signing')
        key=Ed25519PrivateKey.from_private_bytes(bytes(materials[1]));signature=key.sign(message)
        key.public_key().verify(signature,message)
        if guard() is not True:raise PermissionError('Q1 expired before AEAD')
        cipher=AESGCM(bytes(materials[2]));iv=secrets.token_bytes(12);encrypted=cipher.encrypt(iv,message,b'MyCyberAI-Q1-AEAD')
        if cipher.decrypt(iv,encrypted,b'MyCyberAI-Q1-AEAD')!=message:raise PermissionError('Native Q1 AEAD failed')
        return {'scope':'DISPOSABLE_HOST_Q1_ONLY','dpapi_roundtrip':True,'ed25519_verified':True,'aead_roundtrip':True,
                'dpapi_ciphertext_hex':blob.hex(),'dpapi_entropy_hex':entropy.hex(),'operational_keys':False,'native_tutor_execution':False}
    finally:
        for material in materials:
            C.memset(C.addressof((C.c_ubyte*len(material)).from_buffer(material)),0,len(material))
        gc.collect()

class Q1Boundary:
    def __init__(self,run_id,guard,private_guard,bindings,challenge_factory=disposable_challenge):
        self.run_id,self.guard,self.private_guard,self.bindings=run_id,guard,private_guard,bindings
        self.challenge_factory=challenge_factory;self.reader=None;self.used=set();self.private_count=0;self.rejections=0;self.result=None
    def dispatch(self,message):
        if self.guard() is not True or self.reader is None:raise PermissionError('Q1 native peer unavailable')
        peer=self.reader();expected=self.bindings.get('operator')
        if (not expected or peer.get('role')!='operator' or peer.get('sid')!=OPERATOR_SID or peer.get('elevated') is not True
            or peer.get('owned_launch') is not True or any(peer.get(k)!=v for k,v in expected.items())):raise PermissionError('Q1 exact operator peer rejected')
        exact(message,{'version','method','parameters'})
        if type(message['version']) is not int or message['version']!=1:raise ValueError('Q1 RPC version')
        p=message['parameters']
        if message['method']=='q1.challenge':
            exact(p,{'run_id','nonce'});uuid(p['nonce'])
            if p['run_id']!=self.run_id or self.private_count or p['nonce'] in self.used:raise PermissionError('Q1 replay/second challenge rejected')
            self.used.add(p['nonce'])
            if self.private_guard() is not True:raise PermissionError('Q1 native private gate lost')
            self.private_count+=1 # reservation precedes private work; never retry ambiguous work
            self.result=self.challenge_factory(self.run_id,p['nonce'],self.private_guard)
            return self.result
        if message['method']=='q1.results':
            exact(p,{'run_id'})
            if p['run_id']!=self.run_id:raise PermissionError('Wrong Q1 session')
            return {'private_operations':self.private_count,'rejected_connections':self.rejections,'challenge_completed':self.result is not None}
        raise PermissionError('No operational tutor method in Q1')

class ServiceHost:
    def __init__(self,native,ctx,manifest,authority_closure,handles,event,control_job,construction=None):
        self.n,self.c,self.m,self.authority,self.handles,self.event,self.control=native,ctx,manifest,authority_closure,handles,event,control_job
        self.completed=False;self.rpc=None;self.private=[];self.closures=[authority_closure]
        if construction is not None:construction.append(self)
        supervisor=seal_role(native,manifest,'supervisor');self.closures.append(supervisor)
        operator=seal_role(native,manifest,'operator');self.closures.append(operator)
        sup=ctx['watchdog'];op=ctx['operator']
        peer=WindowsProfilePeer(handles['watchdog'],control_job,supervisor,sup['pid'],sup['start_identity'],supervisor=True,enabled=True)
        endpoint=ReadinessEndpoint(WindowsProfilePipe(self.preliminary,enabled=True),peer,enabled=True)
        self.view=Q1ProfileView(endpoint,native,peer,ctx,event)
        job=RemoteJobProof(self.view,native,ctx['worker_job'])
        self.evidence=WindowsServiceEvidence(authority_closure,digest(authority_closure.sealed),job,enabled=True)
        self.launches=WindowsOwnedLaunches({'boot_id':ctx['boot']['id'],'roles':{'operator':{'sid':OPERATOR_SID,'image':str(Path(CODE_ROOT)/'operator/python.exe'),'runtime_digest':digest(operator.sealed)}}},enabled=True)
        self.launches.register('operator',handles['operator'],control_job,operator)
        if not self.guard():raise PermissionError('Q1 service admission failed')
        self.boundary=Q1Boundary(ctx['run_id'],self.guard,self.guard,self.launches.snapshot())
        self.factory=CustodyPipeFactory(ACCOUNT_SID,OPERATOR_SID,self.guard,enabled=True)
        self.binder=WindowsRolePeerBinder(OPERATOR_SID,ctx['boot']['id'],self.launches.guard,enabled=True)
        self.private.append(self.factory.create('private'));self.private.append(self.factory.create('recovery'))
    def preliminary(self):
        if self.completed or self.event.revoked() or self.n.tick()>=self.c['expires_tick'] or not self.n.same_boot(self.c['boot']):return False
        for role in ('operator','watchdog'):
            actual=self.n.observe(self.handles[role]);expected=self.c[role]
            if not self.n.alive(self.handles[role]) or actual!=expected or not self.n.member(self.handles[role],self.control):return False
        return self.authority.check() is True
    def guard(self):
        if not self.preliminary():return False
        if hasattr(self,'launches'):self.launches.snapshot()
        return verify_service_token(self.evidence(),ACCOUNT_SID,'MyCyberAI-TutorCustody',str(Path(CODE_ROOT)/'authority/python.exe'),digest(self.authority.sealed))
    async def once(self):
        if not self.guard():raise PermissionError('Q1 guard/expiry/supervisor lost')
        self.rpc=CustodyRPC(self.factory,self.boundary,self.binder,enabled=True)
        try:await self.rpc.once()
        except PermissionError:
            self.boundary.rejections+=1
            if not self.guard() or self.boundary.rejections>3:raise
            # A rejected unauthenticated connection has performed no operation.
            # New connections are independently bound; no request is replayed.
        finally:self.rpc=None
    async def shutdown(self):
        self.completed=True;okay=True
        if self.rpc is not None:
            try:okay=await self.rpc.shutdown() is True
            except BaseException:okay=False
        for endpoint in self.private:
            try:okay=(await endpoint.close() is True) and okay
            except BaseException:okay=False
        self.private=[]
        for closure in self.closures:
            try:closure.release()
            except BaseException:okay=False
        for handle in (*self.handles.values(),self.control):
            try:okay=bool(self.n.close(handle)) and okay
            except BaseException:okay=False
        try:self.event.close()
        except BaseException:okay=False
        if not okay:raise PermissionError('Q1 service cleanup unconfirmed')
        return True

def qualification_startup():
    """Called only by fixed service entry when a protected ARMED record exists.
    Nothing from CLI/environment can create that administrator authorization.
    """
    n=Native();current=n.sec.identity()
    if current['sid']!=ACCOUNT_SID or current['elevated'] is not False or PureWindowsPath(current['image'])!=PureWindowsPath(CODE_ROOT)/'authority/python.exe':raise PermissionError('Q1 service identity rejected')
    c,m=context(n);closure=None;event=None;control=None;handles={}
    ownership={'transferred':False}
    try:
        closure=seal_role(n,m,'authority');event=Event(n,c['revoke_event']);control=open_control_job(n,c)
        for role in ('operator','watchdog'):
            h=n.process(c[role]['pid']);handles[role]=h
            if n.observe(h)!=c[role] or not n.alive(h) or not n.member(h,control):raise PermissionError('Actual Q1 bootstrap peer changed')
        def preliminary():return not event.revoked() and n.tick()<c['expires_tick'] and n.same_boot(c['boot']) and all(n.alive(x) for x in handles.values()) and closure.check() is True
        def factory():
            # Availability wait only: no private/provider operation or retry.
            import time
            end=min(c['expires_tick'],n.tick()+12000)
            while preliminary() and n.tick()<end:
                try:
                    ready=read_public(n,BOOTSTRAP/'q1-ready.json',32768)
                    if ready.get('run_id')==c['run_id']:break
                except FileNotFoundError:pass
                time.sleep(.02)
            else:raise TimeoutError('Q1 profile readiness startup deadline')
            partial=[]
            try:
                host=ServiceHost(n,c,m,closure,handles,event,control,partial);ownership['transferred']=True;return host
            except BaseException:
                if partial:
                    ownership['transferred']=True
                    asyncio.run(partial[0].shutdown())
                raise
        return dispatch_service(factory,preliminary,enabled=True)
    finally:
        # Idempotent native CloseHandle attempts are not used as acceptance:
        # ownership transfers to host only if construction succeeded.
        if closure is not None:closure.release()
        if not ownership['transferred']:
            for h in handles.values():n.close(h)
            if control:n.close(control)
            if event:event.close()
