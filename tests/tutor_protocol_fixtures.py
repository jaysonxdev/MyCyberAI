"""In-memory signature-provider doubles, fake wire/executor. NOT Ed25519 acceptance."""
import asyncio
import hashlib
import tempfile
import time
import hmac
import secrets
from pathlib import Path
from uuid import uuid4
from mycyberai.tutor.contracts import Lab,resolve
from mycyberai.tutor.protocol import task_descriptor
from mycyberai.tutor.protocol_authority import TutorAuthority
from mycyberai.tutor.channel import Channel,MemoryWire
from mycyberai.tutor.broker import BrokerJournal,TutorBroker
from mycyberai.tutor.remote_executor import RemoteTutorExecutor
from mycyberai.tutor.controller import Tutor
from tests.tutor_fixtures import FakeHTTPExecutor

class Keys:
    # The optional pinned Ed25519 provider is absent from the local test venv.
    # HMAC doubles test binding/order/failure paths; native providers remain gated.
    def __init__(self):self.secret=secrets.token_bytes(32)
    def sign(self,data):return hmac.new(self.secret,data,hashlib.sha512).digest()
    def verify(self,data,signature):return hmac.compare_digest(self.sign(data),signature)

class Backend(FakeHTTPExecutor):
    lab=Lab('protocol-fake','owned-http',18080,'/opt/mycyberai-training/protocol-test')
    def resolve_preview(self,request):
        artifacts={k:{'id':k,'sha256':hashlib.sha256(v).hexdigest(),'bytes':len(v),'media_type':'text/plain'} for k,v in self.artifacts.items()}
        return resolve(request,self.lab,artifacts)
    def read_artifact_bytes(self,ident):return self.artifacts[ident]

class Planner:
    async def decide(self,c):
        if c['task_progress']['mode']=='EXPLAIN':return {'finish':[r for group in c['task_progress']['matched_evidence'].values() for r in group]}
        a=c['capabilities'][0]
        return {'request':{'version':1,'capability':a['capability'],'operation':a['operation'],'parameters':{'target_id':c['target_id']}}}
    async def references(self,q,evidence):return [{'evidence_id':evidence[-1]['id'],'field':'http_status'}]

DEFAULT_WIRE_PAIR = None  # evaluator-only injection; normal suites use MemoryWire

class Harness:
    def __init__(self,backend=None,*,wire_pair=None,keys_factory=None):
        self.folder=tempfile.TemporaryDirectory();self.path=str(Path(self.folder.name)/'broker.sqlite')
        self.backend=backend or Backend();self.now=[time.time()];self.clock=lambda:self.now[0]
        self.identity={'lab_identity':self.backend.lab.identity,'guest_boot_id':str(uuid4()),'uid':1001,'gid':1001,
                       'runtime_manifest_digest':'a'*64,'namespace_digest':'b'*64}
        factory=keys_factory or Keys
        self.host,self.guest,self.approval=factory(),factory(),factory()
        a,b=wire_pair or (DEFAULT_WIRE_PAIR() if DEFAULT_WIRE_PAIR else MemoryWire.pair());self.host_wire,self.guest_wire=a,b
        self.host_channel=Channel(a,self.host.sign,self.guest.verify,'host')
        self.guest_channel=Channel(b,self.guest.sign,self.host.verify,'guest')
        self.authority=TutorAuthority(self.approval.sign,self.approval.verify,lambda r:self.remote.local_preview(r),enabled=True,clock=self.clock)
        self.remote=RemoteTutorExecutor(self.host_channel,self.authority,self.backend.lab,self.identity,enabled=True,allow_test_transport=True,clock=self.clock)
        self.journal=BrokerJournal(self.path,test_mode=True)
        self.broker=TutorBroker(self.backend,self.backend.lab,self.identity,self.journal,self.approval.verify,enabled=True,allow_test_executor=True,clock=self.clock)
        self.tutor=Tutor(Planner(),self.backend.lab,self.remote,allow_test_executor=True,required_capabilities=('http_request',))
        self.task=task_descriptor(self.tutor.session,self.backend.lab,self.identity,self.tutor.required_capabilities,self.clock())
        self.window=self.authority.consent_window(self.task,consent=True)
        self.server=None
    async def start(self):
        self.server=asyncio.create_task(self.broker.serve(self.guest_channel))
        await self.remote.connect(self.task,self.window)
        return self
    async def operation(self):
        preview=await self.tutor.propose('Synthetic HTTP observation')
        token=await self.tutor.approve(preview['digest'])
        row=await self.tutor.execute(token)
        return preview,row
    async def close(self):
        if self.tutor.watchdog:
            self.tutor.watchdog.cancel();await asyncio.gather(self.tutor.watchdog,return_exceptions=True)
        await self.remote.close()
        if self.server:
            try:await asyncio.wait_for(self.server,6)
            except BaseException:self.server.cancel();await asyncio.gather(self.server,return_exceptions=True)
        self.folder.cleanup()
