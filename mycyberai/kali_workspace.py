"""v0.8 offline interfaces. No SSH/browser launcher or credential access."""
from urllib.parse import urlsplit
from datetime import datetime, timezone
from .knowledge.ssh import SSHFailure
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool

APPROVED_DOCUMENTS=frozenset({'https://www.kali.org/docs/','https://docs.python.org/3/'})

def approved_url(url):
    # Exact editorial documents only. Not an egress/DNS enforcement mechanism.
    if not isinstance(url,str) or len(url)>2048 or url not in APPROVED_DOCUMENTS:return False
    parsed=urlsplit(url)
    return parsed.scheme=='https' and not parsed.username and not parsed.password and not parsed.fragment

def diagnostic_result(code):
    """Fixture failure classification, never a live success assertion."""
    return {'host_key':'MISMATCH' if code=='host_key_mismatch' else 'UNVERIFIED',
            'helper_authentication':'FAILED' if code=='authentication_failed' else 'UNVERIFIED',
            'reachability':'UNVERIFIED','ssh_transport':'DISCONNECTED',
            'read_only_capability':'UNAVAILABLE','last_verified_at':None,
            'evidence':'OFFLINE_CLASSIFICATION','diagnostic':code if code in {'host_key_mismatch','authentication_failed','timeout','disconnected'} else 'unverified'}

class BrowserFixture:
    """State tests only. Produces no screenshot, navigation or authorization."""
    def __init__(self,audit):self.audit=audit;self.state='DISCONNECTED';self.generation=0
    def start(self,consent,url):
        if consent is not True or not approved_url(url):raise ValueError('Consent/destination denied')
        self.audit('SIMULATED_SESSION_INTENT','SIMULATED');self.state='CONNECTING'
        return self.generation
    def observe(self,generation):
        if generation!=self.generation or self.state!='CONNECTING':raise ValueError('Stale/stopped session')
        self.audit('SIMULATED_OBSERVATION','SIMULATED');self.state='OBSERVATION_ONLY'
        return {'label':'SIMULATED','state':self.state,'interactive_authorized':False}
    def redirect(self,url):raise ValueError('Redirects denied; new separately approved navigation required')
    def stop(self):
        self.generation+=1;self.state='DISCONNECTED' # Stop first, even if audit fails.
        self.audit('SIMULATED_STOP','SIMULATED')

class SessionRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    consent: StrictBool=False
    destination: str=Field(default='',max_length=2048)

class CheckRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    consent: StrictBool=False

class KaliWorkspace:
    def __init__(self,store,settings,knowledge):
        self.store,self.settings,self.knowledge=store,settings,knowledge
        self.state='DISCONNECTED'
        self.connection=diagnostic_result('unverified')
        self.connection['evidence']='CONFIGURATION_ONLY'
    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS browser_interface_audit(
                seq INTEGER PRIMARY KEY, at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                event TEXT NOT NULL, label TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS browser_audit_no_update BEFORE UPDATE ON browser_interface_audit
                BEGIN SELECT RAISE(ABORT,'append only'); END;
                CREATE TRIGGER IF NOT EXISTS browser_audit_no_delete BEFORE DELETE ON browser_interface_audit
                BEGIN SELECT RAISE(ABORT,'append only'); END;''')
    def audit(self,event,label='INTERFACE_ONLY'):
        with self.store.connect() as db:
            if db.execute('SELECT count(*) FROM browser_interface_audit').fetchone()[0]>=4096:raise ValueError('Audit capacity reached; operator retention review required')
            db.execute('INSERT INTO browser_interface_audit(event,label) VALUES (?,?)',(event,label))
    def status(self):
        with self.store.connect() as db:
            records=[dict(r) for r in db.execute('SELECT * FROM browser_interface_audit ORDER BY seq DESC LIMIT 50')]
        return {'connection':{**self.connection,
                              'configured_enabled':self.settings.kali_ssh_enabled,
                              'note':'Timestamped request snapshot only; no idle socket. Existing helper opens one SSH process per request.'},
                'browser':{'state':self.state,'label':'NO_OBSERVATION','interactive_authorized':False,
                           'source_label_vocabulary':['SIMULATED','RECORDED','OBSERVED LIVE','INTERACTIVE LIVE'],
                           'supported_states':['DISCONNECTED','CONNECTING','OBSERVATION_ONLY','AUTHORIZED_SESSION'],
                           'note':'States beyond disconnected are offline fixtures only; runtime adapter absent.'},
                'gate_a':'BLOCKED','gate_b':'UNAUTHORIZED','gate_c':'UNAUTHORIZED','execution_enabled':False,
                'approved_document_candidates':sorted(APPROVED_DOCUMENTS),'audit':records}
    def router(self):
        r=APIRouter(prefix='/api/kali-workspace',tags=['kali-workspace'])
        @r.get('/status')
        def status():return self.status()
        @r.post('/connection/check')
        async def check(req:CheckRequest):
            if not req.consent or not self.settings.kali_ssh_enabled or self.settings.kali_user!='mycyberai_ro':
                self.audit('READONLY_CHECK_BLOCKED')
                raise HTTPException(403,'Explicit consent and existing enabled mycyberai_ro authorization required. No SSH request performed.')
            self.connection=diagnostic_result('unverified')
            self.audit('READONLY_CHECK_REQUESTED') # Fail closed before network.
            generation=self.knowledge.ssh.generation
            try:
                result=await self.knowledge.ssh.connect() # Existing fixed diagnostics protocol only.
                if generation!=self.knowledge.ssh.generation or result.get('connected') is not True or result.get('mock') is not False:
                    raise SSHFailure('disconnected')
                self.audit('READONLY_HANDSHAKE_HELPER_SUCCESS','TRANSPORT_RESULT')
                self.connection={'reachability':'REACHABLE_AT_CHECK','ssh_transport':'VERIFIED_REQUEST_CLOSED',
                                 'host_key':'PIN_VERIFIED','helper_authentication':'VERIFIED',
                                 'read_only_capability':'AVAILABLE_AT_CHECK','last_verified_at':datetime.now(timezone.utc).isoformat(),
                                 'evidence':'SUCCESSFUL_PINNED_HELPER_REQUEST','diagnostic':'ok'}
            except Exception as exc:
                self.knowledge.ssh.disconnect_now()
                code=exc.code if isinstance(exc,SSHFailure) else 'unverified'
                self.connection=diagnostic_result(code)
                self.connection['evidence']='TRANSPORT_FAILURE' if isinstance(exc,SSHFailure) else 'VERIFICATION_INCOMPLETE'
                self.audit('READONLY_CHECK_FAILED')
                raise HTTPException(409,'Read-only verification failed: '+self.connection['diagnostic']+'. No lab authorization granted.') from None
            return self.status()
        @r.post('/browser/session')
        def session(req:SessionRequest):
            if req.consent is not True or not approved_url(req.destination):
                self.audit('SESSION_CONSENT_OR_DESTINATION_DENIED')
                raise HTTPException(403,'Explicit consent and approved destination required')
            self.audit('SESSION_BLOCKED_GATES_AND_ADAPTER')
            raise HTTPException(403,'Consent is not authorization. Browser adapter/OS containment/audit acceptance and gate approvals pending.')
        @r.post('/disconnect')
        async def disconnect():
            self.state='DISCONNECTED'
            self.connection=diagnostic_result('disconnected')
            self.knowledge.ssh.disconnect_now()
            self.audit('DISCONNECT')
            return {'state':'DISCONNECTED','execution_enabled':False}
        return r
