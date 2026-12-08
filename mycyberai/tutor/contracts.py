"""Version-one bounded tool contracts; model parameters never become shell text."""
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Protocol, AsyncIterator


class TerminalExecutor(Protocol):
    """Future transport implementation must attest scope and own all session children.

    start returns after verified listener readiness; stop addresses owned handles only.
    cleanup must terminate/reap and independently reconcile owned listeners/resources.
    No implementation is installed or accepted by these contracts.
    """
    evidence_kind: str
    def execute(self,session_id:str,request_id:str,preview:dict) -> AsyncIterator[dict]: ...
    async def cleanup(self,session_id:str) -> bool: ...


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)


def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()


CAPABILITIES = (
    ('http_fixture','start','ordinary'),('http_fixture','stop','ordinary'),
    ('http_fixture','inspect','ordinary'),('http_request','get','ordinary'),
    ('socket_observation','listeners','ordinary'),('socket_observation','owned_process','ordinary'),
    ('session_artifact','read','ordinary'),('system_identity','whoami','ordinary'))


@dataclass(frozen=True)
class Lab:
    identity: str
    target_id: str
    port: int
    cwd: str

    def validate(self):
        if (type(self.identity) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',self.identity)
            or type(self.target_id) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',self.target_id)
            or type(self.port) is not int or type(self.cwd) is not str
            or not 1024<=self.port<=65535 or not re.fullmatch(r'/opt/mycyberai-training/[A-Za-z0-9_/-]{1,128}',self.cwd)):
            raise ValueError('Enrolled lab scope required')
        if any(x in self.cwd for x in ('..','\x00','\\')):raise ValueError('Invalid workspace')
        return self


def capabilities(fixture_state=None,artifact_ids=None):
    descriptions={
        ('system_identity','whoami'):'Run the enrolled whoami executable once with no arguments as the isolated ordinary user.',
        ('http_fixture','start'):'Start the owned training HTTP listener and wait for readiness. No fixture is initially running.',
        ('http_fixture','inspect'):'Inspect whether the owned fixture is ready, without starting it.',
        ('http_fixture','stop'):'Stop the owned fixture, retaining session evidence.',
        ('http_request','get'):'Perform one HTTP GET to the enrolled fixture. Requires a ready fixture; a connection failure is evidence, not success.',
        ('socket_observation','listeners'):'Observe the enrolled port listener; does not create it.',
        ('socket_observation','owned_process'):'Inspect owned fixture process state; does not create it.',
        ('session_artifact','read'):'Read a retained session artifact by its recorded ID, never an arbitrary file path.'}
    return [{'version':1,'capability':c,'operation':o,'privilege':p,
             'description':descriptions[(c,o)],
             'parameters':({'artifact_id':'retained session artifact identifier'} if c=='session_artifact'
                           else {'target_id':'enrolled target identifier'}),'interactive':False}
            for c,o,p in CAPABILITIES
            if not (fixture_state is not None and c=='http_request' and fixture_state!='ready')
            and not (artifact_ids is not None and c=='session_artifact' and not artifact_ids)]


def resolve(request, lab, artifacts=None):
    lab.validate()
    if (type(request) is not dict or set(request)!={'version','capability','operation','parameters'}
        or type(request['version']) is not int or request['version']!=1
        or (request['capability'],request['operation'],'ordinary') not in CAPABILITIES
        or type(request['parameters']) is not dict):
        raise ValueError('Unsupported capability or parameters')
    key=(request['capability'],request['operation'])
    broker=None
    if key==('session_artifact','read'):
        params=request['parameters']
        if set(params)!={'artifact_id'} or type(params['artifact_id']) is not str:
            raise ValueError('Owned artifact identifier required')
        artifact=(artifacts or {}).get(params['artifact_id'])
        if artifact is None:raise ValueError('Artifact does not belong to this session')
        argv=None;broker='read_owned_artifact'
    elif request['parameters']!={'target_id':lab.target_id}:
        raise ValueError('Target does not belong to enrolled lab')
    elif key==('system_identity','whoami'):
        argv=['/usr/bin/whoami']
    elif key==('http_fixture','inspect'):
        argv=None;broker='inspect_owned_fixture'
    elif key==('socket_observation','owned_process'):
        argv=None;broker='inspect_owned_process'
    elif key==('http_fixture','start'):
        argv=['/usr/bin/python3','-I','-B','-m','mycyberai_lab_fixture','--bind','127.0.0.1','--port',str(lab.port)]
    elif key==('http_request','get'):
        argv=['/usr/bin/curl','--disable','--silent','--show-error','--noproxy','*','--proto','=http',
              '--max-redirs','0','--max-time','10','--include',f'http://127.0.0.1:{lab.port}/']
    elif key==('socket_observation','listeners'):
        argv=['/usr/bin/ss','-H','-ltn','sport = :'+str(lab.port)]
    else:argv=None;broker='stop_owned_fixture'
    value={'version':1,'request':json.loads(canonical(request)),'lab_identity':lab.identity,
           'argv':argv,'broker_operation':broker,
           'executable_identity':({'path':argv[0],'sha256':None,'verified':False} if argv else None),
           'cwd':lab.cwd,'environment':{'LC_ALL':'C','HOME':'/nonexistent','PATH':'/usr/bin:/bin'},
           'timeout_seconds':10,'output_limit_bytes':65536,'privilege':'ordinary',
           'artifact_limit_bytes':1048576,
           'reads':['owned session artifact' if key[0]=='session_artifact' else 'owned lab target'],
           'writes':['owned fixture lifecycle'] if key in {('http_fixture','start'),('http_fixture','stop')} else [],
           'cleanup':'terminate and reconcile owned session processes/listeners'}
    if key==('session_artifact','read'):value['artifact']={k:artifact[k] for k in ('id','sha256','bytes')}
    return {**value,'digest':digest(value)}


def validate_event(event, request_id, sequence, kind):
    required={'version','request_id','sequence','type','at','evidence_kind','data'}
    if (type(event) is not dict or set(event)!=required or event['version']!=1
        or type(event['version']) is not int or event['request_id']!=request_id
        or type(event['sequence']) is not int or event['sequence']!=sequence
        or event['type'] not in {'started','stdout','stderr','artifact','resource_state','completed','exited'}
        or event['evidence_kind']!=kind or type(event['data']) is not dict
        or type(event['at']) not in (int,float)):
        raise ValueError('Invalid execution event')
    canonical(event) # reject NaN/Infinity and non-JSON values
    data=event['data'];typ=event['type']
    if typ in {'stdout','stderr'}:
        if (set(data) not in ({'text'},{'text','truncated'}) or type(data['text']) is not str
            or ('truncated' in data and type(data['truncated']) is not bool)):raise ValueError('Invalid output')
    elif typ=='artifact':
        validate_artifact(data)
    elif typ=='resource_state':
        if set(data)!={'fixture','owned'} or data['fixture'] not in {'ready','stopped'} or data['owned'] is not True:
            raise ValueError('Invalid owned resource state')
    elif typ=='completed':
        if set(data)!={'exit_code','persistent_process'} or data['exit_code'] is not None or type(data['persistent_process']) is not bool:
            raise ValueError('Broker completion is not a child exit')
    elif typ=='started':
        if (set(data)!={'process_handle','preview_digest'} or type(data['process_handle']) is not str
            or not 1<=len(data['process_handle'])<=128 or type(data['preview_digest']) is not str):
            raise ValueError('Invalid process handle')
    elif set(data)!={'exit_code'} or type(data['exit_code']) is not int:
        raise ValueError('Invalid exit status')
    return event


def validate_artifact(value):
    if (type(value) is not dict or set(value)!={'id','sha256','bytes','media_type'}
        or type(value['id']) is not str or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',value['id'])
        or type(value['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}',value['sha256'])
        or type(value['bytes']) is not int or not 0<=value['bytes']<=1048576
        or value['media_type'] not in {'text/plain','application/json'}):
        raise ValueError('Bounded artifact metadata required')
    return value


def validate_plan(decision,lab,artifacts=None):
    if type(decision) is not dict:raise ValueError('Structured decision required')
    if set(decision)=={'request'}:resolve(decision['request'],lab,artifacts);return decision
    if set(decision)=={'finish'} and type(decision['finish']) is list and len(decision['finish'])<=16:return decision
    if set(decision)=={'unsupported'} and type(decision['unsupported']) is str and 1<=len(decision['unsupported'])<=500:return decision
    raise ValueError('One supported request or bounded evidence finish required')
