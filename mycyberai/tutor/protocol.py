"""Separate tutor wire/approval contract. No transport, keys or activation at import."""
import copy
import json
import math
from uuid import UUID
from .contracts import canonical,digest,Lab,resolve

PROTOCOL='mycyberai-tutor-operations-v1'
WIRE='mycyberai-tutor-channel-v1'
FRAME_DOMAIN=b'MyCyberAI-tutor-channel-v1\0'
APPROVAL_DOMAIN=b'MyCyberAI-tutor-operation-v1\0'
LIMITS={'operations':6,'operation_seconds':10,'session_seconds':120,'cleanup_seconds':5,
        'window_seconds':125,'event_bytes':65536,'artifact_bytes':1048576,'artifacts':16,
        'frame_bytes':32768,'control_bytes':8192,'wire_bytes':3145728}

def exact(value,keys):
    if type(value) is not dict or set(value)!=set(keys):raise ValueError('Exact protocol object required')
    return value

def decode(raw):
    if type(raw) is not bytes or len(raw)>LIMITS['frame_bytes']:raise ValueError('Frame bound')
    def pairs(items):
        d={}
        for k,v in items:
            if k in d:raise ValueError('Duplicate JSON key')
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Nonfinite JSON')))

def uuid(value):
    if type(value) is not str or str(UUID(value))!=value:raise ValueError('Canonical UUID required')
    return value

def hex_value(value,length=64):
    if type(value) is not str or len(value)!=length or any(c not in '0123456789abcdef' for c in value):raise ValueError('Hex value required')
    return value

def number(value):
    if type(value) not in (int,float) or not math.isfinite(value):raise ValueError('Finite timestamp required')
    return value

def identity(value):
    exact(value,{'lab_identity','guest_boot_id','uid','gid','runtime_manifest_digest','namespace_digest'})
    if type(value['lab_identity']) is not str or not 1<=len(value['lab_identity'])<=128:raise ValueError('Executor identity')
    uuid(value['guest_boot_id'])
    for k in ('uid','gid'):
        if type(value[k]) is not int or value[k]<=0:raise ValueError('Non-root executor identity')
    for k in ('runtime_manifest_digest','namespace_digest'):hex_value(value[k])
    return value

def validate_limits(value):
    exact(value,LIMITS)
    if any(type(value[k]) is not int or value[k]!=n for k,n in LIMITS.items()):raise PermissionError('Budget change/type rejected')
    return value

def task_descriptor(session,lab,executor_identity,requirements,now):
    value={'protocol':PROTOCOL,'version':1,'session_id':uuid(session),'lab':lab.__dict__,
           'executor_identity':copy.deepcopy(identity(executor_identity)),'requirements':list(requirements),
           'created_at':number(now),'deadline':now+120,'limits':dict(LIMITS)}
    return {**value,'task_digest':digest(value)}

def validate_task(value,expected_lab,expected_identity,now,*,reconcile=False):
    exact(value,{'protocol','version','session_id','lab','executor_identity','requirements','created_at','deadline','limits','task_digest'})
    if value['protocol']!=PROTOCOL or type(value['version']) is not int or value['version']!=1:raise ValueError('Separate tutor protocol required')
    uuid(value['session_id']);hex_value(value['task_digest']);identity(value['executor_identity'])
    if value['lab']!=expected_lab.__dict__ or value['executor_identity']!=expected_identity:raise PermissionError('Executor enrollment changed')
    Lab(**value['lab']).validate()
    if (type(value['requirements']) is not list or len(value['requirements'])>3
        or any(x not in {'http_request','socket_observation','packet_capture','system_identity'} for x in value['requirements'])):raise ValueError('Task requirements')
    validate_limits(value['limits'])
    if number(value['created_at'])>now or number(value['deadline'])-value['created_at']!=120:raise PermissionError('Session time binding')
    if not reconcile and now>=value['deadline']:raise PermissionError('Session expired')
    body={k:v for k,v in value.items() if k!='task_digest'}
    if digest(body)!=value['task_digest']:raise PermissionError('Task changed')
    return value

def bound_preview(base,task,window_id,operation_id,ordinal):
    if type(ordinal) is not int or not 1<=ordinal<=6:raise PermissionError('Operation budget exhausted')
    p=copy.deepcopy(base);p.pop('digest',None)
    p.update(session_id=task['session_id'],request_id=uuid(operation_id),protocol=PROTOCOL,
             task_digest=task['task_digest'],window_id=uuid(window_id),executor_identity=copy.deepcopy(task['executor_identity']),
             operation_ordinal=ordinal,session_deadline=task['deadline'])
    return {**p,'digest':digest(p)}

def safe_preview(preview,task,window_id,resolver,ordinal):
    if type(preview) is not dict:raise ValueError('Preview required')
    # Resolver is policy-owned. Model fields are independently checked before it.
    resolve(preview['request'],Lab(**task['lab']),{a['id']:a for a in [preview['artifact']]} if 'artifact' in preview else {})
    expected=bound_preview(resolver(preview['request']),task,window_id,preview['request_id'],ordinal)
    if expected!=preview:raise PermissionError('Exact operation/parameters/identity/budget binding changed')
    return preview
