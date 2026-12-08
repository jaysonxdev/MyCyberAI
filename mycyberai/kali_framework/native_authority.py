"""Purpose-bound native-synthetic qualification tickets only. This is not native owner authentication."""
import hashlib
import hmac
import math
import secrets
import time
from ..tutor.contracts import canonical

PURPOSE='MYCYBERAI_NATIVE_SYNTHETIC_V1'


class UnavailableAuthority:
    def verify(self,ticket,task,now):
        raise PermissionError('No task authority is provisioned; native owner presence remains unavailable')


class NativeSyntheticAuthority:
    """Explicit QA/local simulation key. Cannot authorize any native profile."""
    def __init__(self,key):
        if type(key) is not bytes or len(key)!=32:raise ValueError('Explicit 32-byte simulation key required')
        self._key=key

    def _mac(self,body):
        return hmac.new(self._key,PURPOSE.encode()+b'\0'+canonical(body).encode(),hashlib.sha256).hexdigest()

    def issue(self,task,now,ttl=30):
        if task['plan']['kind']!='synthetic':raise PermissionError('Qualification authority cannot approve native tools')
        if type(ttl) not in (float,int) or not 0<ttl<=60:raise ValueError('Approval TTL limit')
        body={'purpose':PURPOSE,'task_id':task['id'],'plan_sha256':task['plan_sha256'],
              'nonce':secrets.token_hex(32),'issued_at':now,'expires_at':min(now+ttl,task['deadline'])}
        return {'body':body,'mac':self._mac(body)}

    def verify(self,ticket,task,now):
        if type(ticket) is not dict or set(ticket)!={'body','mac'}:raise PermissionError('Malformed simulation ticket')
        body=ticket['body']
        if type(body) is not dict or set(body)!={'purpose','task_id','plan_sha256','nonce','issued_at','expires_at'}:
            raise PermissionError('Invalid simulation ticket scope')
        if (type(ticket['mac']) is not str or len(ticket['mac'])!=64 or any(c not in '0123456789abcdef' for c in ticket['mac']) or not hmac.compare_digest(ticket['mac'],self._mac(body))
                or body['purpose']!=PURPOSE or task['plan']['kind']!='synthetic'
                or body['task_id']!=task['id'] or body['plan_sha256']!=task['plan_sha256']):
            raise PermissionError('Simulation authorization mismatch')
        if (type(body['nonce']) is not str or len(body['nonce'])!=64
                or any(c not in '0123456789abcdef' for c in body['nonce'])):
            raise PermissionError('Invalid nonce')
        for name in ('issued_at','expires_at'):
            if type(body[name]) not in (float,int) or not math.isfinite(body[name]):raise PermissionError('Invalid approval time')
        if not body['issued_at']<=now<body['expires_at']<=task['deadline'] or not 0<body['expires_at']-body['issued_at']<=60:
            raise PermissionError('Approval expired or not yet valid')
        return body['nonce']
