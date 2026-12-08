"""Public verification adapter for a separately protected signing/receipt broker.
No private keys, key generation, consent authentication or network at import.
"""
import copy
import math
import re
import time
from uuid import uuid4
from .live_teacher_protocol import canonical, plan_hash

DOMAIN=b'MyCyberAI-live-whoami-v1\0'

class ApprovalPending(PermissionError):
    def __init__(self,proposal):
        if not isinstance(proposal,str) or not re.fullmatch('[a-f0-9]{32}',proposal):raise ValueError('Protected proposal ID')
        self.proposal=proposal
        super().__init__('Independent protected operator consent is pending')


class PublicAuthority:
    def __init__(self,broker,key_provider,context,clock=time.time,verifier=None,revoke=None,consume=None):
        self.broker,self.keys,self.context,self.clock=broker,key_provider,context,clock
        if verifier is None:
            from scripts.protected_approval_candidate import Ed25519Verifier
            verifier=Ed25519Verifier()  # Pinned provider; absence fails closed.
        self.verifier=verifier
        self.revoke_provider=revoke
        self.consume_provider=consume

    def unpack(self,envelope,kind):
        if type(envelope) is not dict or set(envelope)!={'payload','signature'} or len(canonical(envelope).encode())>16384:
            raise PermissionError('Protected envelope schema/bounds')
        payload=envelope['payload'];signature=envelope['signature']
        if type(payload) is not dict or payload.get('kind')!=kind or not isinstance(signature,str) or not re.fullmatch('[a-f0-9]{128}',signature):
            raise PermissionError('Protected signature schema')
        key=self.keys(kind).get(payload.get('key_id'))
        if type(key) is not bytes or len(key)!=32 or self.verifier(key,DOMAIN+canonical(payload).encode(),bytes.fromhex(signature)) is not True:
            raise PermissionError('Protected signature rejected')
        context=self.context()
        now=self.clock();lease=context.get('lease_expires_at')
        if (context.get('ready') is not True or type(context.get('epoch')) is not int or context['epoch']<0
                or type(now) not in (int,float) or not math.isfinite(now)
                or type(lease) not in (int,float) or not math.isfinite(lease) or not now<lease<=now+60
                or type(payload.get('epoch')) is not int
                or not isinstance(context.get('policy_hash'),str) or not re.fullmatch('[a-f0-9]{64}',context['policy_hash'])
                or payload.get('epoch')!=context.get('epoch')
                or payload.get('policy_hash')!=context.get('policy_hash')):raise PermissionError('Stale independent authority context')
        return copy.deepcopy(payload),context

    async def approve(self,plan):
        # Broker must independently authenticate user presence/consent and exact
        # digest; an ordinary localhost API checkbox alone cannot do that.
        return await self.broker(copy.deepcopy(plan))

    async def revoke(self,plan,ticket):
        if self.revoke_provider is None:raise PermissionError('Independent revocation provider unavailable')
        return await self.revoke_provider(copy.deepcopy(plan),copy.deepcopy(ticket))

    async def consume(self,ticket,plan):
        # An independent durable compare-and-consume prevents a guest snapshot
        # rollback from resetting the only replay ledger. Replies bind a nonce.
        if self.consume_provider is None:raise PermissionError('Independent admission service missing')
        self.verify(ticket,plan);nonce=uuid4().hex
        receipt=await self.consume_provider(copy.deepcopy(ticket),copy.deepcopy(plan),nonce)
        p,_=self.unpack(receipt,'admission');body=p.get('body',{})
        if (set(p)!={'kind','key_id','epoch','policy_hash','body'} or type(body) is not dict
                or set(body)!={'session','plan_digest','approval_id','nonce','counter'}
                or body['session']!=plan['session'] or body['plan_digest']!=plan_hash(plan)
                or body['approval_id']!=ticket['payload']['approval_id'] or body['nonce']!=nonce
                or type(body['counter']) is not int or body['counter']<=0):raise PermissionError('Independent consumption receipt rejected')
        return True

    def verify(self,ticket,plan):
        p,c=self.unpack(ticket,'approval');now=self.clock()
        if (set(p)!={'kind','key_id','epoch','policy_hash','session','plan_digest','approval_id','not_before','expires_at'}
                or p['session']!=plan['session'] or p['plan_digest']!=plan_hash(plan)
                or not isinstance(p['approval_id'],str) or not re.fullmatch('[A-Za-z0-9_-]{1,128}',p['approval_id'])
                or p['approval_id'] in c.get('revoked',())
                or type(now) not in (int,float) or not math.isfinite(now)
                or any(type(p[k]) not in (int,float) or not math.isfinite(p[k]) for k in ('not_before','expires_at'))
                or not p['not_before']<=now<p['expires_at']<=min(plan['expires_at'],p['not_before']+60)):
            raise PermissionError('Live approval binding/expiry/revocation rejected')
        return True

    def verify_result(self,result,plan):
        p,_=self.unpack(result['receipt'],'result')
        body={k:v for k,v in result.items() if k!='receipt'}
        if set(p)!={'kind','key_id','epoch','policy_hash','body'} or p['body']!=body or body['plan_digest']!=plan_hash(plan):
            raise PermissionError('Result receipt binding rejected')
        return True

    def verify_cancel(self,receipt,plan):
        if type(receipt) is not dict or set(receipt)!={'session','plan_digest','termination_confirmed','receipt'}:return False
        p,_=self.unpack(receipt['receipt'],'cancel')
        body={k:v for k,v in receipt.items() if k!='receipt'}
        return (set(p)=={'kind','key_id','epoch','policy_hash','body'} and p['body']==body
                and body=={'session':plan['session'],'plan_digest':plan_hash(plan),'termination_confirmed':True})
