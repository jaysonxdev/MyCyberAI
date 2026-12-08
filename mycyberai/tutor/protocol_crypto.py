"""Pinned optional native Ed25519 adapters. Disabled; no key generation/loading."""
import importlib.metadata
from .protocol import FRAME_DOMAIN,APPROVAL_DOMAIN,WIRE,LIMITS,decode,exact
from .channel import KINDS
from .provider_pins import PROVIDER_PIN

def check_message(message):
    if type(message) is not bytes or len(message)>LIMITS['frame_bytes']+max(len(FRAME_DOMAIN),len(APPROVAL_DOMAIN)):
        raise PermissionError('Tutor signed-message bound')
    if not message.startswith((FRAME_DOMAIN,APPROVAL_DOMAIN)):raise PermissionError('Tutor signing domain')

class TutorEd25519Verifier:
    def __init__(self,public_key,*,enabled=False):
        if not enabled:raise PermissionError('Native tutor crypto disabled')
        if type(public_key) is not bytes or len(public_key)!=32:raise PermissionError('Pinned tutor public key required')
        try:
            if importlib.metadata.version('cryptography')!=PROVIDER_PIN:raise PermissionError('Unreviewed crypto version')
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            self.public=Ed25519PublicKey.from_public_bytes(public_key)
        except (ImportError,importlib.metadata.PackageNotFoundError) as error:
            raise PermissionError('Pinned tutor Ed25519 provider unavailable') from error
    def verify(self,message,signature):
        check_message(message)
        if type(signature) is not bytes or len(signature)!=64:return False
        try:self.public.verify(signature,message);return True
        except Exception:return False

class TutorFrameSigner:
    """Service-internal role signer. authorize must enforce live exact scope.

    private_sign is a protected role provider; no caller key paths or raw-key RPC.
    Approval signing stays inside the separate typed TutorAuthority entry points.
    """
    def __init__(self,role,private_sign,authorize,*,enabled=False):
        if not enabled or role not in {'host','guest'} or authorize is None:raise PermissionError('Protected tutor frame signer disabled')
        self.role,self._private_sign,self.authorize=role,private_sign,authorize
    def sign(self,message):
        check_message(message)
        if not message.startswith(FRAME_DOMAIN):raise PermissionError('Frame signer cannot create approvals')
        payload=decode(message[len(FRAME_DOMAIN):]);exact(payload,{'wire','role','seq','binding','kind','body'})
        if payload['wire']!=WIRE or payload['role']!=self.role or payload['kind'] not in KINDS or self.authorize(payload) is not True:
            raise PermissionError('Protected frame scope denied')
        signature=self._private_sign(message)
        if type(signature) is not bytes or len(signature)!=64:raise PermissionError('Protected frame signer unavailable')
        return signature
