"""Disposable in-memory real Ed25519 keys; no serialization or enrollment."""
from mycyberai.tutor.protocol_crypto import TutorEd25519Verifier

class Ed25519Keys:
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self._private=Ed25519PrivateKey.generate()
        self.public=self._private.public_key()
        self.verifier=TutorEd25519Verifier(self.public.public_bytes_raw(),enabled=True)
    def sign(self,data):return self._private.sign(data)
    def verify(self,data,signature):return self.verifier.verify(data,signature)
