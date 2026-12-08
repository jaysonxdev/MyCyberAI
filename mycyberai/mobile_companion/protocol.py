"""Version 3 mock envelope: RFC 7515 HS256, RFC 5869 HKDF-SHA256.

No transport or authenticated key exchange. Master keys must be provisioned
locally; device labels and six-digit confirmation codes are never key material.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets

VERSION = "3.0.0"
HEADER = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"

def canonical(value):
    def validate(v):
        if v is None or type(v) is bool:
            return
        if type(v) is int and abs(v) <= 9007199254740991:
            return
        if isinstance(v, str):
            v.encode("utf-8", errors="strict")
            return
        if isinstance(v, list):
            for item in v: validate(item)
            return
        if isinstance(v, dict):
            for key, item in v.items():
                if not isinstance(key, str) or not key.isascii():
                    raise ValueError("Object keys must be ASCII strings")
                validate(item)
            return
        raise ValueError("Unsupported canonical JSON value")
    validate(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def generate_master_secret():
    return secrets.token_hex(32)

def derive_key(master, session_id, source, target):
    if not isinstance(master, bytes) or len(master) < 32 or not re.fullmatch(r"[0-9a-f]{64}", session_id):
        raise ValueError("Invalid key or session")
    info = canonical(["MyCyberAI/mock-sync", VERSION, source, target])
    prk = hmac.digest(bytes.fromhex(session_id), master, "sha256")
    return hmac.digest(prk, info+b"\x01", "sha256")

def sign(envelope, key):
    if envelope.get("protocol_version") != VERSION:
        raise ValueError("Unsupported protocol version")
    body = base64.urlsafe_b64encode(canonical(envelope)).rstrip(b"=")
    data = HEADER.encode("ascii")+b"."+body
    return (data+b"."+base64.urlsafe_b64encode(hmac.digest(key,data,"sha256")).rstrip(b"=")).decode("ascii")

def verify(envelope, signature, key):
    try:
        return isinstance(signature,str) and hmac.compare_digest(signature,sign(envelope,key))
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return False
