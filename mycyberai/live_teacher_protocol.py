"""Dependency-free fixed Teacher wire policy; no app, network or process startup."""
import hashlib
import json
import ipaddress
import re
from dataclasses import dataclass

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)

def plan_hash(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

VMX = r'C:\Users\Example\Documents\Virtual Machines\MyCyberAI-Kali-Lab\MyCyberAI-Kali-Lab.vmx'
PROTOCOL = 'mycyberai-teacher-whoami-v1'
ARGV = ['/usr/bin/whoami']

@dataclass(frozen=True)
class Target:
    vmx: str
    guest_id: str
    boot_id: str
    host: str
    port: int
    fingerprint: str
    user: str
    uid: int
    gid: int

    def validate(self):
        if self.vmx != VMX or any(not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', v) for v in (self.guest_id,self.boot_id,self.user)):
            raise ValueError('Approved clone/guest identity required')
        ip=ipaddress.ip_address(self.host)
        if not ip.is_private or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            raise ValueError('Approved isolated guest IP required; no public/loopback/link-local target')
        if type(self.port) is not int or not 1<=self.port<=65535:raise ValueError('Approved SSH port required')
        if (not re.fullmatch(r'mycyberai_[a-z0-9_]{1,24}',self.user) or self.user=='mycyberai_ro'
                or type(self.uid) is not int or type(self.gid) is not int or min(self.uid,self.gid)<=0):
            raise ValueError('Separate non-root lab identity required')
        if not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',self.fingerprint):raise ValueError('Pinned host identity required')
        return self

