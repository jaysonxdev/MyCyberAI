"""Disabled serial host-role boundary. No provisioning, keys or OS calls.

Peer facts must come from the private Windows adapter, never RPC parameters.
The custody process is one TCB; logical key purposes are not OS isolation.
"""
import copy
from .contracts import canonical
from .protocol import exact,hex_value

METHODS={
 'operator':{'consent_window','approve_operation'},
 'app':{'preview','results','follow_up','request_cancel'},
 'transport':{'submit_ciphertext','receive_ciphertext','close_transport'},
 'recovery':{'revoke','reconcile'},
}


class ProtectedHostRoles:
    def __init__(self,bindings,peer_reader,service_guard,handlers,*,enabled=False):
        self.bindings=copy.deepcopy(bindings)
        self.reader,self.service_guard,self.handlers=peer_reader,service_guard,handlers
        self.enabled=enabled

    def dispatch(self,message):
        if not self.enabled or self.service_guard is None or self.service_guard() is not True:
            raise PermissionError('Protected custody service unavailable')
        exact(message,{'version','method','parameters'})
        if len(canonical(message).encode())>65536:raise ValueError('Host RPC bound')
        if type(message['version']) is not int or message['version']!=1:
            raise ValueError('Host role protocol version')
        if self.reader is None:raise PermissionError('Native peer evidence unavailable')
        peer=self.reader()
        exact(peer,{'role','sid','image','runtime_digest','pid','start_identity','boot_id','owned_launch','elevated'})
        role=peer['role'];expected=self.bindings.get(role)
        if (role not in METHODS or expected is None or peer['owned_launch'] is not True
            or type(peer['pid']) is not int or peer['pid']<=0
            or type(peer['start_identity']) is not int or peer['start_identity']<=0):
            raise PermissionError('Unenrolled host peer')
        if peer['elevated'] is not (role in {'operator','recovery'}):
            raise PermissionError('Wrong role elevation')
        hex_value(peer['runtime_digest'])
        for key in ('sid','image','runtime_digest','boot_id','pid','start_identity'):
            if peer[key]!=expected[key]:raise PermissionError('Native peer binding changed: '+key)
        method=message['method']
        if method not in METHODS[role]:raise PermissionError('Wrong host role/purpose')
        if method not in self.handlers:raise PermissionError('Typed host method unavailable')
        if type(message['parameters']) is not dict:raise ValueError('Typed parameters required')
        # Existing typed authorities/resolvers validate method-specific schemas
        # again. There is intentionally no sign/decrypt/export-key method.
        return self.handlers[method](copy.deepcopy(message['parameters']))


def verify_service_token(evidence,account_sid,service_name,image,runtime_digest):
    """Pure checker over protected native collector evidence; not observation."""
    exact(evidence,{'service_name','sid','image','runtime_digest','scm_pid','pid','start_identity',
                    'elevated','admin_member','enabled_privileges','present_privileges',
                    'logon_type','service_sid_enabled','owned_job','closure_locked'})
    if (evidence['service_name']!=service_name or evidence['sid']!=account_sid
        or evidence['image']!=image or evidence['runtime_digest']!=runtime_digest
        or type(evidence['pid']) is not int or evidence['pid']<=0 or evidence['scm_pid']!=evidence['pid']
        or type(evidence['start_identity']) is not int or evidence['start_identity']<=0
        or evidence['elevated'] is not False or evidence['admin_member'] is not False
        or type(evidence['logon_type']) is not int or evidence['logon_type']!=5):raise PermissionError('Actual custody token mismatch')
    for key in ('service_sid_enabled','owned_job','closure_locked'):
        if evidence[key] is not True:raise PermissionError('Custody containment evidence missing')
    for key in ('enabled_privileges','present_privileges'):
        if type(evidence[key]) is not list or set(evidence[key])-{'SeChangeNotifyPrivilege'}:
            raise PermissionError('Excess custody token privilege')
    return True


def directory_sddl(service_sid,operator_sid,kind):
    for sid in (service_sid,operator_sid):
        import re
        if not re.fullmatch(r'S-1-5-21-(?:[0-9]+-){3}[0-9]+',sid):
            raise ValueError('Observed local account SID required')
    base='O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    if kind=='private':return base+f'(A;OICI;0x1301bf;;;{service_sid})'
    if kind=='code':return base+f'(A;OICI;0x1200a9;;;{service_sid})(A;OICI;0x1200a9;;;{operator_sid})'
    if kind=='public':return base+f'(A;OICI;0x1200a9;;;{operator_sid})'
    if kind=='admin':return base
    raise ValueError('Unsupported custody directory')
