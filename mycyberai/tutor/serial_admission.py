"""NIC-free serial admission. Protected native observers must provide facts.

Pure evidence validation is not native observation or permission to provision.
No network/WFP exception is used, and no prior WFP gate is promoted to PASS.
"""
import time
import hashlib
from .protocol import exact, hex_value, validate_task
from .protocol_authority import verify_window
from .contracts import Lab
from .channel import Channel
from .serial_transport import SerialCipher, SerialWire
from .serial_contexts import SerialContextLedger


def validate_boundary(value, expected):
    exact(value, {'version','vm_identity','boot_id','vmx_digest','runtime_digest',
                  'complete','hypervisor_network_devices','network_passthrough',
                  'other_host_channels','guest_nonloopback_interfaces','serial_owner_verified',
                  'broker_image_and_sid_verified','protected_keys_verified','context_reserved',
                  'guest_isolation_verified','context_digest'})
    if type(value['version']) is not int or value['version'] != 1:
        raise PermissionError('Serial boundary version')
    for k in ('vm_identity','boot_id','vmx_digest','runtime_digest','context_digest'):
        if value[k] != expected[k]: raise PermissionError('Serial boundary identity drift')
    for k in ('vmx_digest','runtime_digest','context_digest'): hex_value(value[k])
    for k in ('complete','serial_owner_verified','broker_image_and_sid_verified',
              'protected_keys_verified','context_reserved','guest_isolation_verified'):
        if value[k] is not True: raise PermissionError('Serial boundary proof missing: '+k)
    for k in ('hypervisor_network_devices','network_passthrough','other_host_channels',
              'guest_nonloopback_interfaces'):
        if type(value[k]) is not list or value[k]:
            raise PermissionError('NIC-free serial boundary violated: '+k)
    return True


def bind_serial_channel(endpoint, secret_provider, context, role, sign, verify, *,
                        observer=None, expected=None, task=None, window=None,
                        verify_authority=None, context_ledger=None, key_id=None,
                        mode='execute', clock=time.time, enabled=False):
    """No auto-registration. Call only within the protected enrolled assembly.

    observer authenticates actual OS/hypervisor/guest facts, not request JSON.
    context reservation is durable before use; after crash issue a fresh context
    and retain old admission state. Providers must never serialize key bytes.
    """
    if (not enabled or observer is None or expected is None or verify_authority is None
            or type(context_ledger) is not SerialContextLedger):
        raise PermissionError('Native serial assembly disabled')
    now=clock()
    validate_task(task,Lab(**task['lab']),task['executor_identity'],now,reconcile=mode=='reconcile')
    grant=verify_window(window,verify_authority,task,now,mode)
    lifetime=min(125,grant['expires_at']-now,
                 task['deadline']+5-now if mode=='execute' else 125)
    if lifetime<=0 or type(context) is not bytes or len(context)!=32:
        raise PermissionError('Serial time/context binding')
    expected={**expected,'context_digest':hashlib.sha256(context).hexdigest()}
    context_ledger.reserve(key_id,context)
    def guard():
        return validate_boundary(observer(), expected)
    guard()
    cipher = SerialCipher(secret_provider('mycyberai-serial-aead-v1'), context, role, enabled=True)
    wire = SerialWire(endpoint,cipher,enabled=True,native_guard=guard,lifetime=lifetime)
    return Channel(wire,sign,verify,role)
