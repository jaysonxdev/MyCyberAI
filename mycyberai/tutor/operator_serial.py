"""Separate operator-trust admission policy; no native observation or activation.

Not a replacement for protected serial_admission. Same-user code is trusted.
Callers supply native observations, never model or incoming wire assertions.
"""
from .protocol import exact, hex_value, uuid

from .sid_configuration import configured_account_sid as _configured_sid

OPERATOR_SID = _configured_sid('MYCYBERAI_OPERATOR_SID', 'S-1-5-21-0000000001-0000000001-0000000001-1001')
PROFILE = 'operator-local-serial-v1'


def validate_operator_boundary(facts, expected, *, enabled=False):
    if not enabled:
        raise PermissionError('Operator serial disabled')
    exact(expected, {'profile', 'operator_sid', 'vm_identity', 'boot_id',
                     'runtime_digest', 'context_digest'})
    exact(facts, set(expected) | {'complete', 'endpoint_owned',
          'peer_verified', 'guest_isolation_verified', 'hypervisor_network_devices',
          'network_passthrough', 'other_host_channels', 'guest_nonloopback_interfaces'})
    if expected['profile'] != PROFILE or expected['operator_sid'] != OPERATOR_SID:
        raise PermissionError('Operator trust profile/identity')
    uuid(expected['boot_id'])
    for field in ('runtime_digest', 'context_digest'):
        hex_value(expected[field])
    if type(expected['vm_identity']) is not str or not expected['vm_identity']:
        raise PermissionError('VM identity missing')
    if any(facts[key] != value for key, value in expected.items()):
        raise PermissionError('Operator boundary identity drift')
    for key in ('complete', 'endpoint_owned', 'peer_verified', 'guest_isolation_verified'):
        if facts[key] is not True:
            raise PermissionError('Missing native proof: ' + key)
    for key in ('hypervisor_network_devices', 'network_passthrough',
                'other_host_channels', 'guest_nonloopback_interfaces'):
        if type(facts[key]) is not list or facts[key]:
            raise PermissionError('NIC-free boundary missing: ' + key)
    return True
