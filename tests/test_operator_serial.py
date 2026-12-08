import unittest
from mycyberai.tutor.operator_serial import validate_operator_boundary, PROFILE, OPERATOR_SID


class OperatorBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.expected = dict(profile=PROFILE, operator_sid=OPERATOR_SID,
            vm_identity='disposable-lab', boot_id='11111111-1111-4111-8111-111111111111',
            runtime_digest='a'*64, context_digest='b'*64)
        self.facts = dict(self.expected, complete=True, endpoint_owned=True,
            peer_verified=True, guest_isolation_verified=True,
            hypervisor_network_devices=[], network_passthrough=[],
            other_host_channels=[], guest_nonloopback_interfaces=[])

    def test_explicit_opt_in(self):
        with self.assertRaises(PermissionError):
            validate_operator_boundary(self.facts, self.expected)
        self.assertTrue(validate_operator_boundary(self.facts, self.expected, enabled=True))

    def test_unknown_or_changed_evidence(self):
        for key in self.facts:
            bad = dict(self.facts)
            bad[key] = None
            with self.subTest(key=key), self.assertRaises((PermissionError, ValueError)):
                validate_operator_boundary(bad, self.expected, enabled=True)

    def test_sandbox_cannot_be_selected(self):
        bad = dict(self.expected, operator_sid=OPERATOR_SID[:-4]+'1004')
        with self.assertRaises(PermissionError):
            validate_operator_boundary(dict(self.facts, operator_sid=bad['operator_sid']), bad, enabled=True)
