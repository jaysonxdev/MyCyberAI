"""Unit tests for Network Isolation Policy Engine and iptables rule generation."""

import unittest

from mycyberai.isolation.policy import (
    EgressRule,
    IsolationProfile,
    NetworkPolicyEngine,
    RuleAction,
    TrafficType,
    get_default_policy_engine,
)


class TestEgressRule(unittest.TestCase):
    def test_valid_rule(self):
        rule = EgressRule(
            destination_cidr="192.168.236.1/32",
            port=11434,
            protocol="tcp",
            action=RuleAction.ACCEPT,
            traffic_type=TrafficType.INFERENCE,
        )
        rule.validate()
        self.assertEqual(rule.port, 11434)
        self.assertEqual(rule.protocol, "tcp")

    def test_invalid_cidr(self):
        rule = EgressRule(
            destination_cidr="invalid_ip_range",
            port=80,
        )
        with self.assertRaises(ValueError):
            rule.validate()

    def test_invalid_port(self):
        rule_low = EgressRule(destination_cidr="10.0.0.1/32", port=0)
        # Port 0 is allowed for any-port/loopback only if validated properly, or port > 65535
        rule_high = EgressRule(destination_cidr="10.0.0.1/32", port=70000)
        with self.assertRaises(ValueError):
            rule_high.validate()

    def test_invalid_protocol(self):
        rule = EgressRule(destination_cidr="10.0.0.1/32", port=80, protocol="raw_ip")
        with self.assertRaises(ValueError):
            rule.validate()


class TestNetworkPolicyEngine(unittest.TestCase):
    def setUp(self):
        self.engine = NetworkPolicyEngine()

    def test_default_profiles_exist(self):
        svc = self.engine.get_profile("backend_service")
        self.assertIsNotNone(svc)
        self.assertEqual(svc.owner_uid, 1050)
        self.assertEqual(svc.default_action, RuleAction.REJECT)

        worker = self.engine.get_profile("lab_worker")
        self.assertIsNotNone(worker)
        self.assertEqual(worker.owner_uid, 1051)
        self.assertEqual(worker.default_action, RuleAction.REJECT)

    def test_destination_allowed_checking(self):
        svc = self.engine.get_profile("backend_service")
        # Ollama inference host-only IP is allowed
        self.assertTrue(svc.is_destination_allowed("192.168.236.1", 11434, "tcp"))

        # Other ports on host are rejected
        self.assertFalse(svc.is_destination_allowed("192.168.236.1", 22, "tcp"))

        # Arbitrary internet IPs are rejected
        self.assertFalse(svc.is_destination_allowed("8.8.8.8", 53, "udp"))

    def test_iptables_generation(self):
        rules = self.engine.generate_iptables_rules("backend_service")
        self.assertIsInstance(rules, list)
        self.assertGreater(len(rules), 2)

        rule_text = "\n".join(rules)
        self.assertIn("--uid-owner 1050", rule_text)
        self.assertIn("-d 192.168.236.1/32", rule_text)
        self.assertIn("--dport 11434", rule_text)
        self.assertIn("-j ACCEPT", rule_text)
        self.assertIn("-j REJECT", rule_text)

    def test_nonexistent_profile_raises(self):
        with self.assertRaises(KeyError):
            self.engine.generate_iptables_rules("nonexistent_profile")


if __name__ == "__main__":
    unittest.main()
