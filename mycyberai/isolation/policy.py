"""Network Isolation Policy Engine for Architecture B Linux Execution.

Defines deterministic outbound traffic rules, per-UID boundaries, and iptables/nftables
rule specifications separating backend service operations from untrusted/worker execution.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class RuleAction(str, Enum):
    ACCEPT = "ACCEPT"
    REJECT = "REJECT"
    DROP = "DROP"


class TrafficType(str, Enum):
    INFERENCE = "inference"
    TELEGRAM = "telegram"
    LAB_TARGET = "lab_target"
    LOCAL_LOOPBACK = "local_loopback"
    UNRESTRICTED = "unrestricted"


@dataclass(frozen=True)
class EgressRule:
    destination_cidr: str
    port: int
    protocol: str = "tcp"
    action: RuleAction = RuleAction.ACCEPT
    traffic_type: TrafficType = TrafficType.INFERENCE
    description: str = ""

    def validate(self) -> None:
        """Validate network CIDR and port range."""
        try:
            ipaddress.ip_network(self.destination_cidr, strict=False)
        except ValueError as e:
            raise ValueError(f"Invalid CIDR '{self.destination_cidr}': {e}") from e

        if not (0 <= self.port <= 65535):
            raise ValueError(f"Port {self.port} outside valid range 0-65535 (0 for all ports)")

        if self.protocol.lower() not in ("tcp", "udp", "icmp"):
            raise ValueError(f"Protocol '{self.protocol}' not supported")


@dataclass
class IsolationProfile:
    name: str
    owner_uid: Optional[int]
    default_action: RuleAction = RuleAction.REJECT
    allowed_rules: List[EgressRule] = field(default_factory=list)

    def add_rule(self, rule: EgressRule) -> None:
        rule.validate()
        self.allowed_rules.append(rule)

    def is_destination_allowed(self, dest_ip: str, port: int, protocol: str = "tcp") -> bool:
        """Check if destination IP and port match an allowed rule."""
        target_ip = ipaddress.ip_address(dest_ip)
        for rule in self.allowed_rules:
            if (rule.port == 0 or rule.port == port) and rule.protocol.lower() == protocol.lower():
                net = ipaddress.ip_network(rule.destination_cidr, strict=False)
                if target_ip in net:
                    return rule.action == RuleAction.ACCEPT
        return self.default_action == RuleAction.ACCEPT


class NetworkPolicyEngine:
    """Manages system-level network isolation policies and iptables rule generation."""

    def __init__(self):
        self._profiles: Dict[str, IsolationProfile] = {}
        self._initialize_default_profiles()

    def _initialize_default_profiles(self) -> None:
        # 1. Backend Service Profile (UID 1050 / mycyberai_svc)
        # Permitted: Loopback, Windows Host-Only Gateway (Inference), Outbound Telegram HTTPS (if enabled)
        svc_profile = IsolationProfile(name="backend_service", owner_uid=1050, default_action=RuleAction.REJECT)
        svc_profile.add_rule(
            EgressRule(
                destination_cidr="127.0.0.1/32",
                port=0,
                protocol="tcp",
                action=RuleAction.ACCEPT,
                traffic_type=TrafficType.LOCAL_LOOPBACK,
                description="Local loopback traffic",
            )
        )
        # Default Windows host-only subnet route (Ollama inference)
        svc_profile.add_rule(
            EgressRule(
                destination_cidr="192.168.236.1/32",
                port=11434,
                protocol="tcp",
                action=RuleAction.ACCEPT,
                traffic_type=TrafficType.INFERENCE,
                description="Windows host-only Ollama inference port",
            )
        )
        self._profiles["backend_service"] = svc_profile

        # 2. Lab Worker Profile (UID 1051 / mycyberai_worker)
        # Strict isolation: REJECT all egress by default; only explicit lab subnets permitted
        worker_profile = IsolationProfile(name="lab_worker", owner_uid=1051, default_action=RuleAction.REJECT)
        self._profiles["lab_worker"] = worker_profile

    def get_profile(self, name: str) -> Optional[IsolationProfile]:
        return self._profiles.get(name)

    def register_profile(self, profile: IsolationProfile) -> None:
        self._profiles[profile.name] = profile

    def generate_iptables_rules(self, profile_name: str) -> List[str]:
        """Generate deterministic Linux iptables and ip6tables rules for the named profile."""
        raise RuntimeError(
            "Native network policy deployment is not qualified; no firewall commands emitted")


_GLOBAL_POLICY_ENGINE: Optional[NetworkPolicyEngine] = None


def get_default_policy_engine() -> NetworkPolicyEngine:
    global _GLOBAL_POLICY_ENGINE
    if _GLOBAL_POLICY_ENGINE is None:
        _GLOBAL_POLICY_ENGINE = NetworkPolicyEngine()
    return _GLOBAL_POLICY_ENGINE
