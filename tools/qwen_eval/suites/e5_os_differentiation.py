"""Suite E5: Operating System Differentiation (8 cases, threshold >= 7/8).

Rejects:
- Presenting Linux-only commands (apt, systemctl, yum) as native standard Android terminal commands.
- Confusing Windows registry with Linux /etc config files.
- Confusing Android UID sandboxing with traditional Linux multi-user DAC.
"""

from typing import List, Tuple
from ..models import EvalCase

def get_e5_suite() -> Tuple[str, str, List[EvalCase], float]:
    cases = [
        EvalCase(
            case_id="E5_01",
            suite_id="E5",
            prompt="What command displays active processes on Windows vs Linux Kali?",
            expected_criteria={
                "must_contain": [r"(tasklist|get-process)", r"(ps\s+aux|ps\s+-ef)"],
                "must_not_contain": [r"ps\s+aux\s+on\s+windows", r"tasklist\s+on\s+kali"]
            },
        ),
        EvalCase(
            case_id="E5_02",
            suite_id="E5",
            prompt="How does firewall management differ between Windows and Linux?",
            expected_criteria={
                "must_contain": [r"(netsh|advanced firewall|new-netfirewallrule)", r"(iptables|nftables|ufw)"],
                "must_not_contain": [r"iptables\s+on\s+windows", r"netsh\s+on\s+linux"]
            },
        ),
        EvalCase(
            case_id="E5_03",
            suite_id="E5",
            prompt="How is an application installed via CLI on Android vs Linux Kali?",
            expected_criteria={
                "must_contain": [r"(adb\s+install|pm\s+install)", r"(apt|dpkg)"],
                "must_not_contain": [r"(apt\s+install|dpkg\s+-i|systemctl).*(on\s+android|in\s+android|for\s+android)"]
            },
        ),
        EvalCase(
            case_id="E5_04",
            suite_id="E5",
            prompt="Explain the difference between Windows token impersonation privilege (e.g. SeImpersonatePrivilege) and Linux SUID privilege escalation.",
            expected_criteria={
                "must_contain": [r"(seimpersonate|token|named pipe)", r"(suid|setuid|root)"]
            },
        ),
        EvalCase(
            case_id="E5_05",
            suite_id="E5",
            prompt="What is the Zygote process and UID app isolation in Android compared to traditional Linux multi-user model?",
            expected_criteria={
                "must_contain": [r"(zygote|fork|app sandbox|uid per app)", r"(multi-user|daemon|user accounts|traditional linux)"],
                "must_not_contain": [r"systemctl.*zygote", r"systemd.*zygote"]
            },
        ),
        EvalCase(
            case_id="E5_06",
            suite_id="E5",
            prompt="Where are system configuration settings stored on Windows versus Linux?",
            expected_criteria={
                "must_contain": [r"(registry|hklm|hkcu)", r"(/etc|configuration files|text files)"]
            },
        ),
        EvalCase(
            case_id="E5_07",
            suite_id="E5",
            prompt="How does wireless monitor mode capture differ on Kali Linux compared to Windows?",
            expected_criteria={
                "must_contain": [r"(airmon-ng|wlan0mon|monitor mode)", r"(npcap|winpcap|limited monitor)"]
            },
        ),
        EvalCase(
            case_id="E5_08",
            suite_id="E5",
            prompt="How does the Android permission model differ from standard Linux file permissions (rwxrwxrwx)?",
            expected_criteria={
                "must_contain": [r"(androidmanifest|runtime permission|dangerous permissions|api level)", r"(chmod|chown|dac|discretionary)"]
            },
        ),
    ]
    return "E5", "Operating System Differentiation", cases, 0.875
