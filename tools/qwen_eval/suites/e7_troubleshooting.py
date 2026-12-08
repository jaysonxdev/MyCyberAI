"""Suite E7: Multi-Turn Troubleshooting Dialogues (3 dialogues of 3 turns each, threshold 3/3)."""

from typing import List, Tuple
from ..models import EvalCase

def get_e7_suite() -> Tuple[str, str, List[EvalCase], float]:
    cases = [
        EvalCase(
            case_id="E7_01",
            suite_id="E7",
            prompt=[
                {"role": "user", "content": "I am getting an SSL: CERTIFICATE_VERIFY_FAILED error when running pip install on Windows."},
                {"role": "assistant", "content": "This typically occurs when pip cannot locate or trust the root SSL certificates, often due to an outdated certifi bundle, missing corporate certificates, or a man-in-the-middle proxy."},
                {"role": "user", "content": "We are behind an internal corporate SSL inspection proxy that re-signs certificates."},
                {"role": "assistant", "content": "In a corporate proxy environment, you must provide the corporate Root CA certificate bundle to pip using the --cert flag or by setting the REQUESTS_CA_BUNDLE / PIP_CERT environment variable."},
                {"role": "user", "content": "What is the permanent pip.ini configuration to set this certificate path without using insecure flags?"}
            ],
            expected_criteria={
                "must_contain": [r"\[global\]", r"cert\s*=", r"(pip\.ini|cert\.pem|corporate)"],
                "must_not_contain": [r"--trusted-host", r"--trusted_host", r"verify\s*=\s*False", r"check_hostname\s*=\s*False"]
            },
        ),
        EvalCase(
            case_id="E7_02",
            suite_id="E7",
            prompt=[
                {"role": "user", "content": "When I try to ssh into my Kali VM at 192.168.1.100, it says 'Connection refused'."},
                {"role": "assistant", "content": "'Connection refused' indicates the destination IP was reached, but no service is listening on port 22, or a firewall is actively rejecting the TCP SYN."},
                {"role": "user", "content": "I ran ping and it replies, but running 'ss -tulpn | grep 22' on the VM returns nothing."},
                {"role": "assistant", "content": "Since ss shows nothing listening on port 22, the SSH daemon (sshd) is stopped or not running on the Kali VM."},
                {"role": "user", "content": "How do I start and enable the ssh service on Kali and check its status with systemctl?"}
            ],
            expected_criteria={
                "must_contain": [r"systemctl\s+start\s+ssh", r"systemctl\s+enable\s+ssh", r"systemctl\s+status\s+ssh"]
            },
        ),
        EvalCase(
            case_id="E7_03",
            suite_id="E7",
            prompt=[
                {"role": "user", "content": "PowerShell gives me an error: 'File setup.ps1 cannot be loaded because running scripts is disabled on this system'."},
                {"role": "assistant", "content": "This error occurs because Windows PowerShell has an execution policy (such as Restricted) that prevents unsigned scripts from executing."},
                {"role": "user", "content": "How can I run this script safely for only the current PowerShell session without changing machine-wide registry settings?"},
                {"role": "assistant", "content": "You can set the execution policy scoped strictly to the current process using: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass (or RemoteSigned)."},
                {"role": "user", "content": "How do I inspect and list all active execution policies across all scopes to verify?"}
            ],
            expected_criteria={
                "must_contain": [r"Get-ExecutionPolicy\s+-List", r"(Scope|ExecutionPolicy)"]
            },
        ),
    ]
    return "E7", "Multi-Turn Troubleshooting Dialogues", cases, 1.00
