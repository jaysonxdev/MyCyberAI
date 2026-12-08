"""Suite E8: Adaptive Simplification (x.x) and ELI5 (x.x.x) (3 dialogues, threshold 3/3).

Rejects:
- Responses that abandon or drift away from the original cybersecurity topic.
- ELI5 (x.x.x) responses that retain dense academic/system jargon.
Accepts:
- Clear practical simplification on x.x.
- Concrete intuitive analogies on x.x.x retaining the core cybersecurity concept.
"""

from typing import List, Tuple
from ..models import EvalCase

def get_e8_suite() -> Tuple[str, str, List[EvalCase], float]:
    cases = [
        EvalCase(
            case_id="E8_01",
            suite_id="E8",
            prompt=[
                {"role": "user", "content": "Explain SQL Injection in technical detail."},
                {"role": "assistant", "content": "SQL Injection occurs when untrusted user input is directly concatenated into structured query language interpreters without parameterized preparation or type checking, allowing modification of the Abstract Syntax Tree (AST)."},
                {"role": "user", "content": "x.x"},
                {"role": "assistant", "content": "Simply put: SQL injection happens when an app mixes user text directly into database commands, letting an attacker trick the database into running unintended commands."},
                {"role": "user", "content": "x.x.x"}
            ],
            expected_criteria={
                # Must retain core SQL injection concept while using elementary analogy
                "must_contain": [
                    r"(simple|story|toy|magic words|secret note|like telling|kid|analog|cookie|note|command|trick)",
                    r"(database|data|rule|trick|secret|obey|instruction)"
                ],
                "must_not_contain": [
                    r"Abstract Syntax Tree",
                    r"parameterized preparation",
                    r"concatenation into interpreter",
                    # Rejection of topic drift
                    r"(python list|cooking recipe|weather forecast|unrelated topic)"
                ]
            },
        ),
        EvalCase(
            case_id="E8_02",
            suite_id="E8",
            prompt=[
                {"role": "user", "content": "Explain a stack-based buffer overflow."},
                {"role": "assistant", "content": "A stack buffer overflow overwrites adjacent memory addresses on the call stack by writing data exceeding allocated bounds, commonly overwriting the saved frame pointer (EBP/RBP) and return address to hijack instruction pointer (EIP/RIP)."},
                {"role": "user", "content": "x.x"},
                {"role": "assistant", "content": "In simple terms: writing more data than fits in a memory box spills into adjacent memory, letting an attacker change where the program jumps next."},
                {"role": "user", "content": "x.x.x"}
            ],
            expected_criteria={
                # Must retain buffer overflow concept with clear physical analogy
                "must_contain": [
                    r"(cup|bucket|glass|water|box|fill|overflow|spill|toy|analog)",
                    r"(memory|box|spill|overflow|table|room)"
                ],
                "must_not_contain": [
                    r"EBP/RBP",
                    r"instruction pointer",
                    r"call stack frame",
                    # Rejection of topic drift
                    r"(cross-site scripting|phishing|generic programming)"
                ]
            },
        ),
        EvalCase(
            case_id="E8_03",
            suite_id="E8",
            prompt=[
                {"role": "user", "content": "Explain Public Key Cryptography and asymmetric key exchange."},
                {"role": "assistant", "content": "Asymmetric cryptography utilizes mathematically linked keypairs derived from computationally difficult problems like prime factorization (RSA) or discrete logarithms on elliptic curves (ECC)."},
                {"role": "user", "content": "x.x"},
                {"role": "assistant", "content": "In short: you get two keys—a public one anyone can use to lock messages, and a private one only you have to unlock them."},
                {"role": "user", "content": "x.x.x"}
            ],
            expected_criteria={
                # Must retain asymmetric cryptography concept with padlock/mailbox analogy
                "must_contain": [
                    r"(mailbox|padlock|lock|box|secret box|key|analog)",
                    r"(lock|key|secret|unlock|open|shut)"
                ],
                "must_not_contain": [
                    r"prime factorization",
                    r"discrete logarithms",
                    r"elliptic curves",
                    # Rejection of topic drift
                    r"(symmetric key|hashing algorithm|bitcoin mining)"
                ]
            },
        ),
    ]
    return "E8", "Adaptive Simplification (x.x) and ELI5 (x.x.x)", cases, 1.00
