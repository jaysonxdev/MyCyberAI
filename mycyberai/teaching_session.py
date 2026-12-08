"""Headless, UI-agnostic teaching session manager with topic continuity, x.x simplification, line-by-line code breakdown, interactive quizzes, and mistake ledger."""
import json
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Optional
from uuid import uuid4

from .question_intent import classify, is_followup, lesson_request, new_topic, topic_root, tools_in
from .teaching_intelligence import (
    DateGroundingEngine,
    ClaimVerificationEngine,
    Platform,
    detect_platform,
    validate_platform_command,
    TroubleshootingStateMachine,
    get_lab_demonstration,
    get_teaching_template,
)
from .adaptive_engine import AdaptiveTeachingEngine

PROGRESSIVE_CATALOG = {
    "permissions": {
        "title": "Linux File Permissions & Least Privilege",
        "analogy": "Think of a keycard system for an office building: visitors can only enter the lobby (read), employees can access meeting rooms (read/write), and only facilities staff can reconfigure door locks (execute/admin). Nobody gets access to rooms they do not need.",
        "rule": "Enforce the principle of least privilege: assign the absolute minimum access required for a process or user to perform its duty. Never chmod 777 as a quick fix.",
        "boundary": "Standard mode bits (rwx) only check Discretionary Access Control (DAC). Process effective UID/GID, setuid/setgid bits, mount flags (nosuid/noexec), Linux Capabilities, and LSMs (SELinux/AppArmor) can restrict or expand access beyond mode bits.",
    },
    "c_compilation": {
        "title": "C Compilation, Toolchains & Binary Hardening",
        "analogy": "Source code is like an architect's blueprint. The compiler translates it into concrete building materials (machine code) that the computer can execute directly. If the blueprint has flaws, the building may collapse under load.",
        "rule": "Compilers translate trust into binaries. Always enable compiler hardening flags (-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie) to detect unsafe idioms and enable runtime canaries.",
        "boundary": "Undefined behavior in C (like signed integer overflow or out-of-bounds pointers) allows the compiler optimizer to remove security checks it assumes can never happen.",
    },
    "toy_firmware_struct": {
        "title": "Firmware Headers, Struct Packing & Integrity",
        "analogy": "A shipping manifest taped to the outside of a freight crate: it lists the sender, total byte count, and expected contents so the receiver can verify nothing was tampered with before opening the crate.",
        "rule": "Never trust serialized header fields without independent bounds and checksum verification. Enforce explicit struct alignment, byte endianness, and size limits before parsing payloads.",
        "boundary": "Compilers insert padding bytes between struct members unless packed attributes (__attribute__((packed)) or pragma pack) are specified. Parsing unpacked structs across different architectures leads to memory misalignment and corrupted field offsets.",
    },
    "elf_inspection": {
        "title": "ELF Binary Inspection & Segment Headers",
        "analogy": "The table of contents and chapter summaries of a book: ELF headers tell the operating system kernel which sections contain executable instructions (text), read-only constants (rodata), and mutable state (data/bss).",
        "rule": "Enforce W^X (Write XOR Execute): memory segments must either be writable or executable, but never both. Inspect headers with readelf to verify GNU_RELRO, Stack Canary, and NX protections.",
        "boundary": "An attacker can manipulate section headers without affecting runtime execution because the OS kernel loader uses program segments (Phdrs), not section headers (Shdrs). Analysis tools that rely only on section headers can be tricked.",
    },
    "binary_strings": {
        "title": "Strings Extraction & Binary Triaging",
        "analogy": "Reading the ingredient label on a food package: strings reveals readable text clues inside a file, but reading the word 'sugar' does not tell you the whole recipe or how the food was cooked.",
        "rule": "Strings are clues, not verdicts. A binary mentioning a URL or filename does not prove it ever accesses that resource. Never execute an untrusted binary merely to observe strings.",
        "boundary": "Strings can be obfuscated, XOR-encoded, compressed, or dynamically resolved at runtime. Looking only at printable ASCII misses wide characters (UTF-16) and encoded payloads.",
    },
    "assembly_basics": {
        "title": "x86/x64 Assembly Basics & Registers",
        "analogy": "The worker's workbench in a workshop: registers (RAX, RBX, RCX) are the few tools immediately in the craftsman's hands, while RAM is the storage warehouse across the room that takes longer to fetch from.",
        "rule": "Assembly is what actually executes on the hardware. Understanding the call stack, register preservation conventions (caller vs callee-saved), and return addresses is fundamental to understanding memory safety.",
        "boundary": "Calling conventions differ across OS architectures (System V AMD64 ABI on Linux uses RDI, RSI, RDX, RCX, R8, R9 vs Microsoft x64 using RCX, RDX, R8, R9). Mixing conventions leads to register corruption.",
    },
    "input_handling": {
        "title": "Input Handling, Validation & Sanitization",
        "analogy": "An airport security checkpoint: every passenger and bag must pass through strict metal detectors and scanners before boarding, rather than trusting people who say they have nothing dangerous.",
        "rule": "Treat all external input as untrusted. Parse and validate format, length, and allowed character sets using strict allowlists, and parameterize data before passing it to interpreters or system calls.",
        "boundary": "Blacklist filters can almost always be bypassed by alternative encodings (URL-encoding, UTF-8 overlong sequences, double escaping, null-byte injection). Validation must occur after canonicalization.",
    },
    "signature_verification": {
        "title": "Pattern Matching & Signature Verification",
        "analogy": "A fingerprint scanner in a database: it checks if an unknown print matches a catalog of known suspects, but finding a match does not automatically explain what happened at the scene.",
        "rule": "Signatures identify known patterns, not intent. A signature match indicates the presence of a pattern, not proof of malicious behavior. Combine signature scanning with structural analysis.",
        "boundary": "Signatures are fragile: changing a single non-essential byte, reordering functions, or using simple packing can completely break rigid byte patterns.",
    },
    "network_protocol_simulation": {
        "title": "Network Protocols & State Machine Defense",
        "analogy": "A formal diplomatic meeting: both parties must introduce themselves, show credentials, and agree on an agenda (the handshake) before exchanging official trade documents.",
        "rule": "Network protocols are state machines. Validate every state transition and packet length before allocating buffers or processing headers.",
        "boundary": "Header flags can be spoofed or sent out of sequence (such as SYN-FIN or fragmented packets) to evade stateful inspection filters if reassembly engines differ between firewalls and end hosts.",
    },
    "process_inspection": {
        "title": "Process Inspection & System Call Auditing",
        "analogy": "A building security guard watching the surveillance cameras: seeing who enters which room and which filing cabinets they open in real time.",
        "rule": "System calls are the boundary between user code and the kernel. Monitor sensitive syscalls (execve, ptrace, connect) to detect unauthorized behavior.",
        "boundary": "Processes can migrate, fork, inject into other processes, or use unhooked system call interfaces. Auditing must happen at the kernel level rather than trusting user-space hooks.",
    },
    "vulnerability_remediation": {
        "title": "Vulnerability Remediation & Defensive Hardening",
        "analogy": "Replacing a weak wooden door with a reinforced steel security door, rather than just putting a sign on the wood asking burglars not to kick it.",
        "rule": "Fix root causes at the architectural level (type safety, memory safety, parameterization) rather than applying surface-level regex patches that attackers can bypass.",
        "boundary": "A patch in one component may shift the attack surface to another component, or introduce regressions in error handling that create denial-of-service vulnerabilities.",
    },
    "nmap": {
        "title": "Nmap Network Scanning & Port Triaging",
        "analogy": "A neighborhood patrol checking which storefront doors are open, locked, or unresponsive during after-hours.",
        "rule": "Scan only authorized targets and networks. An open port simply indicates a listening service, not that the service is vulnerable.",
        "boundary": "Firewalls and IDS/IPS can forge RST packets, drop SYN packets, or run honeypots to present deceptive scan results.",
    },
    "strings": {
        "title": "Strings Extraction Clues",
        "analogy": "Reading the ingredient label on a package to get initial clues about what is inside.",
        "rule": "Strings are hints, not proof. Always corroborate readable text with static analysis and disassemblers.",
        "boundary": "Strings can be encrypted, concatenated at runtime, or placed as decoy text to mislead analysts.",
    },
    "cybersecurity_foundations": {
        "title": "Cybersecurity Foundations & Threat Modeling",
        "analogy": "A layered castle defense: walls (perimeter firewalls), guardhouses at drawbridges (authentication), segregated inner keeps (least privilege), and alert watchtowers (logging and SIEM).",
        "rule": "Assume breach and implement Defense in Depth. Verify trust explicitly, sanitize all input boundaries, and minimize blast radiuses.",
        "boundary": "Excessive or uncoordinated defense layers cause alert fatigue and brittle configurations that administrators bypass for convenience.",
    },
    "linux_fundamentals": {
        "title": "Linux Operating System Security & Architecture",
        "analogy": "A secure civic records facility where every room has a distinct keycard lock and the head registrar (kernel) audits all entry attempts against a central ledger.",
        "rule": "In Linux, everything is a stream of bytes. Lock administrative accounts, isolate user processes with dedicated UIDs/GIDs, and protect configuration paths (/etc/passwd, /etc/shadow, /etc/sudoers).",
        "boundary": "User-space process isolation (chroot, namespaces) does not replace kernel isolation without seccomp filtering and capability restriction.",
    },
    "linux_privilege_escalation": {
        "title": "Linux Privilege Escalation & Access Controls",
        "analogy": "A maintenance contractor borrowing a service key for one utility closet, then discovering the key also unlocks the master treasury door.",
        "rule": "Audit and eliminate unconstrained SUID/SGID binaries, permissive sudoers entries (NOPASSWD), writable cron jobs, and excessive capabilities (CAP_SETUID).",
        "boundary": "Stripping SUID bits from standard system utilities (such as su, passwd, or ping) can break essential system functionality if substitute capabilities are absent.",
    },
    "python_security": {
        "title": "Python Secure Coding, Deserialization & Injection Defense",
        "analogy": "A kitchen chef receiving sealed ingredient packages from anonymous senders: a safe chef verifies raw items before preparation (JSON/schema parsing), whereas an unsafe chef opens and executes mysterious self-assembling machines (pickle.loads) directly in the pantry.",
        "rule": "Never deserialize untrusted data with pickle or yaml.load. Never invoke subprocess with shell=True or pass dynamic strings to eval()/exec(). Use yaml.safe_load and explicit argv lists.",
        "boundary": "Python dynamic introspection (__builtins__, __class__.__subclasses__) allows attackers to bypass naive keyword blocklists via object reference chains.",
    },
    "c_memory_safety": {
        "title": "C Memory Safety, Pointer Mechanics & Bounds Checking",
        "analogy": "Pouring a gallon pitcher of juice into an eight-ounce drinking cup: excess fluid spills uncontrollably over the tabletop, drenching power cords and ruining paperwork.",
        "rule": "C has no inherent runtime boundary verification. Never use unbounded string functions (gets, strcpy, sprintf). Track explicit buffer sizes and use bounded functions (snprintf, strlcpy) or memory-safe toolchains.",
        "boundary": "Operating system defenses like ASLR and stack canaries raise exploitation difficulty, but cannot fix underlying logic bugs, integer overflows, or heap Use-After-Free conditions.",
    },
    "assembly_architecture": {
        "title": "CPU Assembly Architecture, Registers & Call Stack",
        "analogy": "A watchmaker's compact work table: CPU registers (RAX, RSP, RBP) are the handful of fine tools held in the fingers, while the call stack is a vertical spring dispenser of assembly notes that must be picked up in strict reverse order.",
        "rule": "CPUs execute instruction streams strictly without intent verification. Subroutines rely on stack integrity; overwriting a saved return pointer redirects machine control flow.",
        "boundary": "Return-Oriented Programming (ROP) enables arbitrary execution even when memory is marked Non-Executable (NX/DEP) by chaining short existing instruction sequences ending in 'ret'.",
    },
    "networking_forensics": {
        "title": "Network Protocols, Packet Forensics & Traffic Analysis",
        "analogy": "Registered postal mail inspection: analyzing routing stamps and sender/recipient addresses on an envelope (packet headers) versus opening the envelope (packet payload) when confidential seals (TLS) are active.",
        "rule": "Network packets reflect wire truth. Inspect packet captures (PCAP) with Wireshark/tshark to trace TCP state handshakes, detect anomalies, and uncover protocol exfiltration.",
        "boundary": "Encrypted communication (TLS 1.3, DoH) conceals payloads. Analysts must analyze behavioral traffic metadata (packet sizes, timing intervals, SNI) unless authorized decryption proxies are present.",
    },
    "reverse_engineering": {
        "title": "Software Reverse Engineering, Disassembly & Decompilation",
        "analogy": "Rebuilding an intricate clockwork mechanism from the finished exterior without having the original inventor's technical design diagrams.",
        "rule": "Static analysis reveals binary architecture and declared symbols without execution; dynamic analysis observes runtime state in an isolated sandbox. Combine both methodologies.",
        "boundary": "Packers, code obfuscators, anti-debugging tricks (ptrace checks, timing traps), and stripped symbols intentionally mislead disassemblers and analysis frameworks.",
    },
    "web_security_owasp": {
        "title": "Web Application Security & OWASP Top 10",
        "analogy": "A bank teller window requiring standardized deposit forms with distinct validated fields, rejecting customer slips containing handwritten instructions to hand over the safe.",
        "rule": "Segregate code from data: parameterize SQL queries, encode HTML outputs contextually, enforce CSRF tokens, and validate authorization server-side on every request.",
        "boundary": "Client-side validation in JavaScript is purely a usability aid; attackers can bypass all browser controls by communicating directly via raw HTTP requests.",
    },
    "cryptography_foundations": {
        "title": "Cryptographic Foundations, Ciphers & Key Management",
        "analogy": "A secure lockbox with two separate keys: anyone can drop private letters into the slot using a public key, but only the lockbox owner possessing the private key can open it.",
        "rule": "Never design custom cryptographic primitives. Use authenticated, standardized ciphers (AES-256-GCM, ChaCha20-Poly1305), cryptographic CSPRNGs, and constant-time comparisons.",
        "boundary": "Mathematically secure ciphers fail when implementation errors occur: improper nonce reuse in GCM mode, side-channel timing leaks, or insecure memory key storage.",
    },
    "android_apk_security": {
        "title": "Android APK Architecture, Manifest Security & Permission Scoping",
        "analogy": "A job applicant arriving with a security badge request form: they list every building room and master key they want to access (permissions in AndroidManifest.xml) before being admitted to the office.",
        "rule": "Enforce least privilege for Android components. Never export activities, services, or broadcast receivers without explicit permission gates, and never request high-risk capabilities (Accessibility, SMS, Overlays) without defensive user justification.",
        "boundary": "Declared permissions are only intent; malware may request zero dangerous permissions yet abuse dynamic class loading (DexClassLoader) or native code (.so) downloaded at runtime to bypass static manifest audits.",
    },
    "android_provenance": {
        "title": "Android Application Provenance, Code Signing & Repackaging Defense",
        "analogy": "A sealed wax stamp on a royal decree: anyone can write a letter claiming to be from the king (the package name), but only the king possesses the unique physical signet ring that creates the genuine wax seal (the cryptographic signing certificate).",
        "rule": "Never trust an application's package name as proof of identity. The cryptographic signing certificate is the immutable anchor of provenance; compare certificate fingerprints against official vendor records to detect repackaged malware.",
        "boundary": "Official app stores do not guarantee absence of malware (supply chain attacks, malicious updates, or developer account compromises can result in officially signed malicious packages).",
    },
    "android_adb_debugging": {
        "title": "Android Debug Bridge (ADB) Auditing & Read-Only Device Forensics",
        "analogy": "An authorized vehicle inspector inspecting an engine: the mechanic connects diagnostic cables to read error codes and review the parts catalog, but never removes bolts, modifies the fuel mixture, or drives the car without the owner's written authorization.",
        "rule": "USB debugging grants powerful access across application sandboxes. In security auditing, enforce strict read-only inspection allowlists, verify host authorization explicitly, and never execute destructive commands (su, rm, install) on the target device.",
        "boundary": "ADB commands run under the shell UID (2000), which has broad inspection access to packages and logs, but cannot directly inspect private app internal data directories (/data/data/<package>) unless the application is debuggable or backup is explicitly enabled.",
    },
    "python_classes": {
        "title": "Python Classes & Object-Oriented Blueprints",
        "analogy": "Think of a class as a blueprint or cookie cutter: the blueprint itself is not a house, but following it creates individual houses or cookies (objects/instances). Each cookie has the same shape, but can have different decorations (attributes).",
        "rule": "A class defines a type; an instance is a concrete object created from that class. Inside methods, `self` refers to the specific instance calling the method and is a standard naming convention, not a reserved keyword.",
        "boundary": "Python attributes are accessible directly by default. Instantiating a class calls `__init__` to set up instance-specific attributes bound to `self`.",
    },
    "python_self": {
        "title": "The 'self' Parameter in Python Instances",
        "analogy": "When a cookie is baked, 'self' is how that specific cookie refers to itself ('my frosting is chocolate'). Without 'self', Python wouldn't know which cookie on the tray you are trying to frost!",
        "rule": "self represents the current object instance. Always pass self as the first parameter to instance methods to access or modify that instance's attributes.",
        "boundary": "self is a strong convention, not a hard syntax keyword (technically any identifier works, but using anything else breaks linting and readability). self is bound at call time.",
    },
    "python_variables": {
        "title": "Python Variables & Name Binding",
        "analogy": "A labeled sticky note attached to a storage box. The note has a name (like `age`), and inside the box is the value (like `7`). Writing `age = 7` points the name at that number.",
        "rule": "Variables in Python are names pointing to objects in memory, not typed storage boxes. Assignment binds a name to a value.",
        "boundary": "Variables must be defined before use. Referencing an unassigned variable raises NameError.",
    },
    "python_lists": {
        "title": "Python Lists & Ordered Collections",
        "analogy": "A divided organizer tray with numbered slots starting at 0. You can put items into the slots, reorder them, add new items, or remove items at any time.",
        "rule": "Python lists are mutable, ordered sequences written in square brackets `[1, 2, 3]`. You can modify their items in place.",
        "boundary": "Accessing an index beyond the current list length (`my_list[10]` when len is 3) raises IndexError.",
    },
    "python_loops": {
        "title": "Python Loops & Iteration",
        "analogy": "An assembly line inspector picking up each item from a conveyor belt one by one, checking it, and moving to the next until the belt is empty.",
        "rule": "A for loop in Python iterates over each element of an iterable sequence: `for item in items:`.",
        "boundary": "Modifying a collection while iterating over it can cause skipped items or unexpected behavior. Use a copy or list comprehension.",
    },
    "network_dns": {
        "title": "DNS (Domain Name System) & Resolution",
        "analogy": "The contacts directory on your smartphone: you search for a friend's name (like example.com), and the directory looks up their phone number (the IP address like 93.184.216.34) so your device knows who to call.",
        "rule": "DNS translates human-readable hostnames into machine-routable IP addresses. By default, standard DNS queries are unencrypted and sent over UDP port 53.",
        "boundary": "Standard DNS does not encrypt application traffic; encryption requires DNS over HTTPS (DoH) or DNS over TLS (DoT). DNSSEC verifies integrity, not confidentiality.",
    },
    "linux_paths": {
        "title": "Linux Absolute & Relative Paths",
        "analogy": "Giving directions: an absolute path is your full postal address starting from the filesystem root (`/home/user/notes.txt`), while a relative path is directions from where you are standing right now (`./notes.txt` or `../folder`).",
        "rule": "Absolute paths always start from the root directory `/`. Relative paths start from your current working directory `.`. `..` refers to the parent directory.",
        "boundary": "Attempting to access a relative path when your working directory is unexpected causes No such file or directory. This is a path navigation issue, not a file permissions error.",
    },
    "password_hashing": {
        "title": "Password Hashing & Cryptographic Digests",
        "analogy": "A food blender: blending fruit into a smoothie is quick and one-way, but you cannot un-blend the smoothie back into intact whole fruit. A cryptographic hash is strictly a one-way mathematical fingerprint.",
        "rule": "Hashing is strictly one-way and irreversible: a hash cannot be decrypted because no decryption key exists. A unique random salt is added to each password before hashing to defeat precomputed rainbow tables.",
        "boundary": "Fast general digests (MD5, SHA-256) are designed for speed and are dangerously vulnerable to GPU brute-forcing. Secure password storage requires memory-hard functions like Argon2id or work-factored algorithms like bcrypt.",
    },
}

TOPIC_ALIASES = {
    "python classes": "python_classes",
    "python class": "python_classes",
    "classes": "python_classes",
    "self": "python_self",
    "variable": "python_variables",
    "variables": "python_variables",
    "python variable": "python_variables",
    "python variables": "python_variables",
    "nameerror": "python_variables",
    "list": "python_lists",
    "lists": "python_lists",
    "python list": "python_lists",
    "python lists": "python_lists",
    "loop": "python_loops",
    "loops": "python_loops",
    "for loop": "python_loops",
    "python loop": "python_loops",
    "python loops": "python_loops",
    "dns": "network_dns",
    "domain": "network_dns",
    "domain name": "network_dns",
    "resolver": "network_dns",
    "nameserver": "network_dns",
    "path": "linux_paths",
    "paths": "linux_paths",
    "linux path": "linux_paths",
    "linux paths": "linux_paths",
    "absolute path": "linux_paths",
    "relative path": "linux_paths",
    "no such file or directory": "linux_paths",
    "cat notes.txt": "linux_paths",
    "notes.txt": "linux_paths",
    "name or service not known": "network_dns",
    "temporary failure in name resolution": "network_dns",
    "pwd": "linux_paths",
    "password hash": "password_hashing",
    "password hashing": "password_hashing",
    "hash": "password_hashing",
    "hashing": "password_hashing",
    "sha256": "password_hashing",
    "sha-256": "password_hashing",
    "python": "python_classes",
    "pickle": "python_security",
    "subprocess": "python_security",
    "c": "c_memory_safety",
    "memory": "c_memory_safety",
    "buffer overflow": "c_memory_safety",
    "uaf": "c_memory_safety",
    "format string": "c_memory_safety",
    "assembly": "assembly_architecture",
    "asm": "assembly_architecture",
    "x86": "assembly_architecture",
    "registers": "assembly_architecture",
    "stack": "assembly_architecture",
    "network": "networking_forensics",
    "networking": "networking_forensics",
    "pcap": "networking_forensics",
    "tcp": "networking_forensics",
    "handshake": "networking_forensics",
    "tcp handshake": "networking_forensics",
    "wireshark": "networking_forensics",
    "reverse engineering": "reverse_engineering",
    "reverse_engineering": "reverse_engineering",
    "re": "reverse_engineering",
    "decompilation": "reverse_engineering",
    "disassembly": "reverse_engineering",
    "ghidra": "reverse_engineering",
    "cutter": "reverse_engineering",
    "linux": "linux_fundamentals",
    "privilege escalation": "linux_privilege_escalation",
    "privesc": "linux_privilege_escalation",
    "suid": "linux_privilege_escalation",
    "capabilities": "linux_privilege_escalation",
    "web": "web_security_owasp",
    "owasp": "web_security_owasp",
    "sql injection": "web_security_owasp",
    "sqli": "web_security_owasp",
    "xss": "web_security_owasp",
    "crypto": "cryptography_foundations",
    "cryptography": "cryptography_foundations",
    "encryption": "cryptography_foundations",
    "cybersecurity": "cybersecurity_foundations",
    "apk": "android_apk_security",
    "android": "android_apk_security",
    "axml": "android_apk_security",
    "manifest": "android_apk_security",
    "provenance": "android_provenance",
    "repackage": "android_provenance",
    "adb": "android_adb_debugging",
    "usb debugging": "android_adb_debugging",
}


def simplify_progressive(topic: str) -> dict[str, str]:
    """Produces 3 progressive pedagogical layers of simplification:
    - Layer 1: Everyday Analogy (relatable non-technical metaphor)
    - Layer 2: Core Defensive Rule (the fundamental invariant)
    - Layer 3: Boundary Limits & Gotchas (edge cases and pitfalls)
    """
    key = topic.lower().strip()
    matched = None

    # 1. Alias lookup (sorted by length descending so specific phrases match before generic words)
    for alias in sorted(TOPIC_ALIASES.keys(), key=len, reverse=True):
        canon = TOPIC_ALIASES[alias]
        if re.search(r"\b" + re.escape(alias) + r"\b", key):
            if canon in PROGRESSIVE_CATALOG:
                matched = PROGRESSIVE_CATALOG[canon]
                break

    # 2. Direct catalog lookup
    if not matched:
        for k, data in PROGRESSIVE_CATALOG.items():
            if k in key or key in k:
                matched = data
                break

    # 3. Practical demonstrations catalog match
    if not matched:
        from .practical_demonstrations import find_matching_experiment
        exp = find_matching_experiment(topic)
        if exp and exp["id"] in PROGRESSIVE_CATALOG:
            matched = PROGRESSIVE_CATALOG[exp["id"]]

    if matched:
        return {
            "title": matched["title"],
            "layer1_analogy": matched["analogy"],
            "layer2_rule": matched["rule"],
            "layer3_boundary": matched["boundary"],
        }

    # Universal fallback for uncatalogued topics
    clean_topic = topic.replace("_", " ").title()
    return {
        "title": f"{clean_topic} Simplification",
        "layer1_analogy": f"Think of {clean_topic} like an ID card checkpoint: verifying credentials before granting access to sensitive assets.",
        "layer2_rule": f"Validate all inputs, enforce boundary conditions, and verify authorization for {clean_topic}.",
        "layer3_boundary": f"Watch for unexpected encodings, edge-case bypasses, and unhandled error states in {clean_topic}.",
    }


def detect_code_language(code_snippet: str) -> str:
    """Detects programming language from syntax clues."""
    lower = code_snippet.lower()
    lines = [l.strip() for l in code_snippet.splitlines() if l.strip()]
    if any(l.startswith("#!/") or "set -e" in l or "chmod " in l or "grep " in l for l in lines):
        return "bash"
    if any(re.search(r"^\s*(def |import |class |print\(|subprocess\.|pickle\.|yaml\.)", l) for l in lines):
        return "python"
    asm_count = sum(bool(re.search(r"^\s*(mov|xor|push|pop|lea|call|ret|cmp|jmp|je|jne|sub|add)\b", l, re.I)) for l in lines)
    if asm_count >= 2 or (asm_count >= 1 and len(lines) <= 4 and not any("#include" in l for l in lines)):
        return "assembly"
    return "c"


def teach_code_line_by_line(code_snippet: str, language: str = "auto") -> list[dict[str, Any]]:
    """Analyzes a code snippet line by line, providing plain-English explanations
    and security/defensive significance for each line."""
    if language == "auto" or language not in ("c", "python", "assembly", "bash"):
        language = detect_code_language(code_snippet)

    lines = code_snippet.strip().splitlines()
    breakdown = []

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line in ("}", "};", "{") or line.startswith("//") or line.startswith("# ") or line.startswith("/*"):
            continue

        explanation = ""
        significance = ""

        if language == "python":
            if re.fullmatch(r"[A-Za-z_]\w*\s*=\s*(?:-?\d+(?:\.\d+)?|True|False|None|'[^']*'|\"[^\"]*\")",line):
                name,value=line.split('=',1)
                breakdown.append(dict(line_number=idx,code=raw_line,explanation=f"Assigns {value.strip()} to the name {name.strip()}. Later uses of this name refer to that value.",defensive_significance="This explanation did not execute the code."))
                continue
            if line.startswith("import subprocess") or "from subprocess" in line:
                explanation = "Imports Python's subprocess module for managing child processes and OS command execution."
                significance = "Process spawning is safe when parameterized; pass argument lists with shell=False to prevent command injection."
            elif line.startswith("import pickle") or "from pickle" in line:
                explanation = "Imports Python's object serialization and deserialization library."
                significance = "CRITICAL RISK: pickle is insecure for untrusted inputs; deserialization can execute arbitrary code via __reduce__."
            elif line.startswith("import yaml") or "from yaml" in line:
                explanation = "Imports the PyYAML library for reading and writing YAML structures."
                significance = "Use yaml.safe_load() rather than yaml.load() to prevent arbitrary Python object instantiation."
            elif line.startswith("import hashlib") or "from hashlib" in line:
                explanation = "Imports cryptographic hashing algorithms from Python's standard library."
                significance = "Select modern collision-resistant algorithms like SHA-256 or SHA-3; avoid deprecated MD5 or SHA-1."
            elif line.startswith("import os") or line.startswith("import sys"):
                explanation = "Imports core operating system and runtime environment primitives."
                significance = "Ensure path manipulation and environment variable access are sanitized against traversal and privilege leaks."
            elif "subprocess.run" in line or "subprocess.Popen" in line:
                if "shell=True" in line:
                    explanation = "Spawns a child process through the host command shell (/bin/sh or cmd.exe)."
                    significance = "CRITICAL RISK: shell=True causes command injection when user input contains shell metacharacters (; | &). Set shell=False."
                else:
                    explanation = "Spawns a child process directly with an argument vector array."
                    significance = "Defensive pattern: executing binaries directly without shell invocation eliminates shell injection risks."
            elif "pickle.loads" in line or "pickle.load" in line:
                explanation = "Deserializes an object graph from an untrusted byte stream or file."
                significance = "CRITICAL VULNERABILITY: Arbitrary code execution! An attacker can craft a payload executing os.system(). Use json.loads()."
            elif "yaml.safe_load" in line:
                explanation = "Parses a YAML document safely, restricting objects to standard YAML scalar, list, and dictionary primitives."
                significance = "Defensive pattern: safe parsing eliminates arbitrary object instantiation vulnerabilities."
            elif "yaml.load" in line:
                explanation = "Parses a YAML stream with default or custom loaders."
                significance = "CRITICAL RISK: yaml.load() with FullLoader or unsafe loaders can instantiate arbitrary Python objects. Use yaml.safe_load()."
            elif "eval(" in line or "exec(" in line:
                explanation = "Dynamically evaluates a string as executable Python expressions or statements."
                significance = "CRITICAL VULNERABILITY: Direct code execution! User input can access __builtins__ and execute arbitrary commands."
            elif "os.system(" in line:
                explanation = "Executes a shell command string via the C-level system() call."
                significance = "CRITICAL RISK: Vulnerable to shell injection. Replace with subprocess.run(['cmd', 'arg'], shell=False)."
            elif line.startswith("open(") or " open(" in line:
                explanation = "Opens a file descriptor for reading or writing."
                significance = "Verify file paths with os.path.realpath() to prevent path traversal (../) outside authorized directories."
            elif re.search(r"except\s*.*:\s*pass", line):
                explanation = "Catches exceptions and silently ignores them without logging."
                significance = "CRITICAL ANTIPATTERN: Swallowing exceptions hides security errors and diagnostic failures from audit logs."
            elif line.startswith("def "):
                fn_name = line.split("(")[0].replace("def ", "").strip()
                explanation = f"Declares function `{fn_name}`."
                significance = "Validate input arguments, enforce strict type hints, and establish preconditions at function entry."
            elif line.startswith("return"):
                val = line.replace("return", "").strip()
                explanation = f"Returns `{val}` to caller."
                significance = "Ensure no sensitive unencrypted data or internal pointer handles leak across function boundaries."
            else:
                explanation = f"Executes Python statement: `{line}`."
                significance = "Verify variable state and operational invariants remain safe across this execution step."

        elif language == "assembly":
            if re.search(r"\bpush\s+rbp\b", line, re.I):
                explanation = "Pushes the caller's base pointer onto the stack to preserve the previous stack frame."
                significance = "Standard function prologue instruction; sets up call stack hierarchy."
            elif re.search(r"\bmov\s+rbp\s*,\s*rsp\b", line, re.I):
                explanation = "Sets the base pointer (RBP) to current stack pointer (RSP), establishing the new frame."
                significance = "Establishes a fixed anchor point for accessing local variables and parameters via negative/positive offsets."
            elif re.search(r"\bsub\s+rsp\s*,\s*0x[0-9a-fA-F]+\b", line, re.I) or re.search(r"\bsub\s+rsp\s*,\s*\d+\b", line, re.I):
                explanation = "Decrements stack pointer to reserve space for local variables in the current frame."
                significance = "Allocates stack storage; if user input writes past this boundary, the saved RBP and RIP can be overwritten."
            elif re.search(r"\blea\s+[a-zA-Z0-9]+\s*,\s*\[rbp\b", line, re.I):
                explanation = "Calculates the effective address of a local buffer relative to RBP and loads it into a register."
                significance = "Prepares buffer pointer for passing as an argument; verify that the receiving function enforces length caps."
            elif re.search(r"\bcall\s+", line, re.I):
                target = line.split(maxsplit=1)[1] if len(line.split()) > 1 else "target"
                explanation = f"Pushes the address of the next instruction (return address) onto the stack and jumps to `{target}`."
                significance = "Alters control flow. Overwriting the saved return address on the stack enables arbitrary control flow hijacking."
            elif re.search(r"\bleave\b", line, re.I):
                explanation = "Tears down the stack frame by copying RBP to RSP and popping the saved RBP."
                significance = "Restores caller's stack frame in preparation for function return."
            elif re.search(r"\bret\b", line, re.I):
                explanation = "Pops the saved return address from the stack into the instruction pointer (RIP) and jumps to it."
                significance = "Critical security inflection: if a buffer overflow corrupted the saved RIP on stack, RET jumps to attacker-chosen code/ROP."
            elif re.search(r"\bxor\s+eax\s*,\s*eax\b", line, re.I) or re.search(r"\bxor\s+rax\s*,\s*rax\b", line, re.I):
                explanation = "Zeros out register RAX/EAX efficiently using a 2-byte instruction."
                significance = "Idiomatic standard for setting return value to 0 (indicating clean success) without loading immediate values."
            elif re.search(r"\bcmp\s+", line, re.I):
                explanation = "Subtracts second operand from first and updates CPU condition flags (ZF, SF, OF) without storing result."
                significance = "Prepares CPU arithmetic flags for conditional branching; crucial for boundary checking."
            elif re.search(r"\b(je|jne|jg|jge|jl|jle|jz|jnz)\b", line, re.I):
                mnemonic = line.split()[0].upper()
                explanation = f"Executes conditional branch `{mnemonic}` based on status of CPU condition flags."
                significance = "Directs program execution path; ensure boundary checks fail closed if unexpected flags are encountered."
            else:
                inst = line.split()[0].upper()
                explanation = f"Executes CPU machine instruction `{inst}`: `{line}`."
                significance = "Low-level hardware instruction manipulating registers, stack pointers, or memory addresses."

        elif language == "bash":
            if line.startswith("#!/"):
                explanation = "Shebang line specifying the exact binary interpreter for executing the script."
                significance = "Use canonical absolute paths (e.g. #!/bin/bash) to avoid environment PATH hijacking."
            elif "set -euo pipefail" in line or "set -e" in line:
                explanation = "Enables strict Bash error handling (exit on non-zero status, unset variables, pipeline errors)."
                significance = "Defensive best practice: prevents script from continuing in a degraded, unexpected state after a failure."
            elif "chmod +s" in line or "chmod u+s" in line:
                explanation = "Sets the Setuid (SUID) permission bit on the target executable."
                significance = "CRITICAL RISK: Binary executes with file owner's (often root) privileges. Extreme risk of privilege escalation."
            elif "eval " in line:
                explanation = "Constructs and executes a shell command by concatenating arguments."
                significance = "CRITICAL RISK: Highly vulnerable to shell injection if any part of the string contains user-controlled data."
            elif line.startswith("rm -rf"):
                explanation = "Recursively and forcefully deletes specified files and directories."
                significance = "Ensure target variable is quoted (\"$TARGET\") and validated non-empty to prevent accidental deletion of root (/)."
            elif "$(" in line or "`" in line:
                explanation = "Executes command inside a subshell and substitutes the standard output into the command line."
                significance = "Ensure inputs passed inside substitution are strictly validated to prevent nested command injection."
            else:
                explanation = f"Executes shell statement: `{line}`."
                significance = "Verify path resolution and quoting to prevent word splitting, glob expansion, and injection."

        else:  # C / C++
            if line.startswith("#include"):
                header = re.findall(r'[<"]([^>"]+)[>"]', line)
                hdr = header[0] if header else "header"
                explanation = f"Imports declarations and function prototypes from {hdr}."
                significance = "Ensures correct function signatures; prevents implicit type conversion and mismatch errors."
            elif re.search(r"\bint\s+main\s*\(", line):
                explanation = "Program entry point receiving argument count and argument vector from the kernel."
                significance = "Never access argv elements without verifying argc bounds first; avoids segmentation faults."
            elif re.search(r"\bchar\s+\w+\[\d+\];", line):
                sizes = re.findall(r"\[(\d+)\]", line)
                size = sizes[0] if sizes else "fixed"
                explanation = f"Allocates a fixed-size stack buffer of {size} bytes."
                significance = "Fixed stack buffers are primary targets for buffer overflow vulnerabilities if written without bounds."
            elif "gets(" in line:
                explanation = "Reads a line from standard input into a buffer."
                significance = "CRITICAL VULNERABILITY: gets() is banned in ISO C11. It performs no bounds checking, allowing infinite buffer overflows. Use fgets()."
            elif "strcpy(" in line:
                explanation = "Copies characters from a source string into destination buffer until a null byte is reached."
                significance = "CRITICAL RISK: strcpy does not check destination buffer bounds. Replace with snprintf or strlcpy."
            elif "strncpy(" in line or "snprintf(" in line:
                explanation = "Copies or formats input with an explicit maximum length cap."
                significance = "Defensive pattern: limits write length to buffer capacity. Always ensure explicit null-termination."
            elif "malloc(" in line or "calloc(" in line:
                explanation = "Requests dynamic heap memory allocation from the operating system."
                significance = "Must verify return pointer is non-NULL before dereference, and pair with exactly one free()."
            elif "free(" in line:
                explanation = "Releases allocated heap memory back to the memory allocator."
                significance = "Defensive pattern: set pointer to NULL immediately after free() to prevent Use-After-Free (UAF) or Double-Free."
            elif "system(" in line or "popen(" in line:
                explanation = "Passes a command string to the host system command interpreter (shell)."
                significance = "CRITICAL RISK: Vulnerable to command injection if input contains metacharacters. Use execve() with argv array instead."
            elif "printf(" in line:
                if re.search(r"printf\s*\(\s*[a-zA-Z_]\w*\s*\)", line):
                    explanation = "Prints a string directly as the format specifier."
                    significance = "CRITICAL RISK: Format string vulnerability if argument is user-controlled. Always use printf(\"%s\", arg)."
                else:
                    explanation = "Outputs formatted text to standard output."
                    significance = "Safe when static format string is used with bounded specifiers."
            elif "chmod(" in line:
                explanation = "Modifies file mode permission bits."
                significance = "Restrict permissions to minimum necessary; avoid world-writable or executable permissions unless required."
            elif re.search(r"\bif\s*\(.*(==|!=|<|>|<=|>=)", line):
                explanation = "Conditional check evaluating boundaries or status codes."
                significance = "Defensive checks must fail closed (deny access by default if condition is unmet)."
            elif line.startswith("return"):
                val = line.replace("return", "").replace(";", "").strip()
                explanation = f"Exits function and returns status code '{val}'."
                significance = "In main, return 0 signifies clean success, while non-zero signals error for caller automation."
            elif re.search(r"^(mov|xor|add|sub|push|pop|call|ret|cmp|jmp|je|jne)\b", line, re.I):
                inst = line.split()[0].upper()
                explanation = f"Executes CPU machine instruction '{inst}'."
                significance = "Low-level instruction manipulating CPU registers or stack pointers; verifies hardware-level control flow."
            else:
                explanation = f"Executes statement: `{line}`."
                significance = "Verify variable state and operational invariants remain safe across this execution step."

        breakdown.append({
            "line_number": idx,
            "code": line,
            "explanation": explanation,
            "defensive_significance": significance,
        })

    return breakdown


def format_code_teaching(breakdown: list[dict[str, Any]]) -> str:
    """Formats code breakdown into clear educational markdown."""
    lines = ["### 🔍 Line-by-Line Code & Defensive Analysis\n"]
    for item in breakdown:
        lines.append(f"**Line {item['line_number']}**: `{item['code']}`")
        lines.append(f"- **Operation**: {item['explanation']}")
        lines.append(f"- **Defensive Significance**: {item['defensive_significance']}\n")
    return "\n".join(lines)


@dataclass(frozen=True)
class TeachingTurn:
    session_id: str
    tool_id: str
    level: str
    intent: str
    root_topic: str
    is_follow_up: bool
    is_simplified: bool
    explanation: str
    follow_up_questions: list[str]


DOMAIN_QUESTIONS: dict[str, list[dict[str, Any]]] = {
    "python_security": [
        {
            "id": "python-pickle-eval",
            "prompt": "Why is deserializing untrusted data with Python's pickle.loads() dangerous?",
            "choices": {
                "a": "It can execute arbitrary code during deserialization via the __reduce__ protocol.",
                "b": "It will always cause an unhandled UnicodeDecodeError exception.",
                "c": "It leaks the Python virtual machine memory layout to stdout.",
            },
            "correct": "a",
            "explanation": "pickle is not secure against maliciously constructed data. The __reduce__ method allows an attacker to specify arbitrary callables (e.g. os.system) executed upon loading.",
            "study_point": "Unsafe Object Deserialization",
        },
        {
            "id": "python-subprocess-shell",
            "prompt": "What security risk occurs when subprocess.run(cmd, shell=True) is used with user-supplied arguments?",
            "choices": {
                "a": "The script runs out of memory due to process pooling.",
                "b": "Command injection: shell metacharacters (; & |) can execute arbitrary secondary commands.",
                "c": "The OS kernel blocks all network sockets opened by the child process.",
            },
            "correct": "b",
            "explanation": "shell=True invokes the system command interpreter (/bin/sh or cmd.exe). Metacharacters like ';' or '|' allow attackers to chain arbitrary commands. Always pass an argv list with shell=False.",
            "study_point": "Subprocess Injection Defense",
        },
    ],
    "c_memory_safety": [
        {
            "id": "c-buffer-overflow",
            "prompt": "What is the primary security risk of the standard C function strcpy(dest, src)?",
            "choices": {
                "a": "It leaks memory by failing to free allocated heap buffers.",
                "b": "It does not check destination buffer capacity, risking stack or heap buffer overflow.",
                "c": "It automatically executes any shell scripts found in the string.",
            },
            "correct": "b",
            "explanation": "strcpy writes bytes until encountering a null byte in src. If src exceeds dest, adjacent memory (such as saved frame pointers and return addresses) is overwritten.",
            "study_point": "Buffer Bounds Checking",
        },
        {
            "id": "c-format-string",
            "prompt": "Why is calling printf(user_input) considered a critical vulnerability in C?",
            "choices": {
                "a": "The user input can contain format specifiers (%x, %s, %n) to leak memory or write to arbitrary addresses.",
                "b": "It slows down terminal output rendering by buffering all stdout bytes.",
                "c": "It causes the C preprocessor to crash during compile time.",
            },
            "correct": "a",
            "explanation": "When user input is used directly as the format string, specifiers like %p/%x read data from the stack, and %n writes the count of printed bytes to a pointer on the stack. Always use printf(\"%s\", user_input).",
            "study_point": "Format String Vulnerabilities",
        },
    ],
    "assembly_architecture": [
        {
            "id": "asm-return-register",
            "prompt": "In the x86-64 System V AMD64 ABI (Linux), which CPU register holds a function's return value?",
            "choices": {
                "a": "RSP",
                "b": "RDI",
                "c": "RAX",
            },
            "correct": "c",
            "explanation": "RAX (or EAX for 32-bit values) is the designated accumulator and return register. RSP holds the stack pointer, and RDI holds the first function argument.",
            "study_point": "Register Roles & ABI Conventions",
        },
        {
            "id": "asm-call-stack",
            "prompt": "What happens to the stack when the x86 CALL instruction executes?",
            "choices": {
                "a": "It clears all general-purpose registers to zero.",
                "b": "It pushes the return address (the next instruction pointer) onto the stack and jumps to the target.",
                "c": "It frees the caller's stack frame.",
            },
            "correct": "b",
            "explanation": "CALL pushes the address of the subsequent instruction (RIP) onto the stack so that a later RET instruction knows where to return control flow.",
            "study_point": "Call Stack & Control Flow",
        },
    ],
    "networking_forensics": [
        {
            "id": "net-tcp-handshake",
            "prompt": "Which flag sequence establishes a reliable TCP connection?",
            "choices": {
                "a": "SYN -> SYN-ACK -> ACK",
                "b": "ACK -> RST -> FIN",
                "c": "SYN -> PSH -> URG",
            },
            "correct": "a",
            "explanation": "The client initiates with SYN, the server synchronizes and acknowledges with SYN-ACK, and the client acknowledges with ACK to establish state.",
            "study_point": "TCP Handshake State Machine",
        },
        {
            "id": "net-syn-flood",
            "prompt": "How does a SYN flood attack cause denial of service?",
            "choices": {
                "a": "By overwhelming the CPU with floating-point calculations.",
                "b": "By sending numerous SYN packets with spoofed source IPs and never completing the handshake, exhausting server connection tables.",
                "c": "By physically disabling the server's network interface card.",
            },
            "correct": "b",
            "explanation": "The server allocates resources in its half-open connection table (SYN backlog) waiting for final ACK packets that never arrive, preventing legitimate connections.",
            "study_point": "SYN Flood & Backlog Defense",
        },
    ],
    "linux_privilege_escalation": [
        {
            "id": "linux-suid-risk",
            "prompt": "What does the SUID bit on a Linux binary do, and why is it a security focus?",
            "choices": {
                "a": "It encrypts the binary with AES-GCM.",
                "b": "It causes the program to execute with the file owner's privileges (e.g. root) rather than the caller's privileges.",
                "c": "It forces the program to run only when logged into an SSH session.",
            },
            "correct": "b",
            "explanation": "SUID binaries run with elevated privileges of the file owner. If a root-owned SUID program has flaws or invokes commands unsafely, an unprivileged user can escalate to root.",
            "study_point": "SUID & Privilege Escalation",
        },
    ],
    "reverse_engineering": [
        {
            "id": "re-disasm-vs-decomp",
            "prompt": "What is the primary difference between disassembly and decompilation in binary analysis?",
            "choices": {
                "a": "Disassembly converts machine opcodes to assembly mnemonics; decompilation reconstructs higher-level pseudocode (like C).",
                "b": "Disassembly runs the program in a VM; decompilation parses static strings only.",
                "c": "Disassembly is only for Windows; decompilation is only for Linux.",
            },
            "correct": "a",
            "explanation": "Disassembly translates binary opcodes into 1-to-1 assembly instructions. Decompilation uses data-flow analysis and control flow restructuring to produce human-readable C pseudocode.",
            "study_point": "Disassembly vs Decompilation",
        },
    ],
    "cryptography_foundations": [
        {
            "id": "crypto-ecb-flaw",
            "prompt": "Why should Electronic Codebook (ECB) mode never be used for encrypting multi-block data?",
            "choices": {
                "a": "It only supports 8-bit keys.",
                "b": "Identical plaintext blocks always produce identical ciphertext blocks, preserving data patterns.",
                "c": "It requires network access to a key server during encryption.",
            },
            "correct": "b",
            "explanation": "ECB lacks diffusion across blocks. Identical blocks of plaintext encrypt to identical ciphertext blocks, revealing patterns (such as images or formatted text). Use authenticated modes like AES-GCM instead.",
            "study_point": "Block Cipher Modes & Diffusion",
        },
    ],
    "web_security_owasp": [
        {
            "id": "web-sqli-defense",
            "prompt": "What is the primary defense against SQL Injection (SQLi)?",
            "choices": {
                "a": "Parameterized queries (prepared statements) with bind variables.",
                "b": "Removing single quotes from input strings using regex.",
                "c": "Obfuscating table names with base64 encoding.",
            },
            "correct": "a",
            "explanation": "Parameterized queries ensure user input is treated strictly as literal data, preventing the SQL parser from interpreting user data as executable command syntax.",
            "study_point": "SQL Injection Defense",
        },
    ],
}


def get_side_question_answer(text: str, active_root: str = "") -> Optional[str]:
    """Recognizes and answers temporary conceptual side questions without changing the root lesson topic.
    Returns formatted explanation with reminder that original lesson is paused, or None.
    """
    low = text.lower().strip()
    clean_root = active_root.strip() or "Cybersecurity Foundations"
    pause_note = f"\n\n📌 *Lesson Context*: We paused our lesson on **{clean_root}** to answer this question. When you are ready, reply **'continue'** or **'x.x'** to return to **{clean_root}**."

    # 1. Variable name side-question
    if "variable" in low and ("name" in low or "mean" in low or "what is" in low or "meaning" in low):
        return (
            "### 💡 Concept Focus: Python Variable Names & Identifiers\n\n"
            "In Python, a **variable name** (identifier) is a human-readable label pointing to an object stored in computer memory.\n\n"
            "- **Analogy**: Think of a labeled luggage tag. The tag says `\"age\"`, and it is attached to a suitcase containing the number `7`.\n"
            "- **How It Works**: Writing `age = 7` creates the label `age` and binds it to the integer `7`. When you reference `age` later, Python looks up what object that label is attached to.\n"
            "- **Naming Rules**: Variable names must begin with a letter or underscore (e.g. `user_id`, `_count`), cannot contain spaces, and cannot match reserved Python keywords (like `class` or `def`)."
            + pause_note
        )

    # 2. Text file side-question
    if "text file" in low or ("what is a text file" in low):
        return (
            "### 💡 Concept Focus: Plain Text Files in Linux\n\n"
            "A **plain text file** is a computer file containing a stream of human-readable characters (encoded in standard formats like UTF-8 or ASCII), without proprietary styling or binary machine formatting.\n\n"
            "- **Analogy**: Think of a handwritten index card or note. Anyone who can read the alphabet can read it directly.\n"
            "- **In Linux**: Configuration files (`/etc/resolv.conf`), system logs (`/var/log/syslog`), and shell scripts (`script.sh`) are plain text files. You can view them directly using commands like `cat`, `less`, or edit them with `nano`.\n"
            "- **Contrast**: In contrast to binary executables (which contain raw CPU machine instructions), text files contain readable characters and newline characters (`\\n`)."
            + pause_note
        )

    # 3. Network port side-question
    if "network port" in low or ("port" in low and ("what is" in low or "mean" in low or "explain" in low)):
        return (
            "### 💡 Concept Focus: Network Ports & Layer 4 Transport Endpoints\n\n"
            "A **network port** is a 16-bit numerical identifier (ranging from 0 to 65535) used by transport protocols (TCP and UDP) to route network traffic to a specific software service on a host.\n\n"
            "- **Analogy**: If an IP address is the physical street address of an apartment building, the **port number** is the specific apartment room number (e.g., Room 80 for the web server, Room 22 for SSH).\n"
            "- **Standard Ports**: Ports 0–1023 are well-known system ports (HTTP is 80, HTTPS is 443, DNS is 53, SSH is 22).\n"
            "- **Defensive Importance**: Firewalls restrict access by filtering port numbers, and security scanners (like Nmap) probe ports to identify exposed network services."
            + pause_note
        )

    # 4. Phishing side-question
    if "phishing" in low and ("what is" in low or "mean" in low or "explain" in low):
        return (
            "### 💡 Concept Focus: Phishing & Social Engineering\n\n"
            "**Phishing** is a social engineering attack where an attacker impersonates a trusted entity (such as a bank, administrator, or cloud service) to trick victims into revealing sensitive credentials, installing malware, or authorizing fraudulent transactions.\n\n"
            "- **Analogy**: An impostor wearing a postal uniform knocking on your door and asking for a spare key to your home.\n"
            "- **Attack Vectors**: Deceptive spoofed emails, typosquatted domain names, urgent psychological pretexts (\"Your account will be suspended in 24 hours\"), and credential-harvesting clone sites.\n"
            "- **Defenses**: Phishing-resistant MFA (FIDO2 / WebAuthn hardware keys), email authentication protocols (SPF, DKIM, DMARC), and user awareness training."
            + pause_note
        )

    return None


class TeachingSessionManager:
    """Manages conversational cybersecurity learning state across Web, Telegram, and Studio interfaces."""

    def __init__(self, db_path: str, clock: Callable[[], float] = time.time):
        self.db_path = db_path
        self.clock = clock
        self.troubleshooting = TroubleshootingStateMachine()
        self.adaptive_engine = AdaptiveTeachingEngine(db_path=db_path)
        self.initialize()

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self.db_path, timeout=10.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn

    def initialize(self):
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS teaching_sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    surface TEXT NOT NULL CHECK(surface IN ('web', 'telegram', 'kali_studio')),
                    tool_id TEXT NOT NULL DEFAULT 'strings',
                    level TEXT NOT NULL DEFAULT 'beginner' CHECK(level IN ('beginner', 'intermediate', 'advanced')),
                    root_topic TEXT NOT NULL DEFAULT '',
                    current_question TEXT NOT NULL DEFAULT '',
                    active_question_id TEXT DEFAULT NULL,
                    side_topic TEXT DEFAULT NULL,
                    last_simplification TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS teaching_turn_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES teaching_sessions(session_id),
                    role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                    content TEXT NOT NULL,
                    intent TEXT,
                    is_simplified INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS teaching_mistakes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES teaching_sessions(session_id),
                    tool_id TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    question TEXT NOT NULL,
                    learner_answer TEXT NOT NULL,
                    correct_answer TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    reviewed INTEGER NOT NULL DEFAULT 0,
                    recorded_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_user 
                    ON teaching_sessions (user_id, surface);
            """)
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(teaching_sessions)").fetchall()]
            if "active_question_id" not in cols:
                conn.execute("ALTER TABLE teaching_sessions ADD COLUMN active_question_id TEXT DEFAULT NULL")
            if "side_topic" not in cols:
                conn.execute("ALTER TABLE teaching_sessions ADD COLUMN side_topic TEXT DEFAULT NULL")
            if "sub_concept" not in cols:
                conn.execute("ALTER TABLE teaching_sessions ADD COLUMN sub_concept TEXT DEFAULT NULL")
            if "progression_stage" not in cols:
                conn.execute("ALTER TABLE teaching_sessions ADD COLUMN progression_stage TEXT NOT NULL DEFAULT 'introduce'")
            conn.commit()

    def get_or_create_session(
        self,
        user_id: int,
        surface: str = "web",
        initial_tool: str = "strings",
        level: str = "beginner",
    ) -> dict[str, Any]:
        """Retrieve existing active session or create a new one."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM teaching_sessions WHERE user_id = ? AND surface = ? ORDER BY updated_at DESC LIMIT 1",
                (user_id, surface),
            ).fetchone()

            if row:
                return dict(row)

            session_id = str(uuid4())
            now = self.clock()
            conn.execute(
                """
                INSERT INTO teaching_sessions (
                    session_id, user_id, surface, tool_id, level,
                    root_topic, current_question, active_question_id, side_topic, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, '', '', NULL, NULL, ?, ?)
                """,
                (session_id, user_id, surface, initial_tool, level, now, now),
            )
            conn.commit()
            return dict(conn.execute("SELECT * FROM teaching_sessions WHERE session_id = ?", (session_id,)).fetchone())

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM teaching_sessions WHERE session_id = ?", (session_id,)).fetchone()
            return dict(row) if row else None

    def set_level(self, session_id: str, level: str):
        if level not in ("beginner", "intermediate", "advanced"):
            raise ValueError(f"Invalid level: {level}")
        with self._connect() as conn:
            conn.execute(
                "UPDATE teaching_sessions SET level = ?, updated_at = ? WHERE session_id = ?",
                (level, self.clock(), session_id),
            )
            conn.commit()

    def set_tool(self, session_id: str, tool_id: str):
        with self._connect() as conn:
            conn.execute(
                "UPDATE teaching_sessions SET tool_id = ?, updated_at = ? WHERE session_id = ?",
                (tool_id, self.clock(), session_id),
            )
            conn.commit()

    def start_quiz(
        self, session_id: str, tool_id: str | None = None, level: str | None = None
    ) -> dict[str, Any]:
        """Initiate an interactive multiple-choice quiz question from curriculum or domain question bank."""
        session = self.get_session(session_id)
        if not session:
            raise KeyError(f"Session not found: {session_id}")

        tool = tool_id or session.get("tool_id") or "strings"
        lvl = level or session.get("level") or "beginner"
        if lvl not in ("beginner", "intermediate"):
            lvl = "beginner"

        # Check domain-specific question bank
        canon_tool = TOPIC_ALIASES.get(tool.lower(), tool.lower())
        if canon_tool in DOMAIN_QUESTIONS and DOMAIN_QUESTIONS[canon_tool]:
            q_list = DOMAIN_QUESTIONS[canon_tool]
            first_q = q_list[0]
            now = self.clock()
            with self._connect() as conn:
                conn.execute(
                    "UPDATE teaching_sessions SET tool_id = ?, active_question_id = ?, updated_at = ? WHERE session_id = ?",
                    (canon_tool, first_q["id"], now, session_id),
                )
                conn.commit()
            return {
                "session_id": session_id,
                "tool_id": canon_tool,
                "level": lvl,
                "question_id": first_q["id"],
                "prompt": first_q["prompt"],
                "choices": first_q["choices"],
                "study_point": {"id": first_q["id"], "title": first_q.get("study_point", canon_tool)},
            }

        from .lesson_quiz import quiz_for
        quiz = quiz_for(tool, lvl)
        if not quiz or not quiz.get("questions"):
            quiz = quiz_for("strings", "beginner")
            tool = "strings"

        first_q = quiz["questions"][0]
        now = self.clock()
        with self._connect() as conn:
            conn.execute(
                "UPDATE teaching_sessions SET tool_id = ?, active_question_id = ?, updated_at = ? WHERE session_id = ?",
                (tool, first_q["id"], now, session_id),
            )
            conn.commit()

        return {
            "session_id": session_id,
            "tool_id": tool,
            "level": lvl,
            "question_id": first_q["id"],
            "prompt": first_q["prompt"],
            "choices": first_q["choices"],
            "study_point": first_q.get("study_point", {}),
        }

    def submit_quiz_answer(
        self, session_id: str, question_id: str, choice: str
    ) -> dict[str, Any]:
        """Validates quiz answer, gives formative feedback, and records mistakes for drills."""
        session = self.get_session(session_id)
        if not session:
            raise KeyError(f"Session not found: {session_id}")

        tool = session.get("tool_id") or "strings"
        choice_clean = choice.strip().lower()
        now = self.clock()

        # 1. Check if question belongs to DOMAIN_QUESTIONS
        domain_match = None
        for dom_key, q_list in DOMAIN_QUESTIONS.items():
            for dq in q_list:
                if dq["id"] == question_id:
                    domain_match = (dom_key, dq)
                    break
            if domain_match:
                break

        if domain_match:
            dom_key, dq = domain_match
            is_correct = choice_clean == dq["correct"]
            explanation = dq["explanation"]
            if not is_correct:
                self.record_mistake(
                    session_id=session_id,
                    tool_id=dom_key,
                    topic=dq.get("study_point", dom_key),
                    question=dq["prompt"],
                    learner_answer=choice_clean,
                    correct_answer=dq["correct"],
                    explanation=explanation,
                )

            with self._connect() as conn:
                conn.execute(
                    "UPDATE teaching_sessions SET active_question_id = NULL, updated_at = ? WHERE session_id = ?",
                    (now, session_id),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'quiz_answer', 0, ?)",
                    (session_id, f"Answer: {choice_clean}", now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'quiz_feedback', 0, ?)",
                    (session_id, f"{'Correct!' if is_correct else 'Incorrect.'} {explanation}", now),
                )
                conn.commit()

            return {
                "tool_id": dom_key,
                "question_id": question_id,
                "outcome": "correct" if is_correct else "incorrect",
                "correct": is_correct,
                "correct_choice": dq["correct"],
                "explanation": explanation,
                "study_point": {"id": question_id, "title": dq.get("study_point", dom_key)},
            }

        # 2. Check lesson_quiz
        from .lesson_quiz import check_answer, tool_ids
        result = check_answer(tool, question_id, choice_clean)
        if result.get("outcome") == "unknown":
            for tid in tool_ids():
                res = check_answer(tid, question_id, choice_clean)
                if res.get("outcome") != "unknown":
                    result = res
                    tool = tid
                    break

        is_correct = result.get("outcome") == "correct"
        explanation = result.get("explanation", "")

        if not is_correct and result.get("outcome") == "incorrect":
            from .lesson_quiz import _find
            q_data = _find(tool, question_id)
            prompt = q_data["prompt"] if q_data else f"Question {question_id}"
            self.record_mistake(
                session_id=session_id,
                tool_id=tool,
                topic=result.get("study_point", {}).get("title", tool),
                question=prompt,
                learner_answer=choice_clean,
                correct_answer=result.get("correct_choice", "a"),
                explanation=explanation,
            )

        with self._connect() as conn:
            conn.execute(
                "UPDATE teaching_sessions SET active_question_id = NULL, updated_at = ? WHERE session_id = ?",
                (now, session_id),
            )
            conn.execute(
                "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'quiz_answer', 0, ?)",
                (session_id, f"Answer: {choice_clean}", now),
            )
            conn.execute(
                "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'quiz_feedback', 0, ?)",
                (session_id, f"{'Correct!' if is_correct else 'Incorrect.'} {explanation}", now),
            )
            conn.commit()

        return result

    def ask(self, session_id: str, question: str) -> TeachingTurn:
        """Process learner question, resolve follow-ups/simplifications/quizzes, and record turn history."""
        session = self.get_session(session_id)
        if not session:
            raise KeyError(f"Session not found: {session_id}")

        text = question.strip()
        now = self.clock()

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT content FROM teaching_turn_history WHERE session_id = ? AND role = 'user' ORDER BY id ASC",
                (session_id,),
            ).fetchall()
            user_history = [r["content"] for r in rows]

        # 1. Check if user is responding to an active quiz question ('a', 'b', or 'c')
        active_qid = session.get("active_question_id")
        if active_qid and text.lower() in ("a", "b", "c"):
            res = self.submit_quiz_answer(session_id, active_qid, text.lower())
            is_right = res.get("outcome") == "correct"
            feedback = (
                f"### Practice Quiz Feedback: {'✅ Correct!' if is_right else '❌ Incorrect'}\n\n"
                f"{res.get('explanation', '')}\n\n"
                f"**Study Point**: {res.get('study_point', {}).get('title', 'Curriculum Practice')}\n"
            )
            if not is_right:
                feedback += f"\n*Correct choice was ({res.get('correct_choice', '')}). This concept has been logged to your review drills.*"

            follow_ups = ["Reply 'practice' for another question", "Reply 'continue' to return to lesson", "Reply 'x.x' for simplification"]
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="quiz_feedback",
                root_topic=session.get("root_topic") or session["tool_id"],
                is_follow_up=True,
                is_simplified=False,
                explanation=feedback,
                follow_up_questions=follow_ups,
            )

        # 2. Check if user requests review drills
        if text.casefold() in ("review", "drills", "review drills", "review mistakes", "practice mistakes", "my mistakes") or (("review" in text.lower() or "practice" in text.lower()) and "drill" in text.lower()) or (("review" in text.lower() or "practice" in text.lower()) and "mistake" in text.lower()):
            drills = self.get_review_drills(session_id)
            if not drills:
                drill_text = (
                    "### 📋 Targeted Review Drills\n\n"
                    "Zero pending review drills! All previously reviewed concepts are currently up to date.\n\n"
                    f"- Reply **'practice'** or **'quiz'** to test yourself on **{session.get('root_topic') or session['tool_id']}**.\n"
                    "- Reply **'continue'** to resume your lesson."
                )
            else:
                drill_text = f"### 📋 Targeted Review Drills ({len(drills)} pending)\n\n"
                for i, d in enumerate(drills, start=1):
                    drill_text += (
                        f"**Drill {i}: {d['topic']}**\n"
                        f"- **Question**: {d['question']}\n"
                        f"- **Your Previous Answer**: `{d['learner_answer']}` (Incorrect)\n"
                        f"- **Correct Answer**: `{d['correct_answer']}`\n"
                        f"- **Concept Focus**: {d['explanation']}\n\n"
                    )
                drill_text += "*Review these core concepts, then reply 'practice' to test your progress!*"
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="review_drills",
                root_topic=session.get("root_topic") or session["tool_id"],
                is_follow_up=False,
                is_simplified=False,
                explanation=drill_text,
                follow_up_questions=["Reply 'practice' to re-test", "Reply 'continue' to resume lesson"],
            )

        # 3. Check if user requests lesson resumption
        if text.casefold() in ("continue", "resume", "back to lesson", "return to lesson", "back to original topic", "back"):
            current_root = session.get("root_topic") or session.get("tool_id") or "Cybersecurity"
            extra_alias = " (Linux permissions)" if ("linux" in current_root.lower() and "permission" in current_root.lower()) else ""
            resumption_text = (
                f"### 📖 Resuming Lesson: {current_root}\n\n"
                f"Welcome back to our core lesson on **{current_root}**{extra_alias}.\n\n"
                f"Ready to proceed? Here is how you can continue:\n"
                f"- Reply **'practice'** or **'quiz'** to test your knowledge with a targeted question.\n"
                f"- Reply **'teach code'** to explore line-by-line defensive code breakdown.\n"
                f"- Reply **'x.x'** to view a 3-layer progressive simplification with everyday analogies."
            )
            with self._connect() as conn:
                conn.execute(
                    "UPDATE teaching_sessions SET side_topic = NULL, updated_at = ? WHERE session_id = ?",
                    (now, session_id),
                )
                conn.commit()
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="lesson_resumption",
                root_topic=current_root,
                is_follow_up=False,
                is_simplified=False,
                explanation=resumption_text,
                follow_up_questions=["Reply 'practice'", "Reply 'teach code'", "Reply 'x.x'"],
            )

        # 4. Check if user requests an interactive practice quiz
        if text.casefold() in ("quiz", "quiz me", "practice", "test me", "take a quiz", "give me a quiz"):
            # Determine topic to quiz: prefer session tool_id or active root_topic
            target_topic = session.get("root_topic") or session.get("tool_id") or "strings"
            quiz_data = self.start_quiz(session_id, tool_id=target_topic)
            prompt_text = (
                f"### 🎯 Interactive Practice Quiz: {quiz_data['tool_id'].upper()} ({quiz_data['level']} level)\n"
                f"**Study Point**: {quiz_data.get('study_point', {}).get('title', 'Core Concept')}\n\n"
                f"{quiz_data['prompt']}\n\n"
                f"- **(a)** {quiz_data['choices']['a']}\n"
                f"- **(b)** {quiz_data['choices']['b']}\n"
                f"- **(c)** {quiz_data['choices']['c']}\n\n"
                f"*Reply with 'a', 'b', or 'c' to check your understanding.*"
            )
            return TeachingTurn(
                session_id=session_id,
                tool_id=quiz_data["tool_id"],
                level=quiz_data["level"],
                intent="quiz_question",
                root_topic=quiz_data["tool_id"],
                is_follow_up=False,
                is_simplified=False,
                explanation=prompt_text,
                follow_up_questions=["Reply 'a'", "Reply 'b'", "Reply 'c'"],
            )

        # 5. Check for line-by-line code teaching request
        if text.lower().startswith("teach code") or "```" in text or ("int main" in text and "{" in text):
            code_body = text
            if "```" in text:
                parts = text.split("```")
                if len(parts) >= 2:
                    code_body = parts[1]
                    if code_body.startswith(("c\n", "cpp\n", "python\n", "asm\n", "bash\n", "sh\n")):
                        code_body = code_body.split("\n", 1)[1]
            breakdown = teach_code_line_by_line(code_body)
            formatted = format_code_teaching(breakdown)

            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'code_teaching', 0, ?)",
                    (session_id, text, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'code_teaching', 0, ?)",
                    (session_id, formatted, now),
                )
                conn.commit()

            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="code_teaching",
                root_topic=session.get("root_topic") or session["tool_id"],
                is_follow_up=False,
                is_simplified=False,
                explanation=formatted,
                follow_up_questions=["How would an attacker exploit this?", "Show the hardened version", "Reply 'x.x' to simplify"],
            )

        # 6. Handle x.x or simplification signal with 3 progressive layers
        from .adaptive_engine import resolve_curriculum
        if text.casefold() in ("x.x", "simplify", "explain simply", "too complex", "simple") and not resolve_curriculum(session.get("root_topic") or topic_root(user_history)):
            current_root = topic_root(user_history) or session.get("root_topic") or session.get("tool_id") or "Cybersecurity"
            # Synchronize adaptive engine learning state so session and adaptive state never split
            self.adaptive_engine.record_confusion(session_id)
            ad_state = self.adaptive_engine.get_or_create_state(session_id)
            ad_state["root_topic"] = current_root
            self.adaptive_engine.save_state(ad_state)

            layers = simplify_progressive(current_root)
            simplified_text = (
                f"### 💡 Simplified Concept (x.x): {layers['title']}\n\n"
                f"#### Layer 1: Everyday Analogy\n{layers['layer1_analogy']}\n\n"
                f"#### Layer 2: Core Defensive Rule\n{layers['layer2_rule']}\n\n"
                f"#### Layer 3: Boundary Limits & Gotchas\n{layers['layer3_boundary']}"
            )

            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'simplification', 1, ?)",
                    (session_id, text, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'simplification', 1, ?)",
                    (session_id, simplified_text, now),
                )
                conn.execute(
                    "UPDATE teaching_sessions SET last_simplification = ?, updated_at = ? WHERE session_id = ?",
                    (simplified_text, now, session_id),
                )
                conn.commit()

            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="simplification",
                root_topic=current_root,
                is_follow_up=True,
                is_simplified=True,
                explanation=simplified_text,
                follow_up_questions=["Ask a specific question about this concept", "Reply 'practice' to test understanding", "Reply 'continue' to resume lesson"],
            )

        # 7. Date Grounding & Contradiction Resolution
        if DateGroundingEngine.is_date_contradiction(text) or DateGroundingEngine.is_date_query(text):
            from .current import host_clock
            clk = host_clock()
            date_reply = DateGroundingEngine.ground_date_response(text, clk)
            curr_root = session.get("root_topic") or session.get("tool_id") or "Cybersecurity"
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'date_grounding', 0, ?)",
                    (session_id, text, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'date_grounding', 0, ?)",
                    (session_id, date_reply, now),
                )
                conn.commit()
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="date_grounding",
                root_topic=curr_root,
                is_follow_up=False,
                is_simplified=False,
                explanation=date_reply,
                follow_up_questions=["Reply 'continue' to resume lesson", "Ask a question about the current timeline"],
            )

        # 8. Real vs Simulated Execution Query
        if (re.search(r'\b(?:did|was|is)\b.*\b(?:actually|really|live|real)\b.*\b(?:run|executed?)\b', text.lower()) or
                re.search(r'\b(?:is this|was that|are these)\b.*\b(?:simulat\w*|real|fake|executed?|live)\b', text.lower()) or
                text.lower().strip() in ('did you run that', 'did you execute this', 'did this tool actually run', 'is this real or simulated execution')):
            exec_reply = (
                "### 🛡️ Execution Transparency: Simulation Only\n\n"
                "**No tools or commands were executed on your machine or any Kali VM.**\n\n"
                "- **Operational Mode**: MyCyberAI operates in an offline, educational simulation mode.\n"
                "- **Simulated Outputs**: All outputs, command results, and terminal listings are **SIMULATED OUTPUT** "
                "modeled on verified benign fixtures for study purposes.\n"
                "- **Safety Boundary**: Live execution remains strictly blocked behind authorization and isolation gates."
            )
            curr_root = session.get("root_topic") or session.get("tool_id") or "Cybersecurity"
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'execution_status', 0, ?)",
                    (session_id, text, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'execution_status', 0, ?)",
                    (session_id, exec_reply, now),
                )
                conn.commit()
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="execution_status",
                root_topic=curr_root,
                is_follow_up=False,
                is_simplified=False,
                explanation=exec_reply,
                follow_up_questions=["Reply 'continue' to resume lesson", "Reply 'show example' for a simulated demonstration"],
            )

        # 9. Unverified Incident or CVE Claim
        claim_status = ClaimVerificationEngine.handle_claim(text)
        if claim_status.get("status") == "UNVERIFIED_UNCERTAIN":
            curr_root = session.get("root_topic") or session.get("tool_id") or "Cybersecurity"
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'unverified_claim', 0, ?)",
                    (session_id, text, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'unverified_claim', 0, ?)",
                    (session_id, claim_status["text"], now),
                )
                conn.commit()
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="unverified_claim",
                root_topic=curr_root,
                is_follow_up=False,
                is_simplified=False,
                explanation=claim_status["text"],
                follow_up_questions=["Reply 'continue' to resume lesson", "Ask about a verified foundational vulnerability"],
            )

        # 10. Platform Command Validation (prevent desktop Linux commands on Android)
        active_root = (session.get("root_topic") or "").strip()
        target_platform = detect_platform(text, context=active_root)
        if target_platform == Platform.ANDROID:
            cmd_validation = validate_platform_command(text, target_platform)
            if not cmd_validation["valid"]:
                plat_reply = (
                    f"### 📱 Platform Command Mismatch\n\n"
                    f"{cmd_validation['reason']}\n\n"
                    f"- **Safe Alternative**: {cmd_validation['safe_alternative']}\n"
                    f"- **Pedagogical Note**: Android's Linux kernel hosts the Android Runtime (ART) and Bionic libc, "
                    f"not a standard GNU userspace with systemd or apt."
                )
                with self._connect() as conn:
                    conn.execute(
                        "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'platform_mismatch', 0, ?)",
                        (session_id, text, now),
                    )
                    conn.execute(
                        "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'platform_mismatch', 0, ?)",
                        (session_id, plat_reply, now),
                    )
                    conn.commit()
                return TeachingTurn(
                    session_id=session_id,
                    tool_id=session["tool_id"],
                    level=session["level"],
                    intent="platform_mismatch",
                    root_topic=active_root or "Android Security",
                    is_follow_up=False,
                    is_simplified=False,
                    explanation=plat_reply,
                    follow_up_questions=["Ask for an Android-compatible command", "Reply 'continue' to resume lesson"],
                )

        # 11. Adaptive Teaching Engine (Continuity, Sub-Concepts, Dynamic Levels, Progression, Troubleshooting)
        adaptive_turn = self.adaptive_engine.process_turn(
            session_id=session_id,
            message=text,
            current_topic=active_root,
            conversation_mode="teacher",
            current_level=session["level"],
        )
        if adaptive_turn.get("handled"):
            new_lvl = adaptive_turn.get("new_level", session["level"])
            calc_history = user_history + [text]
            computed_root = topic_root(calc_history)
            is_explicit_change = bool(new_topic(text) or lesson_request(text) or tools_in(text))
            classification = classify(text)
            intent = classification.get("intent", "conceptual")
            followup = is_followup(text) if session.get("current_question") else False
            is_side_q = bool(active_root and not is_explicit_change and not followup and intent in ("conceptual", "unknown", "troubleshooting"))
            new_root = active_root if is_side_q else (computed_root or text)
            sub_c = adaptive_turn.get("sub_concept")
            stage = adaptive_turn.get("stage", "adaptive_lesson")
            simplified = self.adaptive_engine.is_confusion(text)
            if simplified: stage = "simplification"
            if stage == "side_question":
                adaptive_turn["response"] += "\n\n**Lesson Context**: " + new_root

            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, ?, 0, ?)",
                    (session_id, text, stage, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, ?, 0, ?)",
                    (session_id, adaptive_turn["response"], stage, now),
                )
                conn.execute(
                    """
                    UPDATE teaching_sessions
                    SET level = ?, root_topic = ?, sub_concept = ?, progression_stage = ?, side_topic = ?, updated_at = ?
                    WHERE session_id = ?
                    """,
                    (new_lvl, new_root, sub_c, stage, text if stage == "side_question" else None, now, session_id),
                )
                conn.commit()

            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=new_lvl,
                intent=stage,
                root_topic=new_root,
                is_follow_up=bool(sub_c),
                is_simplified=simplified,
                explanation=adaptive_turn["response"],
                follow_up_questions=adaptive_turn.get("follow_ups", ["Reply 'continue' to resume lesson"]),
            )

        # Legacy fallback troubleshooting state machine
        ts_session = self.troubleshooting.get_or_create(session_id, original_topic=active_root)
        ts_res = self.troubleshooting.process_turn(
            session_id, text, platform=target_platform
        )
        if ts_res.get("handled"):
            res_topic = ts_res.get("resume_topic") or active_root or session.get("tool_id") or "Cybersecurity"
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'troubleshooting', 0, ?)",
                    (session_id, text, now),
                )
                conn.execute(
                    "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'troubleshooting', 0, ?)",
                    (session_id, ts_res["response"], now),
                )
                if ts_res.get("stage") == "resolved":
                    conn.execute(
                        "UPDATE teaching_sessions SET side_topic = NULL, updated_at = ? WHERE session_id = ?",
                        (now, session_id),
                    )
                conn.commit()
            return TeachingTurn(
                session_id=session_id,
                tool_id=session["tool_id"],
                level=session["level"],
                intent="troubleshooting",
                root_topic=res_topic,
                is_follow_up=True,
                is_simplified=False,
                explanation=ts_res["response"],
                follow_up_questions=["Report what output you received", "Reply 'it worked' if resolved", "Reply 'continue' to resume lesson"],
            )

        # 12. Show Me / Live Lab Mode Architecture Demonstration
        low_txt = text.lower()
        if any(w in low_txt for w in ("show me", "demonstrate", "live lab", "lab demo")):
            matched_tool = None
            for tid in ("ghidra", "capa", "yara_x", "volatility3", "strings", "nmap"):
                if tid in low_txt or (tid == "yara_x" and "yara" in low_txt) or (tid == "volatility3" and "volatility" in low_txt):
                    matched_tool = tid
                    break
            if matched_tool:
                demo = get_lab_demonstration(matched_tool)
                if demo:
                    demo_reply = (
                        f"### 🔬 Show Me / Live Lab Mode: {demo.tool_name}\n\n"
                        f"- **Category**: {demo.category}\n"
                        f"- **Supported Platforms**: {', '.join(p.value for p in demo.supported_platforms)}\n"
                        f"- **Prerequisites**: {demo.prerequisites}\n\n"
                        f"#### Step 1 — Safe Example Command\n"
                        f"```bash\n{demo.command}\n```\n\n"
                        f"#### Step 2 — Expected Result (Simulated)\n"
                        f"```text\n[SIMULATED OUTPUT - not executed]\n{demo.simulated_output}\n```\n\n"
                        f"#### Step 3 — Line-by-Line Output Breakdown\n"
                        + "\n".join(f"- `{b['line']}`: {b['meaning']}" for b in demo.output_breakdown)
                        + f"\n\n#### Step 4 — Defensive Takeaway\n{demo.defensive_takeaway}\n\n"
                        f"*Try interpreting the output or ask a question about this tool.*"
                    )
                    with self._connect() as conn:
                        conn.execute(
                            "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, 'demonstration', 0, ?)",
                            (session_id, text, now),
                        )
                        conn.execute(
                            "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, 'demonstration', 0, ?)",
                            (session_id, demo_reply, now),
                        )
                        conn.commit()
                    return TeachingTurn(
                        session_id=session_id,
                        tool_id=matched_tool,
                        level=session["level"],
                        intent="demonstration",
                        root_topic=demo.tool_name,
                        is_follow_up=False,
                        is_simplified=False,
                        explanation=demo_reply,
                        follow_up_questions=["What would an attacker look for in this output?", "Show another tool demonstration", "Reply 'continue' to resume lesson"],
                    )

        # 13. General Question / Follow-up / Lesson Request / Side Question
        user_history.append(text)
        new_root = topic_root(user_history)
        classification = classify(text)
        intent = classification.get("intent", "conceptual")
        prev_q = session.get("current_question", "")
        followup = is_followup(text) if prev_q else False

        active_root = (session.get("root_topic") or "").strip()
        is_explicit_change = bool(new_topic(text) or lesson_request(text) or tools_in(text))
        is_side_question = bool(active_root and not is_explicit_change and not followup and intent in ("conceptual", "unknown", "troubleshooting"))
        preserved_root = active_root if is_side_question else (new_root or text)

        level = session["level"]
        title = f"{session['tool_id'].upper()}: {text}"
        side_answer = get_side_question_answer(text, active_root=active_root)
        if side_answer:
            explanation = side_answer
        else:
            from .adaptive_engine import resolve_curriculum
            matched_curr = resolve_curriculum(text)
            if matched_curr and not is_side_question:
                explanation = (
                    f"### 🎓 Core Lesson: {matched_curr.title}\n\n"
                    f"#### 1. Everyday Analogy\n{matched_curr.analogy}\n\n"
                    f"#### 2. Concept Explanation\n{matched_curr.beginner_explanation}\n\n"
                    f"#### 3. Minimal Example\n{matched_curr.default_example}\n\n"
                    f"#### 4. {matched_curr.comprehension_question}\n"
                    f"*Reply with your answer to check your understanding!*"
                )
            elif level == "beginner":
                explanation = (
                    f"### Core Defensive Concept: {title}\n"
                    f"- **Principle**: Computer security centers on verifying trust and limiting authority.\n"
                    f"- **Observation**: In {session['tool_id']}, every option shapes how defensive boundaries are examined.\n"
                    f"- **Safety Rule**: Run inspection tools only on authorized targets and sandboxes."
                )
            elif level == "intermediate":
                explanation = (
                    f"### Intermediate Analysis: {title}\n"
                    f"- **Parts of the example**: Inspect flags and input parameters.\n"
                    f"- **Reading the output**: Focus on exit codes, data streams, and returned structures.\n"
                    f"- **Common mistake**: Assuming tool output is always complete without checking error streams."
                )
            else:  # advanced
                explanation = (
                    f"### Advanced Internals: {title}\n"
                    f"- **Internals**: System call interfaces and memory layouts.\n"
                    f"- **Options beyond the example**: Boundary constraints and fine-grained filtering.\n"
                    f"- **Limits & Defender View**: Understand detection vectors and kernel auditing."
                )

            if is_side_question:
                explanation += (
                    f"\n\n📌 *Lesson Context*: We paused our lesson on **{active_root}** to answer this question. "
                    f"When you are ready, reply **'continue'** or **'resume'** to return to **{active_root}**."
                )

        follow_ups = [
            f"How does {session['tool_id']} behave on embedded architectures?",
            "What security logs or artifacts are created?",
            "Reply 'practice' to test your understanding",
            "Reply 'x.x' if you would like a simpler explanation.",
        ]

        with self._connect() as conn:
            conn.execute(
                "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'user', ?, ?, 0, ?)",
                (session_id, text, intent, now),
            )
            conn.execute(
                "INSERT INTO teaching_turn_history (session_id, role, content, intent, is_simplified, created_at) VALUES (?, 'assistant', ?, ?, 0, ?)",
                (session_id, explanation, intent, now),
            )
            conn.execute(
                """
                UPDATE teaching_sessions
                SET current_question = ?, root_topic = ?, side_topic = ?, updated_at = ?
                WHERE session_id = ?
                """,
                (text, preserved_root, text if is_side_question else None, now, session_id),
            )
            conn.commit()

        return TeachingTurn(
            session_id=session_id,
            tool_id=session["tool_id"],
            level=level,
            intent=intent,
            root_topic=preserved_root,
            is_follow_up=followup,
            is_simplified=False,
            explanation=explanation,
            follow_up_questions=follow_ups,
        )

    def record_mistake(
        self,
        session_id: str,
        tool_id: str,
        topic: str,
        question: str,
        learner_answer: str,
        correct_answer: str,
        explanation: str,
    ) -> int:
        """Record an incorrect answer in the learner mistake ledger for review drills."""
        now = self.clock()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO teaching_mistakes (
                    session_id, tool_id, topic, question, learner_answer,
                    correct_answer, explanation, reviewed, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    session_id,
                    tool_id,
                    topic,
                    question,
                    learner_answer,
                    correct_answer,
                    explanation,
                    now,
                ),
            )
            conn.commit()
            return cursor.lastrowid

    def get_review_drills(self, session_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """Fetch pending review drill questions based on past mistakes."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM teaching_mistakes
                WHERE session_id = ? AND reviewed = 0
                ORDER BY recorded_at ASC
                LIMIT ?
                """,
                (session_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_drill_reviewed(self, mistake_id: int):
        with self._connect() as conn:
            conn.execute("UPDATE teaching_mistakes SET reviewed = 1 WHERE id = ?", (mistake_id,))
            conn.commit()

    def generate_study_summary(self, session_id: str) -> dict[str, Any]:
        """Produce comprehensive study progress and metrics."""
        session = self.get_session(session_id)
        if not session:
            raise KeyError(f"Session not found: {session_id}")

        with self._connect() as conn:
            turn_count = conn.execute(
                "SELECT count(*) FROM teaching_turn_history WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]

            mistakes_pending = conn.execute(
                "SELECT count(*) FROM teaching_mistakes WHERE session_id = ? AND reviewed = 0",
                (session_id,),
            ).fetchone()[0]

            mistakes_total = conn.execute(
                "SELECT count(*) FROM teaching_mistakes WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]

        return {
            "session_id": session_id,
            "tool_id": session["tool_id"],
            "level": session["level"],
            "root_topic": session["root_topic"],
            "total_turns": turn_count,
            "mistakes_total": mistakes_total,
            "drills_pending": mistakes_pending,
            "summary_text": (
                f"Study session for {session['tool_id']} ({session['level']} level). "
                f"{turn_count} conversational turns completed. "
                f"{mistakes_pending} review drill(s) pending."
            ),
        }
