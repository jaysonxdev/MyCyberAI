"""Security Tool Knowledge Base & Explorer for MyCyberAI.
Provides structured, safe, verified profiles for defensive cybersecurity tools.
All example outputs are strictly labeled as SIMULATED OUTPUT - not executed.
"""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ToolOption:
    flag: str
    description: str
    usage: str
    safety_notes: str


@dataclass(frozen=True)
class ToolProfile:
    tool_id: str
    name: str
    category: str
    purpose: str
    operating_systems: List[str]
    prerequisites: List[str]
    safe_command_syntax: str
    options: List[ToolOption]
    simulated_output: str
    troubleshooting: List[Dict[str, str]]
    defensive_applications: List[str]
    documentation_references: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "name": self.name,
            "category": self.category,
            "purpose": self.purpose,
            "operating_systems": self.operating_systems,
            "prerequisites": self.prerequisites,
            "safe_command_syntax": self.safe_command_syntax,
            "options": [
                {
                    "flag": o.flag,
                    "description": o.description,
                    "usage": o.usage,
                    "safety_notes": o.safety_notes,
                }
                for o in self.options
            ],
            "simulated_output": self.simulated_output,
            "troubleshooting": self.troubleshooting,
            "defensive_applications": self.defensive_applications,
            "documentation_references": self.documentation_references,
        }


# Enriched Tool Catalog with all 7 supported tools
TOOL_PROFILES: Dict[str, ToolProfile] = {
    "nmap": ToolProfile(
        tool_id="nmap",
        name="Nmap (Network Mapper)",
        category="Networking",
        purpose="Discover hosts, open ports, and running services in authorized lab environments for network auditing and security assessment.",
        operating_systems=["Linux", "Windows", "macOS"],
        prerequisites=[
            "Administrative / root privileges required for raw packet operations (SYN scan -sS, OS detection -O)",
            "WinPcap or Npcap required on Windows",
            "Target host authorization: scan only loopback (127.0.0.1) or explicitly authorized lab ranges",
        ],
        safe_command_syntax="nmap -sV -p 80,443,8000 127.0.0.1",
        options=[
            ToolOption("-sT", "TCP Connect scan", "nmap -sT 127.0.0.1", "Safe unprivileged scan completing standard 3-way handshake"),
            ToolOption("-sS", "TCP SYN Stealth scan", "sudo nmap -sS 127.0.0.1", "Sends SYN packets without completing handshake; requires root"),
            ToolOption("-sV", "Service version detection", "nmap -sV -p 80 127.0.0.1", "Probes open ports to determine service name and version number"),
            ToolOption("-p", "Port specification", "nmap -p 22,80,443 127.0.0.1", "Limits scan to specific ports to minimize network traffic"),
            ToolOption("-Pn", "Treat all hosts as online", "nmap -Pn 127.0.0.1", "Skips host discovery (ICMP ping); useful if ICMP is blocked by firewall"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-13 15:45 UTC\n"
            "Nmap scan report for localhost (127.0.0.1)\n"
            "Host is up (0.00012s latency).\n"
            "PORT     STATE SERVICE VERSION\n"
            "8000/tcp open  http    uvicorn (FastAPI application)\n"
            "Nmap done: 1 IP address (1 host up) scanned in 0.15 seconds\n"
        ),
        troubleshooting=[
            {
                "error": "You requested a scan type which requires root privileges.",
                "cause": "SYN scan (-sS) or OS detection (-O) requires raw socket privileges.",
                "solution": "Use unprivileged TCP Connect scan 'nmap -sT <target>' or execute with 'sudo nmap <args>'.",
            },
            {
                "error": "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn",
                "cause": "Target firewall, packet filtering, or host policy is dropping ICMP echo/discovery probes (or target is offline).",
                "solution": "Add '-Pn' to bypass discovery and probe ports directly, or configure discovery probe flags (-PE, -PS, -PA).",
            },
        ],
        defensive_applications=[
            "Network Asset Discovery: Inventory active IP addresses and identify rogue or forgotten devices on internal subnets.",
            "Port Hygiene Audits: Verify that only necessary service ports (e.g. 443, 22) are exposed to internal or external boundaries.",
            "Vulnerability Management: Correlate discovered software versions against known CVE advisories to guide patching priorities.",
        ],
        documentation_references=[
            "https://nmap.org/book/man.html",
            "https://nmap.org/bcast-scan.html",
        ],
    ),
    "wireshark": ToolProfile(
        tool_id="wireshark",
        name="Wireshark / TShark",
        category="Networking",
        purpose="Capture, inspect, and analyze network protocol packets in offline PCAP files or authorized capture interfaces.",
        operating_systems=["Linux", "Windows", "macOS"],
        prerequisites=[
            "Npcap library on Windows; dumpcap group permissions on Linux (sudo usermod -aG wireshark $USER)",
            "Offline PCAP analysis requires no special privileges",
        ],
        safe_command_syntax="tshark -r lab.pcap -Y 'http.request or dns' -c 20",
        options=[
            ToolOption("-r", "Read file", "tshark -r capture.pcap", "Reads packets from an offline capture file without live network sniffing"),
            ToolOption("-c", "Packet count limit", "tshark -r capture.pcap -c 10", "Stops processing after N packets to avoid memory exhaustion"),
            ToolOption("-Y", "Display filter", "tshark -r capture.pcap -Y 'http.request or dns'", "Applies Wireshark display filter syntax to isolate matching flows"),
            ToolOption("-T", "Output format", "tshark -r capture.pcap -T fields -e ip.src -e ip.dst", "Selects text, JSON, or tabular field export format"),
            ToolOption("-z", "Statistics", "tshark -r capture.pcap -z io,phs", "Generates summary protocol hierarchy statistics"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "1   0.000100    192.168.1.50 -> 1.1.1.1       DNS 74 Standard query 0x1234 A api.example.internal\n"
            "2   0.001500    1.1.1.1 -> 192.168.1.50       DNS 90 Standard query response 0x1234 A 192.168.1.100\n"
            "3   0.004200    192.168.1.50 -> 192.168.1.100 HTTP 156 GET /api/health HTTP/1.1\n"
            "4   0.012300    192.168.1.50 -> 192.168.1.100 HTTP 210 GET /api/research/query?q=CVE-2024-4577 HTTP/1.1\n"
        ),
        troubleshooting=[
            {
                "error": "Couldn't run /usr/bin/dumpcap in child process: Permission denied",
                "cause": "Standard user account is not a member of the 'wireshark' group on Linux.",
                "solution": "Add user: 'sudo usermod -aG wireshark $USER', log out and back in, or analyze offline PCAPs with '-r'.",
            },
            {
                "error": "The capture file appears to be damaged or corrupt",
                "cause": "PCAP file truncation during capture or incompatible file header.",
                "solution": "Verify file integrity with 'capinfos <filename>' or reconstruct headers with 'pcapfix'.",
            },
        ],
        defensive_applications=[
            "Incident Response: Analyze packet captures during security investigations to trace lateral movement and data exfiltration.",
            "Protocol Verification: Ensure TLS encryption is enforced and sensitive credentials are not transmitted in plaintext.",
            "Network Troubleshooting: Detect packet loss, retransmissions, DNS lookup failures, and TCP window exhaustion.",
        ],
        documentation_references=[
            "https://www.wireshark.org/docs/",
            "https://www.wireshark.org/docs/man-pages/tshark.html",
        ],
    ),
    "ghidra": ToolProfile(
        tool_id="ghidra",
        name="Ghidra Software Reverse Engineering",
        category="Reverse engineering",
        purpose="Disassemble, decompile, and analyze executable binaries in offline lab environments to understand internal logic and vulnerabilities.",
        operating_systems=["Linux", "Windows", "macOS"],
        prerequisites=[
            "Java Development Kit (JDK 17 or JDK 21 64-bit) installed and JAVA_HOME configured",
            "Strictly analyze offline untrusted binaries inside isolated sandboxes or dedicated lab VMs",
        ],
        safe_command_syntax="support/analyzeHeadless /tmp/ghidra_proj MyProj -import sample.bin -readOnly",
        options=[
            ToolOption("analyzeHeadless", "Headless batch analysis", "support/analyzeHeadless /tmp/ghidra_proj MyProj -import sample.bin -readOnly", "Runs automated disassembly and decompiler analysis from CLI without GUI"),
            ToolOption("-postScript", "Execute post-analysis script", "support/analyzeHeadless ... -postScript ExportDecompiled.java", "Runs custom Ghidra Java or Python analysis scripts"),
            ToolOption("-readOnly", "Read-only project mode", "support/analyzeHeadless ... -readOnly", "Prevents modifications to existing Ghidra project files"),
            ToolOption("ghidraRun", "Interactive GUI analysis", "./ghidraRun", "Launches standard graphical user interface for visual reverse engineering"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "INFO  Opening project: /lab/ghidra_proj/MyProj (HeadlessAnalyzer)\n"
            "INFO  Importing: sample.bin (Format: Executable and Linking Format (ELF))\n"
            "INFO  Language: x86:LE:64:default (Processor: x86)\n"
            "INFO  Starting Auto-Analysis for: sample.bin\n"
            "INFO    Decompiler Parameter ID: analyzed 14 functions\n"
            "INFO    Apply Stack Variables: completed\n"
            "INFO  Auto-Analysis complete for: sample.bin\n"
        ),
        troubleshooting=[
            {
                "error": "Java runtime not found or JAVA_HOME is invalid",
                "cause": "Ghidra requires a 64-bit JDK 17+; standard JRE or 32-bit Java will fail.",
                "solution": "Install OpenJDK 17+ and set environment variable: 'set JAVA_HOME=C:\\Program Files\\Eclipse Adoptium\\jdk-17...'",
            },
            {
                "error": "Memory allocation failure (OutOfMemoryError) during large binary analysis",
                "cause": "Default JVM heap memory allocation is insufficient for multi-megabyte binaries.",
                "solution": "Edit 'support/launch.properties' and increase 'VMARG_MAX_MEM=4G' or higher.",
            },
        ],
        defensive_applications=[
            "Malware Triage: Identify command-and-control IP addresses, encrypted strings, and persistence mechanisms in offline samples.",
            "Vulnerability Research: Inspect closed-source libraries for stack buffer overflows, integer underflows, and unsafe API calls.",
            "Firmware Auditing: Reverse engineer extracted IoT bootloaders and kernel drivers to identify hardcoded credentials.",
        ],
        documentation_references=[
            "https://ghidra-sre.org/",
            "https://ghidra.re/ghidra_docs/api/index.html",
        ],
    ),
    "binwalk": ToolProfile(
        tool_id="binwalk",
        name="Binwalk",
        category="Firmware",
        purpose="Search binary images and firmware files for embedded file signatures, compression schemes, and file system headers.",
        operating_systems=["Linux", "macOS", "Windows (limited/WSL)"],
        prerequisites=[
            "Python 3 environment",
            "Extraction utilities (p7zip, tar, gzip, bzip2, sasquatch for SquashFS; unblob is an alternate external tool)",
        ],
        safe_command_syntax="binwalk firmware.bin  # In Binwalk v3, positional filename with options like -e, -M, -E; -B was legacy v2",
        options=[
            ToolOption("-B", "Signature scan (Legacy v2)", "binwalk -B firmware.bin", "Scans file for magic bytes and signatures (legacy v2 CLI option; v3 scans by default with positional filename or options like -e, -E)"),
            ToolOption("-E", "Entropy calculation", "binwalk -E firmware.bin", "Calculates Shannon entropy to identify encrypted or compressed sections"),
            ToolOption("-e", "Extraction", "binwalk -e firmware.bin", "Automatically extracts recognized file systems and archives"),
            ToolOption("-M", "Recursive extraction", "binwalk -Me firmware.bin", "Recursively extracts nested archives; use with caution on untrusted files"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "DECIMAL       HEXADECIMAL     DESCRIPTION\n"
            "--------------------------------------------------------------------------------\n"
            "0             0x0             uImage header, header size: 64 bytes, Linux-4.14.180\n"
            "64            0x40            gzip compressed data, maximum compression, from Unix\n"
            "2097152       0x200000        Squashfs filesystem, little endian, version 4.0, size: 6291456 bytes\n"
        ),
        troubleshooting=[
            {
                "error": "WARNING: Extractor.execute failed to extract SquashFS: sasquatch not found",
                "cause": "SquashFS extraction requires vendor-specific non-standard decompression tools.",
                "solution": "Install sasquatch ('sudo apt install sasquatch') or use modern 'unblob' utility in a Linux VM.",
            },
            {
                "error": "Flat high entropy graph (entropy ~ 0.99 across entire binary)",
                "cause": "The entire firmware payload is encrypted by vendor or obfuscated.",
                "solution": "Search bootloader or hardware memory dumps for decryption keys; static signature extraction cannot read encrypted data.",
            },
        ],
        defensive_applications=[
            "IoT Security Verification: Confirm that production IoT device firmware does not contain hardcoded private keys or passwords.",
            "Software Bill of Materials (SBOM): Extract Linux rootfs to catalog outdated open-source packages (e.g. busybox, openssl).",
            "Supply Chain Integrity: Verify that vendor-provided firmware matches published hashes and contains no unauthorized binaries.",
        ],
        documentation_references=[
            "https://github.com/ReFirmLabs/binwalk",
            "https://github.com/ReFirmLabs/binwalk/wiki",
        ],
    ),
    "volatility": ToolProfile(
        tool_id="volatility",
        name="Volatility 3",
        category="Forensics",
        purpose="Advanced memory forensics framework to extract runtime artifacts, active processes, and network connections from volatile memory dumps.",
        operating_systems=["Linux", "Windows", "macOS"],
        prerequisites=[
            "Python 3.8+ with dependencies (pefile, capstone, yara-python)",
            "Volatile memory acquisition image (.raw, .vmem, .dmp) from lab target",
        ],
        safe_command_syntax="python vol.py -f memory.raw windows.pslist",
        options=[
            ToolOption("windows.pslist", "Active process list", "vol -f mem.raw windows.pslist", "Lists active EPROCESS blocks traversing the active process link list"),
            ToolOption("windows.psscan", "Process scan via pool tags", "vol -f mem.raw windows.psscan", "Finds hidden or unlinked processes by scanning for pool tag signatures"),
            ToolOption("windows.netscan", "Network connection scan", "vol -f mem.raw windows.netscan", "Extracts TCP/UDP endpoints, local/remote IP addresses, and owning PID"),
            ToolOption("windows.malfind", "Code injection detector", "vol -f mem.raw windows.malfind", "Finds memory regions marked PAGE_EXECUTE_READWRITE containing code"),
            ToolOption("linux.bash", "Recover bash history", "vol -f mem.raw linux.bash", "Recovers shell command line history from Linux memory buffers"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "PID     PPID    ImageFileName       Offset(V)           Threads  Handles  CreateTime\n"
            "4       0       System              0xfa80018a0040      96       -        2026-11-13 14:00:00.000000\n"
            "528     4       smss.exe            0xfa80024f2b30      2        31       2026-11-13 14:00:01.000000\n"
            "620     528     csrss.exe           0xfa80026e6060      10       482      2026-11-13 14:00:02.000000\n"
            "1024    620     lsass.exe           0xfa80028a1060      8        512      2026-11-13 14:00:03.000000\n"
        ),
        troubleshooting=[
            {
                "error": "Symbol table not found / A symbol table requirement was not fulfilled",
                "cause": "Volatility 3 requires OS symbol tables (JSON) matching the specific OS kernel version.",
                "solution": "Enable online symbol downloading (when allowed) or place the matching Windows PDB/Linux symbol table in 'volatility3/symbols'.",
            },
            {
                "error": "Cannot identify OS architecture from memory dump",
                "cause": "Memory image is corrupt, hibernated, or acquired using an unsupported tool format.",
                "solution": "Verify file format with 'file <image>' and ensure clean acquisition via winpmem or LiME.",
            },
        ],
        defensive_applications=[
            "Incident Response: Detect in-memory malware, Cobalt Strike beacons, and reflective DLL injection without disk artifacts.",
            "Rootkit Detection: Spot DKOM (Direct Kernel Object Manipulation) by comparing 'pslist' vs 'psscan' discrepancies.",
            "Evidence Preservation: Extract cryptographic keys, plaintext passwords, and active socket connections before system shutdown.",
        ],
        documentation_references=[
            "https://volatility3.readthedocs.io/",
            "https://github.com/volatilityfoundation/volatility3",
        ],
    ),
    "yara": ToolProfile(
        tool_id="yara",
        name="YARA (Pattern Matching Engine)",
        category="Malware analysis",
        purpose="Identify and classify binary files, memory dumps, and scripts by matching user-defined text and binary string patterns.",
        operating_systems=["Linux", "Windows", "macOS"],
        prerequisites=[
            "YARA executable or 'yara-python' library",
            "Valid YARA rule files (.yar) with proper syntax",
        ],
        safe_command_syntax="yara -s -m rules.yar sample.bin",
        options=[
            ToolOption("-s", "Show matched strings", "yara -s rules.yar sample.bin", "Prints the exact byte offset and string identifier that matched"),
            ToolOption("-m", "Print metadata", "yara -m rules.yar sample.bin", "Outputs rule metadata (author, date, reference, description)"),
            ToolOption("-r", "Recursive directory scan", "yara -r rules.yar /lab/samples/", "Recursively scans all files in target folder"),
            ToolOption("-w", "Disable warnings", "yara -w rules.yar sample.bin", "Suppresses compiler warnings about non-fatal rule syntax"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "Detect_Suspicious_PowerShell_Cradle [author=\"SecurityLab\", severity=\"High\"]\n"
            "0x1a4:$ps_cradle: IEX (New-Object Net.WebClient).DownloadString\n"
            "0x240:$bypass: -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden\n"
            "Matched rule 'Detect_Suspicious_PowerShell_Cradle' in /lab/samples/script.ps1 (2 matches)\n"
        ),
        troubleshooting=[
            {
                "error": "syntax error, unexpected $undefined, expecting 'strings' or 'condition'",
                "cause": "YARA rules require strict section ordering: rule name -> [meta] -> [strings] -> condition.",
                "solution": "Check rule syntax: ensure string names start with '$', and the 'condition:' block evaluates to a boolean.",
            },
            {
                "error": "YARA rule warning: string '$a' is too short or too common, may slow down scan",
                "cause": "Short string patterns (e.g. 1-2 bytes) create massive match tables in memory.",
                "solution": "Use longer, more distinctive byte sequences or combine short strings with 'all of them' conditions.",
            },
        ],
        defensive_applications=[
            "SIEM & EDR Detection: Deploy YARA rules on endpoints to detect malicious scripts and dropped binaries in real-time.",
            "Threat Hunting: Scan enterprise file shares to identify presence of targeted APT toolkits or ransomware indicators.",
            "Email Gateway Filtering: Inspect incoming file attachments for exploit document signatures and malicious macros.",
        ],
        documentation_references=[
            "https://yara.readthedocs.io/",
            "https://github.com/VirusTotal/yara",
        ],
    ),
    "strings": ToolProfile(
        tool_id="strings",
        name="GNU strings / Sysinternals Strings",
        category="Static analysis",
        purpose="Extract printable ASCII and Unicode text sequences from binary files without executing them, aiding rapid initial triage.",
        operating_systems=["Linux", "Windows", "macOS"],
        prerequisites=[
            "Available by default on POSIX systems via GNU binutils",
            "Sysinternals 'strings.exe' or PowerShell equivalent on Windows",
        ],
        safe_command_syntax="strings -a -t x sample.bin  # GNU (POSIX) | strings64.exe -accepteula -n 8 sample.exe  # Windows Sysinternals",
        options=[
            ToolOption("-a", "Scan entire file (GNU)", "strings -a sample.bin", "GNU: Scans complete binary image rather than just initialized data sections"),
            ToolOption("-t x", "Print hexadecimal offset (GNU)", "strings -t x sample.bin", "GNU: Prints 8-digit hexadecimal offset of each string in the binary"),
            ToolOption("-t d", "Print decimal offset (GNU)", "strings -t d sample.bin", "GNU: Prints decimal offset of each string in the binary"),
            ToolOption("-n", "Minimum length (GNU/Sysinternals)", "strings -n 8 sample.bin", "Sets minimum contiguous characters (default 4; 8+ reduces noise)"),
            ToolOption("-e l", "Little-endian 16-bit (GNU)", "strings -e l sample.bin", "GNU: Scans 16-bit little-endian Unicode strings (Windows UTF-16LE)"),
            ToolOption("-accepteula", "EULA acceptance (Sysinternals)", "strings64.exe -accepteula sample.exe", "Sysinternals: Suppresses GUI license prompt on Windows"),
        ],
        simulated_output=(
            "======================================================================\n"
            "# SIMULATED OUTPUT - not executed\n"
            "# Safe educational demonstration for authorized lab learning\n"
            "======================================================================\n"
            "00000410  /lib64/ld-linux-x86-64.so.2\n"
            "00001020  libpthread.so.0\n"
            "000018a0  Configuration file: /etc/lab-service.conf\n"
            "00002140  https://api.internal.corp/health\n"
            "00003050  Error: Failed to verify HMAC signature on incoming packet\n"
        ),
        troubleshooting=[
            {
                "error": "Output is empty or shows only garbled characters on a Windows PE binary",
                "cause": "Windows applications frequently store strings as 16-bit little-endian UTF-16LE, which standard ASCII strings skips.",
                "solution": "Add '-e l' flag ('strings -e l sample.exe') to inspect 16-bit wide character strings.",
            },
            {
                "error": "Command outputs hundreds of thousands of lines of useless noise",
                "cause": "Default length threshold (-n 4) matches random byte sequences in compiled code sections.",
                "solution": "Increase length threshold: 'strings -n 10 sample.bin | grep -iE \"http|conf|error|key\"'.",
            },
        ],
        defensive_applications=[
            "Initial Malware Triage: Quickly uncover embedded domain names, URLs, registry keys, and hardcoded error messages.",
            "Credential Leak Detection: Scan compiled binaries and firmware images for accidentally committed API tokens and passwords.",
            "Sanity Checks: Inspect third-party binaries to confirm expected compilation flags and linked library versions.",
        ],
        documentation_references=[
            "https://sourceware.org/binutils/docs/binutils/strings.html",
            "https://learn.microsoft.com/en-us/sysinternals/downloads/strings",
        ],
    ),
}


class ToolExplorer:
    """Service providing safe tool knowledge and exploratory profiles."""

    @staticmethod
    def get_tool(tool_id: str) -> Optional[ToolProfile]:
        return TOOL_PROFILES.get(tool_id.lower().strip())

    @staticmethod
    def list_tools() -> List[Dict[str, Any]]:
        return [
            {
                "tool_id": p.tool_id,
                "name": p.name,
                "category": p.category,
                "purpose": p.purpose,
                "operating_systems": p.operating_systems,
                "safe_command_syntax": p.safe_command_syntax,
            }
            for p in TOOL_PROFILES.values()
        ]

    @staticmethod
    def get_full_profile(tool_id: str) -> Optional[Dict[str, Any]]:
        tool = ToolExplorer.get_tool(tool_id)
        return tool.to_dict() if tool else None
