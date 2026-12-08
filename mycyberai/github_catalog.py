"""Extensible GitHub Cybersecurity Integration Catalog.

Provides structured metadata, security classifications, Kali Linux package availability,
dependency tracking, and integration priority tiers for 32 key cybersecurity tools across
11 advanced cybersecurity domains.
"""
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class ToolCategory(str, Enum):
    REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION = "reverse_engineering_and_binary_exploitation"
    MALWARE_ANALYSIS_AND_DETECTION_ENGINEERING = "malware_analysis_and_detection_engineering"
    NETWORK_SECURITY_AND_PACKET_FORENSICS = "network_security_and_packet_forensics"
    WEB_APP_AND_API_SECURITY = "web_app_and_api_security"
    ANDROID_AND_MOBILE_SECURITY = "android_and_mobile_security"
    ACTIVE_DIRECTORY_SECURITY = "active_directory_security"
    FIRMWARE_AND_EMBEDDED_SECURITY = "firmware_and_embedded_security"
    CLOUD_AND_CONTAINER_SECURITY = "cloud_and_container_security"
    DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE = "digital_forensics_and_incident_response"
    THREAT_INTELLIGENCE_AND_OSINT = "threat_intelligence_and_osint"
    AI_ASSISTED_CYBERSECURITY_RESEARCH = "ai_assisted_cybersecurity_research"


class RiskClassification(str, Enum):
    SAFE_STATIC_READONLY = "SAFE_STATIC_READONLY"
    ISOLATED_EMULATION = "ISOLATED_EMULATION"
    PRIVILEGED_OBSERVABILITY = "PRIVILEGED_OBSERVABILITY"
    HOST_CREDENTIAL_PARSER = "HOST_CREDENTIAL_PARSER"
    NETWORK_PROBE = "NETWORK_PROBE"
    HEAVY_SERVER_DAEMON = "HEAVY_SERVER_DAEMON"
    OFFENSIVE_SIMULATION = "OFFENSIVE_SIMULATION"


class ToolSuitability(str, Enum):
    TEACHING_ONLY = "TEACHING_ONLY"
    OFFLINE_ANALYSIS = "OFFLINE_ANALYSIS"
    SUPERVISED_EXECUTION = "SUPERVISED_EXECUTION"


class IntegrationPriority(str, Enum):
    P1 = "P1"  # Immediate / Core static analysis & triage
    P2 = "P2"  # Near-term static analysis & specialized hunting
    P3 = "P3"  # Cloud, active directory, or high-privilege tooling
    P4 = "P4"  # Experimental, AI orchestration, or multi-container daemons


class KaliAvailability(str, Enum):
    NATIVE_APT = "native_apt"
    CUSTOM_INSTALL = "custom_install"


@dataclass(frozen=True)
class GitHubProjectEntry:
    id: str
    name: str
    category: ToolCategory
    official_repo_url: str
    purpose: str
    license: str
    maintenance_status: str
    kali_availability: KaliAvailability
    dependencies: str
    risk_classification: RiskClassification
    suitability: ToolSuitability
    integration_priority: IntegrationPriority

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


CATALOG: dict[str, GitHubProjectEntry] = {
    # ---------------------------------------------------------------------------------------------
    # 1. Reverse Engineering & Binary Exploitation
    # ---------------------------------------------------------------------------------------------
    "ghidra": GitHubProjectEntry(
        id="ghidra",
        name="Ghidra",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/NationalSecurityAgency/ghidra",
        purpose="Comprehensive software reverse engineering (SRE) suite developed by the NSA featuring decompilation, disassembly, and headless scripting.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Java 17+ (JDK)",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "cutter": GitHubProjectEntry(
        id="cutter",
        name="Cutter",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/rizinorg/cutter",
        purpose="Free and open-source GUI for Rizin reverse engineering framework with integrated Ghidra decompiler support.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C++, Qt5/Qt6, Rizin core",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "angr": GitHubProjectEntry(
        id="angr",
        name="angr",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/angr/angr",
        purpose="Multi-architecture binary analysis platform featuring symbolic execution, control flow graph recovery, and automated vulnerability discovery.",
        license="BSD-2-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3.10+, pyvex, claripy, native VEX libraries",
        risk_classification=RiskClassification.ISOLATED_EMULATION,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "lief": GitHubProjectEntry(
        id="lief",
        name="LIEF",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/lief-project/LIEF",
        purpose="Library to Instrument Executable Formats (ELF, PE, Mach-O, Android DEX) with C++ and Python APIs.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="C++, Python bindings",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "qiling": GitHubProjectEntry(
        id="qiling",
        name="Qiling Framework",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/qilingframework/qiling",
        purpose="Advanced multi-platform, multi-architecture cross-OS binary emulation framework emulating user-space and kernel environments.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, Unicorn Engine, Capstone",
        risk_classification=RiskClassification.ISOLATED_EMULATION,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "frida": GitHubProjectEntry(
        id="frida",
        name="Frida",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/frida/frida",
        purpose="Dynamic code instrumentation toolkit allowing developers and reverse engineers to inject JavaScript snippets into native apps on Windows, macOS, Linux, and Android.",
        license="wxWindows Library Licence",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, Node.js, C runtime",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "aflplusplus": GitHubProjectEntry(
        id="aflplusplus",
        name="AFL++",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/AFLplusplus/AFLplusplus",
        purpose="Superior coverage-guided fuzzer with LLVM passes, custom mutators, and snapshot support for binary vulnerability research.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C, LLVM/Clang compiler toolchain, Python",
        risk_classification=RiskClassification.ISOLATED_EMULATION,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "pwndbg": GitHubProjectEntry(
        id="pwndbg",
        name="pwndbg",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/pwndbg/pwndbg",
        purpose="GDB plug-in that enhances binary exploitation, heap forensics, and reverse engineering with streamlined terminal state visualization.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="GDB, Python 3",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "readelf": GitHubProjectEntry(
        id="readelf",
        name="readelf",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://sourceware.org/binutils/",
        purpose="Standard GNU utility for inspecting ELF file headers, section headers, program segments, relocations, and symbols.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C, GNU Binutils",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),

    # ---------------------------------------------------------------------------------------------
    # 2. Malware Analysis & Detection Engineering
    # ---------------------------------------------------------------------------------------------
    "capa": GitHubProjectEntry(
        id="capa",
        name="capa",
        category=ToolCategory.MALWARE_ANALYSIS_AND_DETECTION_ENGINEERING,
        official_repo_url="https://github.com/mandiant/capa",
        purpose="Identifies capabilities and ATT&CK techniques in executable files (PE, ELF, .NET) using Mandiant's community rule set.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, vivisect, smda, capa-rules",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "floss": GitHubProjectEntry(
        id="floss",
        name="FLOSS",
        category=ToolCategory.MALWARE_ANALYSIS_AND_DETECTION_ENGINEERING,
        official_repo_url="https://github.com/mandiant/flare-floss",
        purpose="Automatically extracts, deobfuscates, and analyzes obfuscated strings, stack strings, and tight loops from malware binaries.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, Vivisect, capa rules",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "yara_x": GitHubProjectEntry(
        id="yara_x",
        name="YARA-X",
        category=ToolCategory.MALWARE_ANALYSIS_AND_DETECTION_ENGINEERING,
        official_repo_url="https://github.com/VirusTotal/yara-x",
        purpose="Modern Rust rewrite of YARA providing high-performance pattern matching and rule validation for malware identification.",
        license="BSD-3-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Rust toolchain or precompiled binary",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "sigma": GitHubProjectEntry(
        id="sigma",
        name="Sigma",
        category=ToolCategory.MALWARE_ANALYSIS_AND_DETECTION_ENGINEERING,
        official_repo_url="https://github.com/SigmaHQ/sigma",
        purpose="Generic and open signature format for describing log events and SIEM detection rules independent of specific target engines.",
        license="CC-BY-4.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, pySigma, YAML parsers",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),

    # ---------------------------------------------------------------------------------------------
    # 3. Network Security & Packet Forensics
    # ---------------------------------------------------------------------------------------------
    "nmap": GitHubProjectEntry(
        id="nmap",
        name="Nmap",
        category=ToolCategory.NETWORK_SECURITY_AND_PACKET_FORENSICS,
        official_repo_url="https://github.com/nmap/nmap",
        purpose="Network exploration, host discovery, port scanning, and OS detection engine.",
        license="NPSL",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C/C++, libpcap, OpenSSL, Lua",
        risk_classification=RiskClassification.NETWORK_PROBE,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P1,
    ),

    # ---------------------------------------------------------------------------------------------
    # 4. Web App & API Security
    # ---------------------------------------------------------------------------------------------
    "pentestgpt": GitHubProjectEntry(
        id="pentestgpt",
        name="PentestGPT",
        category=ToolCategory.WEB_APP_AND_API_SECURITY,
        official_repo_url="https://github.com/GreyDGL/PentestGPT",
        purpose="LLM-assisted penetration testing tool providing interactive guided workflows and task decomposition for authorized security assessments.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, LLM API credentials",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P4,
    ),

    # ---------------------------------------------------------------------------------------------
    # 5. Android & Mobile Security
    # ---------------------------------------------------------------------------------------------
    "mobsf": GitHubProjectEntry(
        id="mobsf",
        name="MobSF",
        category=ToolCategory.ANDROID_AND_MOBILE_SECURITY,
        official_repo_url="https://github.com/MobSF/Mobile-Security-Framework-MobSF",
        purpose="Automated all-in-one mobile application (Android/iOS) static, dynamic, and API security assessment framework.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, JDK, Android SDK / Docker container",
        risk_classification=RiskClassification.HEAVY_SERVER_DAEMON,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),

    # ---------------------------------------------------------------------------------------------
    # 6. Active Directory Security
    # ---------------------------------------------------------------------------------------------
    "bloodhound_ce": GitHubProjectEntry(
        id="bloodhound_ce",
        name="BloodHound Community Edition",
        category=ToolCategory.ACTIVE_DIRECTORY_SECURITY,
        official_repo_url="https://github.com/SpecterOps/bloodhound-ce",
        purpose="Graph-theory attack path management tool identifying hidden relationship vectors and privilege escalation paths in Active Directory and Azure.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Docker, PostgreSQL, Go, Node.js",
        risk_classification=RiskClassification.HOST_CREDENTIAL_PARSER,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),

    # ---------------------------------------------------------------------------------------------
    # 7. Firmware & Embedded Security
    # ---------------------------------------------------------------------------------------------
    "binwalk": GitHubProjectEntry(
        id="binwalk",
        name="Binwalk",
        category=ToolCategory.FIRMWARE_AND_EMBEDDED_SECURITY,
        official_repo_url="https://github.com/ReFirmLabs/binwalk",
        purpose="Fast firmware analysis tool for searching binary images for embedded file signatures, entropy compression, and extraction offsets.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3, libmagic, 7z, tar, gzip",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),

    # ---------------------------------------------------------------------------------------------
    # 8. Cloud & Container Security
    # ---------------------------------------------------------------------------------------------
    "prowler": GitHubProjectEntry(
        id="prowler",
        name="Prowler",
        category=ToolCategory.CLOUD_AND_CONTAINER_SECURITY,
        official_repo_url="https://github.com/prowler-cloud/prowler",
        purpose="Open-source cloud security posture assessment tool for AWS, Azure, GCP, and Kubernetes following CIS benchmarks and compliance frameworks.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, boto3, Azure SDK, Google Cloud SDK",
        risk_classification=RiskClassification.HOST_CREDENTIAL_PARSER,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "scoutsuite": GitHubProjectEntry(
        id="scoutsuite",
        name="ScoutSuite",
        category=ToolCategory.CLOUD_AND_CONTAINER_SECURITY,
        official_repo_url="https://github.com/nccgroup/ScoutSuite",
        purpose="Multi-cloud security-auditing tool that gathers configuration data via cloud APIs to present comprehensive risk dashboards.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, cloud API credentials",
        risk_classification=RiskClassification.HOST_CREDENTIAL_PARSER,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "falco": GitHubProjectEntry(
        id="falco",
        name="Falco",
        category=ToolCategory.CLOUD_AND_CONTAINER_SECURITY,
        official_repo_url="https://github.com/falcosecurity/falco",
        purpose="Cloud-native runtime threat detection and behavioral activity monitoring engine using eBPF and Linux kernel tracepoints.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Linux kernel eBPF driver / module, C++ runtime",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P3,
    ),

    # ---------------------------------------------------------------------------------------------
    # 9. Digital Forensics & Incident Response (DFIR)
    # ---------------------------------------------------------------------------------------------
    "volatility3": GitHubProjectEntry(
        id="volatility3",
        name="Volatility 3",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/volatilityfoundation/volatility3",
        purpose="Advanced volatile memory forensics framework analyzing RAM dumps from Windows, Linux, and macOS systems.",
        license="VSL-1.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3, pefile, capstone, yara-python",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "velociraptor": GitHubProjectEntry(
        id="velociraptor",
        name="Velociraptor",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/Velocidex/velociraptor",
        purpose="Advanced digital forensics and incident response endpoint visibility platform powered by VQL (Velociraptor Query Language).",
        license="AGPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Standalone Go binary, TLS PKI certificates",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "hayabusa": GitHubProjectEntry(
        id="hayabusa",
        name="Hayabusa",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/Yamato-Security/hayabusa",
        purpose="High-speed Windows event log (EVTX) threat hunting and incident response forensic timeline generator using Sigma rules.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Rust binary / standalone release",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "chainsaw": GitHubProjectEntry(
        id="chainsaw",
        name="Chainsaw",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/WithSecureLabs/chainsaw",
        purpose="Rapidly search, triage, and hunt through Windows event log forensic artifacts using Sigma detection rules.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Rust binary / standalone release",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "timesketch": GitHubProjectEntry(
        id="timesketch",
        name="Timesketch",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/google/timesketch",
        purpose="Collaborative digital forensics timeline analysis tool designed by Google for multi-analyst investigations.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Docker Compose, OpenSearch, Redis, PostgreSQL",
        risk_classification=RiskClassification.HEAVY_SERVER_DAEMON,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P3,
    ),
    "strings": GitHubProjectEntry(
        id="strings",
        name="strings",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://sourceware.org/binutils/",
        purpose="Prints sequences of printable characters from any file format, providing immediate initial triage clues.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C, GNU Binutils",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "file": GitHubProjectEntry(
        id="file",
        name="file",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/file/file",
        purpose="Determines file type using magic byte signatures and structural tests independent of file extension.",
        license="BSD-2-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C, libmagic",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),

    # ---------------------------------------------------------------------------------------------
    # 10. Threat Intelligence & OSINT
    # ---------------------------------------------------------------------------------------------
    "opencti": GitHubProjectEntry(
        id="opencti",
        name="OpenCTI",
        category=ToolCategory.THREAT_INTELLIGENCE_AND_OSINT,
        official_repo_url="https://github.com/OpenCTI-Platform/opencti",
        purpose="Unified platform for managing and sharing cyber threat intelligence based on STIX2 data modeling standards.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Node.js, Python, OpenSearch, Redis, RabbitMQ",
        risk_classification=RiskClassification.HEAVY_SERVER_DAEMON,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P4,
    ),
    "intelowl": GitHubProjectEntry(
        id="intelowl",
        name="IntelOwl",
        category=ToolCategory.THREAT_INTELLIGENCE_AND_OSINT,
        official_repo_url="https://github.com/intelowlproject/IntelOwl",
        purpose="Open-source threat intelligence orchestrator for automated analysis of observables (IPs, domains, hashes, files).",
        license="AGPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Docker Compose, Django, Celery, PostgreSQL",
        risk_classification=RiskClassification.HEAVY_SERVER_DAEMON,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P3,
    ),
    "gods_eye_view": GitHubProjectEntry(
        id="gods_eye_view",
        name="God's Eye View",
        category=ToolCategory.THREAT_INTELLIGENCE_AND_OSINT,
        official_repo_url="https://github.com/godseye-intel/godseye",
        purpose="Open-source geospatial intelligence and entity tracking OSINT aggregation framework.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, Node.js, OSINT API keys",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P4,
    ),

    # ---------------------------------------------------------------------------------------------
    # 11. AI-Assisted Cybersecurity Research
    # ---------------------------------------------------------------------------------------------
    "hexstrike_ai": GitHubProjectEntry(
        id="hexstrike_ai",
        name="HexStrike-AI",
        category=ToolCategory.AI_ASSISTED_CYBERSECURITY_RESEARCH,
        official_repo_url="https://github.com/HexStrike-AI/HexStrike",
        purpose="AI-driven security assessment coordination framework leveraging local LLM models for autonomous vulnerability analysis.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Python 3, Ollama / HuggingFace libraries",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P4,
    ),
}


def get_tool(tool_id: str) -> GitHubProjectEntry | None:
    """Retrieve a single tool entry by its identifier."""
    return CATALOG.get(tool_id.lower().strip())


def list_all_tools() -> list[GitHubProjectEntry]:
    """Return all catalog entries."""
    return list(CATALOG.values())


def list_tools_by_category(category: ToolCategory | str) -> list[GitHubProjectEntry]:
    """Filter tools belonging to a specific cybersecurity category."""
    cat_val = category.value if isinstance(category, ToolCategory) else str(category)
    return [t for t in CATALOG.values() if t.category.value == cat_val]


def list_tools_by_priority(priority: IntegrationPriority | str) -> list[GitHubProjectEntry]:
    """Filter tools by development/integration priority tier."""
    p_val = priority.value if isinstance(priority, IntegrationPriority) else str(priority)
    return [t for t in CATALOG.values() if t.integration_priority.value == p_val]


def list_tools_by_suitability(suitability: ToolSuitability | str) -> list[GitHubProjectEntry]:
    """Filter tools by execution suitability."""
    s_val = suitability.value if isinstance(suitability, ToolSuitability) else str(suitability)
    return [t for t in CATALOG.values() if t.suitability.value == s_val]


def list_tools_by_risk(risk: RiskClassification | str) -> list[GitHubProjectEntry]:
    """Filter tools by risk classification."""
    r_val = risk.value if isinstance(risk, RiskClassification) else str(risk)
    return [t for t in CATALOG.values() if t.risk_classification.value == r_val]


def validate_catalog() -> list[str]:
    """Validates structural integrity, URL formats, required fields, and category completeness."""
    issues = []
    if len(CATALOG) < 32:
        issues.append(f"Catalog has {len(CATALOG)} entries; minimum required is 32.")

    # Verify all 11 categories have representation
    categories_present = {t.category for t in CATALOG.values()}
    for cat in ToolCategory:
        if cat not in categories_present:
            issues.append(f"Missing representation for category: {cat.value}")

    for tid, entry in CATALOG.items():
        if tid != entry.id:
            issues.append(f"Key mismatch: {tid} != {entry.id}")
        if not entry.official_repo_url.startswith("https://"):
            issues.append(f"Invalid URL for {tid}: {entry.official_repo_url}")
        if not entry.purpose or len(entry.purpose) < 15:
            issues.append(f"Insufficient purpose description for {tid}")
        if not entry.license:
            issues.append(f"Missing license for {tid}")
        if not entry.dependencies:
            issues.append(f"Missing dependencies for {tid}")

    return issues


# =================================================================================================
# Master Unified Inventory (Reconciles legacy catalogs, discussions, and adapters)
# =================================================================================================

_ADDITIONAL_MASTER_ENTRIES: dict[str, GitHubProjectEntry] = {
    "wireshark": GitHubProjectEntry(
        id="wireshark",
        name="Wireshark / TShark",
        category=ToolCategory.NETWORK_SECURITY_AND_PACKET_FORENSICS,
        official_repo_url="https://github.com/wireshark/wireshark",
        purpose="World's foremost network protocol analyzer for packet capture inspection and traffic diagnostics.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Npcap (Windows), libpcap (Linux), Qt6",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "volatility": GitHubProjectEntry(
        id="volatility",
        name="Volatility 3",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/volatilityfoundation/volatility3",
        purpose="Memory forensics analysis framework for incident response and malware memory snapshot investigation.",
        license="BSL-1.1",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3.10+, pefile, capstone, yara-python",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "yara": GitHubProjectEntry(
        id="yara",
        name="YARA",
        category=ToolCategory.MALWARE_ANALYSIS_AND_DETECTION_ENGINEERING,
        official_repo_url="https://github.com/VirusTotal/yara",
        purpose="The pattern matching swiss knife for malware researchers to identify and classify malware samples.",
        license="BSD-3-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C library / yara CLI",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P1,
    ),
    "radare2": GitHubProjectEntry(
        id="radare2",
        name="radare2",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/radareorg/radare2",
        purpose="UNIX-like reverse engineering framework and command-line tools for binary analysis and patching.",
        license="LGPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C compiler, meson/ninja",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "gef": GitHubProjectEntry(
        id="gef",
        name="GEF (GDB Enhanced Features)",
        category=ToolCategory.REVERSE_ENGINEERING_AND_BINARY_EXPLOITATION,
        official_repo_url="https://github.com/hugsy/gef",
        purpose="GDB Enhanced Features for exploit developers, reverse engineers, and vulnerability researchers.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="GDB, Python 3",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "metasploit": GitHubProjectEntry(
        id="metasploit",
        name="Metasploit Framework",
        category=ToolCategory.WEB_APP_AND_API_SECURITY,
        official_repo_url="https://github.com/rapid7/metasploit-framework",
        purpose="World's most used penetration testing framework for offensive security research and simulation.",
        license="BSD-3-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Ruby, PostgreSQL",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "nuclei": GitHubProjectEntry(
        id="nuclei",
        name="Nuclei",
        category=ToolCategory.WEB_APP_AND_API_SECURITY,
        official_repo_url="https://github.com/projectdiscovery/nuclei",
        purpose="Fast and customizable vulnerability scanner based on simple YAML DSL templates.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Go 1.21+",
        risk_classification=RiskClassification.NETWORK_PROBE,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "sqlmap": GitHubProjectEntry(
        id="sqlmap",
        name="sqlmap",
        category=ToolCategory.WEB_APP_AND_API_SECURITY,
        official_repo_url="https://github.com/sqlmapproject/sqlmap",
        purpose="Automatic SQL injection and database takeover penetration testing tool.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "httpx_pd": GitHubProjectEntry(
        id="httpx_pd",
        name="httpx (ProjectDiscovery)",
        category=ToolCategory.WEB_APP_AND_API_SECURITY,
        official_repo_url="https://github.com/projectdiscovery/httpx",
        purpose="Fast and multi-purpose HTTP toolkit allowing multiple probing technologies to run concurrently.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Go 1.21+",
        risk_classification=RiskClassification.NETWORK_PROBE,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "subfinder": GitHubProjectEntry(
        id="subfinder",
        name="Subfinder",
        category=ToolCategory.THREAT_INTELLIGENCE_AND_OSINT,
        official_repo_url="https://github.com/projectdiscovery/subfinder",
        purpose="Fast passive subdomain enumeration tool that discovers valid subdomains using passive online sources.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Go 1.21+",
        risk_classification=RiskClassification.NETWORK_PROBE,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "amass": GitHubProjectEntry(
        id="amass",
        name="OWASP Amass",
        category=ToolCategory.THREAT_INTELLIGENCE_AND_OSINT,
        official_repo_url="https://github.com/owasp-amass/amass",
        purpose="In-depth attack surface mapping and external asset discovery using open source information gathering.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Go 1.21+",
        risk_classification=RiskClassification.NETWORK_PROBE,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "ffuf": GitHubProjectEntry(
        id="ffuf",
        name="ffuf",
        category=ToolCategory.WEB_APP_AND_API_SECURITY,
        official_repo_url="https://github.com/ffuf/ffuf",
        purpose="Fast web fuzzer written in Go for discovering endpoints, vhosts, and parameters.",
        license="MIT",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Go 1.20+",
        risk_classification=RiskClassification.NETWORK_PROBE,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "bloodhound": GitHubProjectEntry(
        id="bloodhound",
        name="BloodHound",
        category=ToolCategory.ACTIVE_DIRECTORY_SECURITY,
        official_repo_url="https://github.com/SpecterOps/BloodHound",
        purpose="Six Degrees of Domain Admin: visualizes Active Directory and Azure trust relationships and attack paths.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Neo4j / Docker",
        risk_classification=RiskClassification.HOST_CREDENTIAL_PARSER,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P3,
    ),
    "mimikatz": GitHubProjectEntry(
        id="mimikatz",
        name="Mimikatz",
        category=ToolCategory.ACTIVE_DIRECTORY_SECURITY,
        official_repo_url="https://github.com/gentilkiwi/mimikatz",
        purpose="Windows security research tool to extract plaintexts passwords, hash, PIN code and kerberos tickets from memory.",
        license="CC-BY-4.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="Windows C compiler / Win32 API",
        risk_classification=RiskClassification.HOST_CREDENTIAL_PARSER,
        suitability=ToolSuitability.TEACHING_ONLY,
        integration_priority=IntegrationPriority.P4,
    ),
    "impacket": GitHubProjectEntry(
        id="impacket",
        name="Impacket",
        category=ToolCategory.ACTIVE_DIRECTORY_SECURITY,
        official_repo_url="https://github.com/fortra/impacket",
        purpose="Collection of Python classes for working with network protocols, focused on Windows network protocols.",
        license="Apache-1.1",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3, pycryptodomex",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P2,
    ),
    "responder": GitHubProjectEntry(
        id="responder",
        name="Responder",
        category=ToolCategory.ACTIVE_DIRECTORY_SECURITY,
        official_repo_url="https://github.com/SpiderLabs/Responder",
        purpose="LLMNR, NBT-NS and MDNS poisoner, with built-in HTTP/SMB/MSSQL/FTP/LDAP rogue authentication server.",
        license="GPL-3.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3, raw sockets",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "crackmapexec": GitHubProjectEntry(
        id="crackmapexec",
        name="CrackMapExec (NetExec)",
        category=ToolCategory.ACTIVE_DIRECTORY_SECURITY,
        official_repo_url="https://github.com/byt3bl33d3r/CrackMapExec",
        purpose="Swiss army knife for pentesting Active Directory networks, automating credential validation and lateral movement.",
        license="BSD-2-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3, Impacket",
        risk_classification=RiskClassification.OFFENSIVE_SIMULATION,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "scapy": GitHubProjectEntry(
        id="scapy",
        name="Scapy",
        category=ToolCategory.NETWORK_SECURITY_AND_PACKET_FORENSICS,
        official_repo_url="https://github.com/secdev/scapy",
        purpose="Powerful Python-based interactive packet manipulation program and library.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Python 3, libpcap / Npcap",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "zeek": GitHubProjectEntry(
        id="zeek",
        name="Zeek Network Security Monitor",
        category=ToolCategory.NETWORK_SECURITY_AND_PACKET_FORENSICS,
        official_repo_url="https://github.com/zeek/zeek",
        purpose="Powerful open-source network security monitoring platform that translates raw network traffic into structured logs.",
        license="BSD-3-Clause",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C++, CMake, libpcap",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "suricata": GitHubProjectEntry(
        id="suricata",
        name="Suricata",
        category=ToolCategory.NETWORK_SECURITY_AND_PACKET_FORENSICS,
        official_repo_url="https://github.com/OISF/suricata",
        purpose="High-performance, open source Network IDS, IPS, and Network Security Monitoring engine.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Rust, C, libpcap, libyaml",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
    "osquery": GitHubProjectEntry(
        id="osquery",
        name="osquery",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/osquery/osquery",
        purpose="SQL powered operating system instrumentation, monitoring, and analytics framework.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C++, SQLite",
        risk_classification=RiskClassification.PRIVILEGED_OBSERVABILITY,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P3,
    ),
    "wazuh": GitHubProjectEntry(
        id="wazuh",
        name="Wazuh",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/wazuh/wazuh",
        purpose="Open source unified XDR and SIEM platform for threat detection, integrity monitoring, and incident response.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.CUSTOM_INSTALL,
        dependencies="C, Python, OpenSearch",
        risk_classification=RiskClassification.HEAVY_SERVER_DAEMON,
        suitability=ToolSuitability.SUPERVISED_EXECUTION,
        integration_priority=IntegrationPriority.P4,
    ),
    "autopsy": GitHubProjectEntry(
        id="autopsy",
        name="Autopsy",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/sleuthkit/autopsy",
        purpose="Premier open source digital forensics platform and graphical interface to The Sleuth Kit.",
        license="Apache-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="Java JRE, Sleuth Kit",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P3,
    ),
    "sleuthkit": GitHubProjectEntry(
        id="sleuthkit",
        name="The Sleuth Kit (TSK)",
        category=ToolCategory.DIGITAL_FORENSICS_AND_INCIDENT_RESPONSE,
        official_repo_url="https://github.com/sleuthkit/sleuthkit",
        purpose="Library and collection of command line tools that allow you to investigate volume and file system data.",
        license="GPL-2.0",
        maintenance_status="active",
        kali_availability=KaliAvailability.NATIVE_APT,
        dependencies="C/C++ compiler",
        risk_classification=RiskClassification.SAFE_STATIC_READONLY,
        suitability=ToolSuitability.OFFLINE_ANALYSIS,
        integration_priority=IntegrationPriority.P2,
    ),
}

# The comprehensive master catalog combines CATALOG and all reconciled entries
MASTER_CATALOG: dict[str, GitHubProjectEntry] = {**CATALOG, **_ADDITIONAL_MASTER_ENTRIES}


def get_master_catalog() -> dict[str, dict[str, Any]]:
    """Returns the unified master catalog reconciling all tools, repositories, and categories."""
    return {k: v.to_dict() for k, v in MASTER_CATALOG.items()}

