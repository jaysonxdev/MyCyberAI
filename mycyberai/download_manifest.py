"""Verified Download and Installation Manifest for MyCyberAI Phase L0 Batch 1 Tools.

Contains official repository sources, distribution artifacts, platform targets,
dependency toolchains, disk usage estimates, and verification procedures.
NOTE: Network downloads and installations are strictly gated and require explicit authorization.
"""
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ToolDownloadSpec:
    tool_id: str
    name: str
    official_repo_url: str
    release_page_url: str
    proposed_version: str
    supported_platforms: list[str]
    distribution_format: str  # binary_archive, pypi_wheel, cargo_crate
    runtime_dependencies: list[str]
    build_dependencies: list[str]
    expected_download_size_mb: int
    expected_installed_size_mb: int
    integrity_verification_method: str
    proposed_download_commands: list[str]
    proposed_install_commands: list[str]
    risk_notes: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DOWNLOAD_MANIFEST: dict[str, ToolDownloadSpec] = {
    "ghidra": ToolDownloadSpec(
        tool_id="ghidra",
        name="Ghidra",
        official_repo_url="https://github.com/NationalSecurityAgency/ghidra",
        release_page_url="https://github.com/NationalSecurityAgency/ghidra/releases",
        proposed_version="11.2",
        supported_platforms=["Linux x86_64", "Linux aarch64", "Windows x86_64", "macOS x86_64/arm64"],
        distribution_format="binary_archive (zip)",
        runtime_dependencies=["Java 17 or 21 JDK (Eclipse Temurin or OpenJDK)"],
        build_dependencies=["Gradle (if building from source)"],
        expected_download_size_mb=450,
        expected_installed_size_mb=1200,
        integrity_verification_method="Official SHA-256 published on GitHub Releases page; verify with Get-FileHash / sha256sum",
        proposed_download_commands=[
            "# Windows (Powershell):",
            "Invoke-WebRequest -Uri 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.2_build/ghidra_11.2_PUBLIC_20240926.zip' -OutFile 'ghidra_11.2.zip'",
            "# Linux / Kali:",
            "curl -LO 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.2_build/ghidra_11.2_PUBLIC_20240926.zip'",
        ],
        proposed_install_commands=[
            "# Windows (Powershell):",
            "Expand-Archive -Path 'ghidra_11.2.zip' -DestinationPath 'C:\\Tools\\ghidra'",
            "[Environment]::SetEnvironmentVariable('GHIDRA_HOME', 'C:\\Tools\\ghidra\\ghidra_11.2_PUBLIC', 'User')",
            "# Linux / Kali:",
            "sudo apt install -y openjdk-17-jdk ghidra",
        ],
        risk_notes="Heavy Java memory footprint (~2-4 GB RAM during full auto-analysis); requires JDK; headless mode restricts GUI overhead.",
    ),
    "capa": ToolDownloadSpec(
        tool_id="capa",
        name="capa",
        official_repo_url="https://github.com/mandiant/capa",
        release_page_url="https://github.com/mandiant/capa/releases",
        proposed_version="7.0.1",
        supported_platforms=["Windows x86_64", "Linux x86_64", "macOS x86_64/arm64"],
        distribution_format="standalone_binary (zip/elf) or pypi_wheel",
        runtime_dependencies=["capa-rules signature set", "Python 3.10+ (if wheel)"],
        build_dependencies=["PyInstaller (if building standalone)"],
        expected_download_size_mb=50,
        expected_installed_size_mb=160,
        integrity_verification_method="Official SHA-256 published in release notes on GitHub; verify with Get-FileHash / sha256sum",
        proposed_download_commands=[
            "# Standalone Binary (Windows):",
            "Invoke-WebRequest -Uri 'https://github.com/mandiant/capa/releases/download/v7.0.1/capa-v7.0.1-windows.zip' -OutFile 'capa-v7.0.1-windows.zip'",
            "# Rules repository:",
            "git clone --depth 1 https://github.com/mandiant/capa-rules.git capa-rules",
        ],
        proposed_install_commands=[
            "# Python Virtualenv option:",
            "pip install flare-capa",
            "# Standalone binary option:",
            "Expand-Archive -Path 'capa-v7.0.1-windows.zip' -DestinationPath 'C:\\Tools\\capa'",
        ],
        risk_notes="Static signature matching; safe offline; requires community ruleset for comprehensive capability mapping.",
    ),
    "volatility3": ToolDownloadSpec(
        tool_id="volatility3",
        name="Volatility 3",
        official_repo_url="https://github.com/volatilityfoundation/volatility3",
        release_page_url="https://github.com/volatilityfoundation/volatility3/releases",
        proposed_version="2.8.0",
        supported_platforms=["Pure Python 3 (Cross-platform: Windows, Linux, macOS)"],
        distribution_format="pypi_wheel or source_tarball",
        runtime_dependencies=["Python 3.10+", "pefile >= 2023.2.7", "capstone >= 4.0.2", "yara-python >= 3.11.0"],
        build_dependencies=["wheel", "setuptools"],
        expected_download_size_mb=25,
        expected_installed_size_mb=80,
        integrity_verification_method="PyPI package hashes and GitHub release tarball SHA-256",
        proposed_download_commands=[
            "# Python Virtualenv install (fetches wheels from PyPI):",
            "pip download --no-deps volatility3==2.8.0",
        ],
        proposed_install_commands=[
            "# Python Virtualenv install:",
            "pip install volatility3 pefile capstone yara-python",
            "# Linux / Kali APT alternative:",
            "sudo apt install -y volatility3",
        ],
        risk_notes="Memory forensics only; reads static raw/crash dump files; safe read-only operation.",
    ),
    "yara_x": ToolDownloadSpec(
        tool_id="yara_x",
        name="YARA-X",
        official_repo_url="https://github.com/VirusTotal/yara-x",
        release_page_url="https://github.com/VirusTotal/yara-x/releases",
        proposed_version="0.8.0",
        supported_platforms=["Linux x86_64", "Linux aarch64", "Windows x86_64", "macOS x86_64/arm64"],
        distribution_format="standalone_binary (zip/tar.gz) or pypi_wheel",
        runtime_dependencies=["None (native Rust binary with zero external DLL requirements)"],
        build_dependencies=["Rust 1.74+ / Cargo (if building from source)"],
        expected_download_size_mb=15,
        expected_installed_size_mb=35,
        integrity_verification_method="Official SHA256SUMS file published on GitHub releases page",
        proposed_download_commands=[
            "# Windows standalone binary:",
            "Invoke-WebRequest -Uri 'https://github.com/VirusTotal/yara-x/releases/download/v0.8.0/yara-x-v0.8.0-x86_64-pc-windows-msvc.zip' -OutFile 'yara-x-v0.8.0.zip'",
            "# Linux binary:",
            "curl -LO 'https://github.com/VirusTotal/yara-x/releases/download/v0.8.0/yara-x-v0.8.0-x86_64-unknown-linux-gnu.tar.gz'",
        ],
        proposed_install_commands=[
            "# Windows (Powershell):",
            "Expand-Archive -Path 'yara-x-v0.8.0.zip' -DestinationPath 'C:\\Tools\\yara-x'",
            "# Python bindings option:",
            "pip install yara-x",
        ],
        risk_notes="Ultra-high-speed pattern matching engine written in memory-safe Rust; safe offline analysis.",
    ),
}


def get_download_spec(tool_id: str) -> ToolDownloadSpec | None:
    return DOWNLOAD_MANIFEST.get(tool_id.lower().strip())


def list_download_manifest() -> list[ToolDownloadSpec]:
    return list(DOWNLOAD_MANIFEST.values())
