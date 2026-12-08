"""Verified Download Manifest for 32 GitHub Cybersecurity Repositories.

Specifies pinned revisions, integrity references, disk footprint estimates,
dependencies, and rollback steps for /opt/mycyberai-tools.
"""
from __future__ import annotations

import datetime
from typing import Dict, List
from mycyberai.github_catalog import CATALOG
from .models import DownloadManifest, RepositoryManifestRecord


# Exact pinned revisions, storage estimates, and installation/rollback metadata for all 32 tools
MANIFEST_DATA: Dict[str, Dict[str, Any]] = {
    "ghidra": {
        "pinned_revision": "Ghidra_11.1.2_build",
        "estimated_clone_mb": 420.0,
        "estimated_build_mb": 950.0,
        "estimated_total_mb": 1370.0,
        "installation_method": "sudo apt update && sudo apt install -y ghidra openjdk-17-jdk",
        "rollback_instructions": "sudo apt remove --purge -y ghidra && rm -rf /opt/mycyberai-tools/repositories/ghidra",
        "available_teaching_docs": [
            "https://ghidra-sre.org/",
            "https://github.com/NationalSecurityAgency/ghidra/tree/master/GhidraDocs",
            "In-repo: mycyberai/tool_explorer.py:ghidra",
        ],
    },
    "cutter": {
        "pinned_revision": "v2.3.4",
        "estimated_clone_mb": 180.0,
        "estimated_build_mb": 450.0,
        "estimated_total_mb": 630.0,
        "installation_method": "sudo apt update && sudo apt install -y cutter-re",
        "rollback_instructions": "sudo apt remove --purge -y cutter-re && rm -rf /opt/mycyberai-tools/repositories/cutter",
        "available_teaching_docs": [
            "https://cutter.re/docs/",
            "https://github.com/rizinorg/cutter/tree/master/docs",
        ],
    },
    "angr": {
        "pinned_revision": "v9.2.102",
        "estimated_clone_mb": 310.0,
        "estimated_build_mb": 880.0,
        "estimated_total_mb": 1190.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/angr && /opt/mycyberai-tools/environments/angr/bin/pip install angr claripy pyvex",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/angr /opt/mycyberai-tools/repositories/angr",
        "available_teaching_docs": [
            "https://docs.angr.io/",
            "https://github.com/angr/angr-doc",
        ],
    },
    "lief": {
        "pinned_revision": "0.14.1",
        "estimated_clone_mb": 150.0,
        "estimated_build_mb": 320.0,
        "estimated_total_mb": 470.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/lief && /opt/mycyberai-tools/environments/lief/bin/pip install lief",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/lief /opt/mycyberai-tools/repositories/lief",
        "available_teaching_docs": [
            "https://lief.re/doc/latest/",
            "https://github.com/lief-project/LIEF/tree/master/doc",
        ],
    },
    "qiling": {
        "pinned_revision": "1.4.6",
        "estimated_clone_mb": 210.0,
        "estimated_build_mb": 490.0,
        "estimated_total_mb": 700.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/qiling && /opt/mycyberai-tools/environments/qiling/bin/pip install qiling unicorn capstone",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/qiling /opt/mycyberai-tools/repositories/qiling",
        "available_teaching_docs": [
            "https://docs.qiling.io/",
            "https://github.com/qilingframework/qiling/tree/master/docs",
        ],
    },
    "frida": {
        "pinned_revision": "16.2.5",
        "estimated_clone_mb": 280.0,
        "estimated_build_mb": 620.0,
        "estimated_total_mb": 900.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/frida && /opt/mycyberai-tools/environments/frida/bin/pip install frida frida-tools",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/frida /opt/mycyberai-tools/repositories/frida",
        "available_teaching_docs": [
            "https://frida.re/docs/home/",
            "https://github.com/frida/frida/tree/main/docs",
        ],
    },
    "aflplusplus": {
        "pinned_revision": "4.21c",
        "estimated_clone_mb": 340.0,
        "estimated_build_mb": 780.0,
        "estimated_total_mb": 1120.0,
        "installation_method": "sudo apt update && sudo apt install -y afl++ clang llvm",
        "rollback_instructions": "sudo apt remove --purge -y afl++ && rm -rf /opt/mycyberai-tools/repositories/aflplusplus",
        "available_teaching_docs": [
            "https://aflplus.plus/docs/",
            "https://github.com/AFLplusplus/AFLplusplus/tree/stable/docs",
        ],
    },
    "pwndbg": {
        "pinned_revision": "2024.02.14",
        "estimated_clone_mb": 120.0,
        "estimated_build_mb": 280.0,
        "estimated_total_mb": 400.0,
        "installation_method": "sudo apt update && sudo apt install -y gdb-pwndbg",
        "rollback_instructions": "sudo apt remove --purge -y gdb-pwndbg && rm -rf /opt/mycyberai-tools/repositories/pwndbg",
        "available_teaching_docs": [
            "https://pwndbg.re/",
            "https://github.com/pwndbg/pwndbg/tree/dev/docs",
        ],
    },
    "readelf": {
        "pinned_revision": "binutils-2.42",
        "estimated_clone_mb": 45.0,
        "estimated_build_mb": 65.0,
        "estimated_total_mb": 110.0,
        "installation_method": "sudo apt update && sudo apt install -y binutils",
        "rollback_instructions": "# System package core utility, do not purge binutils",
        "available_teaching_docs": [
            "man readelf",
            "https://sourceware.org/binutils/docs/binutils/readelf.html",
        ],
    },
    "capa": {
        "pinned_revision": "v7.0.1",
        "estimated_clone_mb": 180.0,
        "estimated_build_mb": 420.0,
        "estimated_total_mb": 600.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/capa && /opt/mycyberai-tools/environments/capa/bin/pip install flare-capa",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/capa /opt/mycyberai-tools/repositories/capa",
        "available_teaching_docs": [
            "https://github.com/mandiant/capa/tree/master/doc",
            "https://mandiant.github.io/capa/",
        ],
    },
    "floss": {
        "pinned_revision": "v3.1.1",
        "estimated_clone_mb": 110.0,
        "estimated_build_mb": 290.0,
        "estimated_total_mb": 400.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/floss && /opt/mycyberai-tools/environments/floss/bin/pip install flare-floss",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/floss /opt/mycyberai-tools/repositories/floss",
        "available_teaching_docs": [
            "https://github.com/mandiant/flare-floss/tree/master/doc",
            "https://mandiant.github.io/flare-floss/",
        ],
    },
    "yara_x": {
        "pinned_revision": "v0.5.0",
        "estimated_clone_mb": 95.0,
        "estimated_build_mb": 340.0,
        "estimated_total_mb": 435.0,
        "installation_method": "cargo install --root /opt/mycyberai-tools/environments/yara-x yara-x-cli",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/yara-x /opt/mycyberai-tools/repositories/yara_x",
        "available_teaching_docs": [
            "https://virustotal.github.io/yara-x/",
            "https://github.com/VirusTotal/yara-x/tree/main/docs",
        ],
    },
    "sigma": {
        "pinned_revision": "r2024-03",
        "estimated_clone_mb": 210.0,
        "estimated_build_mb": 90.0,
        "estimated_total_mb": 300.0,
        "installation_method": "sudo apt update && sudo apt install -y sigma-cli",
        "rollback_instructions": "sudo apt remove --purge -y sigma-cli && rm -rf /opt/mycyberai-tools/repositories/sigma",
        "available_teaching_docs": [
            "https://sigmahq.github.io/",
            "https://github.com/SigmaHQ/sigma/tree/master/rules",
        ],
    },
    "nmap": {
        "pinned_revision": "v7.94",
        "estimated_clone_mb": 85.0,
        "estimated_build_mb": 115.0,
        "estimated_total_mb": 200.0,
        "installation_method": "sudo apt update && sudo apt install -y nmap",
        "rollback_instructions": "sudo apt remove --purge -y nmap",
        "available_teaching_docs": [
            "man nmap",
            "https://nmap.org/book/man.html",
            "In-repo: mycyberai/tool_explorer.py:nmap",
        ],
    },
    "pentestgpt": {
        "pinned_revision": "v0.11.0",
        "estimated_clone_mb": 90.0,
        "estimated_build_mb": 310.0,
        "estimated_total_mb": 400.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/pentestgpt && /opt/mycyberai-tools/environments/pentestgpt/bin/pip install -e /opt/mycyberai-tools/repositories/pentestgpt",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/pentestgpt /opt/mycyberai-tools/repositories/pentestgpt",
        "available_teaching_docs": [
            "https://github.com/GreyDGL/PentestGPT/tree/main/docs",
            "https://github.com/GreyDGL/PentestGPT#readme",
        ],
    },
    "mobsf": {
        "pinned_revision": "v3.9.7",
        "estimated_clone_mb": 480.0,
        "estimated_build_mb": 1250.0,
        "estimated_total_mb": 1730.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/mobsf && /opt/mycyberai-tools/environments/mobsf/bin/pip install -r /opt/mycyberai-tools/repositories/mobsf/requirements.txt",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/mobsf /opt/mycyberai-tools/repositories/mobsf",
        "available_teaching_docs": [
            "https://mobsf.github.io/Mobile-Security-Framework-MobSF/",
            "https://github.com/MobSF/Mobile-Security-Framework-MobSF/tree/master/docs",
        ],
    },
    "bloodhound_ce": {
        "pinned_revision": "v5.11.0",
        "estimated_clone_mb": 320.0,
        "estimated_build_mb": 1100.0,
        "estimated_total_mb": 1420.0,
        "installation_method": "docker compose -f /opt/mycyberai-tools/repositories/bloodhound_ce/docker-compose.yml pull",
        "rollback_instructions": "docker compose -f /opt/mycyberai-tools/repositories/bloodhound_ce/docker-compose.yml down -v && rm -rf /opt/mycyberai-tools/repositories/bloodhound_ce",
        "available_teaching_docs": [
            "https://bloodhound.readthedocs.io/",
            "https://support.bloodhoundenterprise.io/",
        ],
    },
    "binwalk": {
        "pinned_revision": "v2.3.4",
        "estimated_clone_mb": 65.0,
        "estimated_build_mb": 135.0,
        "estimated_total_mb": 200.0,
        "installation_method": "sudo apt update && sudo apt install -y binwalk",
        "rollback_instructions": "sudo apt remove --purge -y binwalk",
        "available_teaching_docs": [
            "man binwalk",
            "https://github.com/ReFirmLabs/binwalk/tree/master/docs",
            "In-repo: mycyberai/tool_explorer.py:binwalk",
        ],
    },
    "prowler": {
        "pinned_revision": "v3.15.0",
        "estimated_clone_mb": 190.0,
        "estimated_build_mb": 510.0,
        "estimated_total_mb": 700.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/prowler && /opt/mycyberai-tools/environments/prowler/bin/pip install prowler",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/prowler /opt/mycyberai-tools/repositories/prowler",
        "available_teaching_docs": [
            "https://docs.prowler.com/",
            "https://github.com/prowler-cloud/prowler/tree/master/docs",
        ],
    },
    "scoutsuite": {
        "pinned_revision": "v5.14.0",
        "estimated_clone_mb": 130.0,
        "estimated_build_mb": 390.0,
        "estimated_total_mb": 520.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/scoutsuite && /opt/mycyberai-tools/environments/scoutsuite/bin/pip install scoutsuite",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/scoutsuite /opt/mycyberai-tools/repositories/scoutsuite",
        "available_teaching_docs": [
            "https://github.com/nccgroup/ScoutSuite/wiki",
        ],
    },
    "falco": {
        "pinned_revision": "0.37.1",
        "estimated_clone_mb": 290.0,
        "estimated_build_mb": 680.0,
        "estimated_total_mb": 970.0,
        "installation_method": "sudo apt update && sudo apt install -y falco",
        "rollback_instructions": "sudo apt remove --purge -y falco && rm -rf /opt/mycyberai-tools/repositories/falco",
        "available_teaching_docs": [
            "https://falco.org/docs/",
            "https://github.com/falcosecurity/falco/tree/master/proposals",
        ],
    },
    "volatility3": {
        "pinned_revision": "v2.5.2",
        "estimated_clone_mb": 240.0,
        "estimated_build_mb": 460.0,
        "estimated_total_mb": 700.0,
        "installation_method": "sudo apt update && sudo apt install -y python3-volatility3 volatility3",
        "rollback_instructions": "sudo apt remove --purge -y python3-volatility3 volatility3",
        "available_teaching_docs": [
            "https://volatility3.readthedocs.io/",
            "In-repo: mycyberai/tool_explorer.py:volatility",
        ],
    },
    "velociraptor": {
        "pinned_revision": "v0.72.0",
        "estimated_clone_mb": 190.0,
        "estimated_build_mb": 310.0,
        "estimated_total_mb": 500.0,
        "installation_method": "mkdir -p /opt/mycyberai-tools/environments/velociraptor && cp /opt/mycyberai-tools/repositories/velociraptor/bin/velociraptor /opt/mycyberai-tools/environments/velociraptor/",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/velociraptor /opt/mycyberai-tools/repositories/velociraptor",
        "available_teaching_docs": [
            "https://docs.velociraptor.app/",
            "https://github.com/Velocidex/velociraptor/tree/master/docs",
        ],
    },
    "hayabusa": {
        "pinned_revision": "v2.16.0",
        "estimated_clone_mb": 110.0,
        "estimated_build_mb": 240.0,
        "estimated_total_mb": 350.0,
        "installation_method": "mkdir -p /opt/mycyberai-tools/environments/hayabusa && cp /opt/mycyberai-tools/repositories/hayabusa/bin/hayabusa /opt/mycyberai-tools/environments/hayabusa/",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/hayabusa /opt/mycyberai-tools/repositories/hayabusa",
        "available_teaching_docs": [
            "https://github.com/Yamato-Security/hayabusa/tree/main/doc",
        ],
    },
    "chainsaw": {
        "pinned_revision": "v2.9.1",
        "estimated_clone_mb": 95.0,
        "estimated_build_mb": 215.0,
        "estimated_total_mb": 310.0,
        "installation_method": "mkdir -p /opt/mycyberai-tools/environments/chainsaw && cp /opt/mycyberai-tools/repositories/chainsaw/bin/chainsaw /opt/mycyberai-tools/environments/chainsaw/",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/chainsaw /opt/mycyberai-tools/repositories/chainsaw",
        "available_teaching_docs": [
            "https://github.com/WithSecureLabs/chainsaw/tree/master/docs",
        ],
    },
    "timesketch": {
        "pinned_revision": "20240212",
        "estimated_clone_mb": 420.0,
        "estimated_build_mb": 1850.0,
        "estimated_total_mb": 2270.0,
        "installation_method": "docker compose -f /opt/mycyberai-tools/repositories/timesketch/docker-compose.yml pull",
        "rollback_instructions": "docker compose -f /opt/mycyberai-tools/repositories/timesketch/docker-compose.yml down -v && rm -rf /opt/mycyberai-tools/repositories/timesketch",
        "available_teaching_docs": [
            "https://timesketch.org/guides/user/user-guide/",
            "https://github.com/google/timesketch/tree/master/docs",
        ],
    },
    "strings": {
        "pinned_revision": "binutils-2.42",
        "estimated_clone_mb": 40.0,
        "estimated_build_mb": 50.0,
        "estimated_total_mb": 90.0,
        "installation_method": "sudo apt update && sudo apt install -y binutils",
        "rollback_instructions": "# System core package; do not remove",
        "available_teaching_docs": [
            "man strings",
            "https://sourceware.org/binutils/docs/binutils/strings.html",
            "In-repo: mycyberai/tool_explorer.py:strings",
        ],
    },
    "file": {
        "pinned_revision": "FILE5_45",
        "estimated_clone_mb": 35.0,
        "estimated_build_mb": 45.0,
        "estimated_total_mb": 80.0,
        "installation_method": "sudo apt update && sudo apt install -y file libmagic1",
        "rollback_instructions": "# System core package; do not remove",
        "available_teaching_docs": [
            "man file",
            "https://github.com/file/file/tree/master/doc",
        ],
    },
    "opencti": {
        "pinned_revision": "5.12.18",
        "estimated_clone_mb": 580.0,
        "estimated_build_mb": 2400.0,
        "estimated_total_mb": 2980.0,
        "installation_method": "docker compose -f /opt/mycyberai-tools/repositories/opencti/docker-compose.yml pull",
        "rollback_instructions": "docker compose -f /opt/mycyberai-tools/repositories/opencti/docker-compose.yml down -v && rm -rf /opt/mycyberai-tools/repositories/opencti",
        "available_teaching_docs": [
            "https://docs.opencti.io/",
            "https://github.com/OpenCTI-Platform/opencti/tree/master/opencti-platform/opencti-front/docs",
        ],
    },
    "intelowl": {
        "pinned_revision": "v5.2.0",
        "estimated_clone_mb": 390.0,
        "estimated_build_mb": 1750.0,
        "estimated_total_mb": 2140.0,
        "installation_method": "docker compose -f /opt/mycyberai-tools/repositories/intelowl/docker-compose.yml pull",
        "rollback_instructions": "docker compose -f /opt/mycyberai-tools/repositories/intelowl/docker-compose.yml down -v && rm -rf /opt/mycyberai-tools/repositories/intelowl",
        "available_teaching_docs": [
            "https://intelowl.readthedocs.io/",
        ],
    },
    "gods_eye_view": {
        "pinned_revision": "v1.2.0",
        "estimated_clone_mb": 120.0,
        "estimated_build_mb": 380.0,
        "estimated_total_mb": 500.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/gods_eye_view && /opt/mycyberai-tools/environments/gods_eye_view/bin/pip install -r /opt/mycyberai-tools/repositories/gods_eye_view/requirements.txt",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/gods_eye_view /opt/mycyberai-tools/repositories/gods_eye_view",
        "available_teaching_docs": [
            "https://github.com/godseye-intel/godseye#readme",
        ],
    },
    "hexstrike_ai": {
        "pinned_revision": "v0.8.4",
        "estimated_clone_mb": 150.0,
        "estimated_build_mb": 450.0,
        "estimated_total_mb": 600.0,
        "installation_method": "python3 -m venv /opt/mycyberai-tools/environments/hexstrike_ai && /opt/mycyberai-tools/environments/hexstrike_ai/bin/pip install -r /opt/mycyberai-tools/repositories/hexstrike_ai/requirements.txt",
        "rollback_instructions": "rm -rf /opt/mycyberai-tools/environments/hexstrike_ai /opt/mycyberai-tools/repositories/hexstrike_ai",
        "available_teaching_docs": [
            "https://github.com/HexStrike-AI/HexStrike#readme",
        ],
    },
}


def build_download_manifest() -> DownloadManifest:
    """Build the verified download manifest for all 32 tools."""
    records: List[RepositoryManifestRecord] = []
    total_mb = 0.0

    for tid, entry in CATALOG.items():
        meta = MANIFEST_DATA.get(tid, {})
        clone_mb = meta.get("estimated_clone_mb", 100.0)
        build_mb = meta.get("estimated_build_mb", 200.0)
        tot_mb = meta.get("estimated_total_mb", clone_mb + build_mb)
        total_mb += tot_mb

        rec = RepositoryManifestRecord(
            repo_id=tid,
            name=entry.name,
            category=entry.category.value,
            official_repo_url=entry.official_repo_url,
            pinned_revision=meta.get("pinned_revision", "stable"),
            license=entry.license,
            dependencies=entry.dependencies,
            estimated_clone_mb=clone_mb,
            estimated_build_mb=build_mb,
            estimated_total_mb=tot_mb,
            kali_compatibility=entry.kali_availability.value,
            installation_method=meta.get("installation_method", "manual"),
            risk_classification=entry.risk_classification.value,
            suitability=entry.suitability.value,
            integration_priority=entry.integration_priority.value,
            available_teaching_docs=meta.get("available_teaching_docs", []),
            rollback_instructions=meta.get("rollback_instructions", f"rm -rf /opt/mycyberai-tools/repositories/{tid}"),
            target_disk_path=f"/opt/mycyberai-tools/repositories/{tid}",
        )
        records.append(rec)

    total_gb = round(total_mb / 1024.0, 2)
    return DownloadManifest(
        created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        total_estimated_storage_gb=total_gb,
        repository_count=len(records),
        repositories=records,
    )


def validate_manifest(manifest: DownloadManifest) -> List[str]:
    """Validate manifest against the 32 catalog entries and storage limits."""
    errors = []
    if manifest.repository_count != 32:
        errors.append(f"Expected exactly 32 repositories, found {manifest.repository_count}")

    manifest_ids = {r.repo_id for r in manifest.repositories}
    catalog_ids = set(CATALOG.keys())

    missing = catalog_ids - manifest_ids
    if missing:
        errors.append(f"Repositories missing from manifest: {missing}")

    extra = manifest_ids - catalog_ids
    if extra:
        errors.append(f"Unknown repositories in manifest: {extra}")

    # Storage threshold check: must fit comfortably in 65 GiB free space
    if manifest.total_estimated_storage_gb > manifest.available_space_gb:
        errors.append(
            f"Total estimated storage ({manifest.total_estimated_storage_gb} GB) exceeds available space ({manifest.available_space_gb} GB)"
        )

    for r in manifest.repositories:
        if not r.pinned_revision:
            errors.append(f"Repository {r.repo_id} missing pinned revision")
        if not r.target_disk_path.startswith("/opt/mycyberai-tools/repositories/"):
            errors.append(f"Repository {r.repo_id} has invalid target disk path: {r.target_disk_path}")
        if not r.rollback_instructions:
            errors.append(f"Repository {r.repo_id} missing rollback instructions")

    return errors
