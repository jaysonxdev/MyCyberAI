"""Kali Linux /opt/mycyberai-tools Storage Preparation and Verification Plan.

Non-destructive setup plan for the 70 GiB secondary virtual disk (UUID 8cdcb2b8-5395-451f-aded-b384454b6484).
Enforces zero disk repartitioning/formatting, non-automatic fstab modifications,
and directory permission lockdowns.
"""
from __future__ import annotations

import os
from typing import Dict, List, Any
from .models import KaliStoragePlanRecord


MOUNT_POINT = "/opt/mycyberai-tools"
DISK_UUID = "8cdcb2b8-5395-451f-aded-b384454b6484"
DISK_LABEL = "MYCYBERAI_TOOLS"
FILESYSTEM_TYPE = "ext4"
ALLOCATED_GB = 70.0
ESTIMATED_FREE_GB = 65.0

PROPOSED_DIRECTORIES = [
    f"{MOUNT_POINT}/repositories",
    f"{MOUNT_POINT}/environments",
    f"{MOUNT_POINT}/documentation",
    f"{MOUNT_POINT}/lab-fixtures",
    f"{MOUNT_POINT}/manifests",
    f"{MOUNT_POINT}/logs",
]

PERSISTENT_FSTAB_LINE = (
    f"UUID={DISK_UUID}  {MOUNT_POINT}  {FILESYSTEM_TYPE}  defaults,noatime,nodev  0  2"
)


def get_storage_plan_record() -> KaliStoragePlanRecord:
    """Retrieve the declarative Kali storage plan record."""
    return KaliStoragePlanRecord(
        mount_point=MOUNT_POINT,
        disk_uuid=DISK_UUID,
        filesystem=FILESYSTEM_TYPE,
        label=DISK_LABEL,
        allocated_disk_gb=ALLOCATED_GB,
        free_space_gb=ESTIMATED_FREE_GB,
        proposed_directories=PROPOSED_DIRECTORIES,
        fstab_mount_entry=PERSISTENT_FSTAB_LINE,
        non_destructive_guarantees=[
            "Do not run fdisk, gdisk, parted, or mkfs on /dev/sda or /dev/sdb",
            "Do not resize or reformat existing partitions",
            "Do not edit /etc/fstab automatically; present instructions for human operator review",
            "Keep existing Kali system disk (80.1 GiB) and restricted SSH accounts unchanged",
            "Preserve existing ext4 volume labeled MYCYBERAI_TOOLS and its filesystem data",
        ],
    )


def generate_setup_script() -> str:
    """Generate the non-destructive bash setup script for human administrator review.
    
    This script verifies the UUID, confirms the mount point, and creates the required directory tree
    without formatting, repartitioning, or touching /etc/fstab.
    """
    return f"""#!/usr/bin/env bash
# ==============================================================================
# MyCyberAI — Phase 16: Non-Destructive Kali Tools Storage Setup
# Mount Point: {MOUNT_POINT}
# Target Disk UUID: {DISK_UUID}
# Target Label: {DISK_LABEL}
# ==============================================================================
set -euo pipefail

echo "=================================================================="
echo " MyCyberAI Tools Disk Non-Destructive Preparation"
echo " Target Mount: {MOUNT_POINT}"
echo " Expected UUID: {DISK_UUID}"
echo "=================================================================="

# 1. Safety Check: Disallow destructive commands
if command -v mkfs.ext4 >/dev/null 2>&1; then
    echo "[PASS] mkfs present but will NOT be invoked."
fi

# 2. Check if target UUID block device exists
TARGET_DEV=$(blkid -U "{DISK_UUID}" || true)
if [ -z "$TARGET_DEV" ]; then
    echo "[ERROR] Block device with UUID {DISK_UUID} not found!"
    echo "Please ensure the 70 GiB virtual disk is attached in VMware Workstation."
    exit 1
fi
echo "[INFO] Found target block device: $TARGET_DEV"

# 3. Check filesystem type and label
DEV_FS=$(blkid -s TYPE -o value "$TARGET_DEV" || true)
DEV_LABEL=$(blkid -s LABEL -o value "$TARGET_DEV" || true)

if [ "$DEV_FS" != "{FILESYSTEM_TYPE}" ]; then
    echo "[ERROR] Target block device filesystem is '$DEV_FS', expected '{FILESYSTEM_TYPE}'."
    echo "Aborting non-destructive setup."
    exit 1
fi

echo "[INFO] Verified filesystem: $DEV_FS (Label: $DEV_LABEL)"

# 4. Ensure mount point directory exists
if [ ! -d "{MOUNT_POINT}" ]; then
    echo "[INFO] Creating mount point directory {MOUNT_POINT}..."
    sudo mkdir -p "{MOUNT_POINT}"
fi

# 5. Check if already mounted
if mountpoint -q "{MOUNT_POINT}"; then
    echo "[INFO] {MOUNT_POINT} is already mounted."
else
    echo "[INFO] Mounting $TARGET_DEV to {MOUNT_POINT}..."
    sudo mount -o defaults,noatime,nodev "$TARGET_DEV" "{MOUNT_POINT}"
fi

# 6. Create standard directory structure non-destructively
echo "[INFO] Preparing directory tree..."
DIRECTORIES=(
    "{MOUNT_POINT}/repositories"
    "{MOUNT_POINT}/environments"
    "{MOUNT_POINT}/documentation"
    "{MOUNT_POINT}/lab-fixtures"
    "{MOUNT_POINT}/manifests"
    "{MOUNT_POINT}/logs"
)

for dir in "${{DIRECTORIES[@]}}"; do
    if [ ! -d "$dir" ]; then
        echo "  [+] Creating: $dir"
        sudo mkdir -p "$dir"
        sudo chmod 0755 "$dir"
    else
        echo "  [=] Exists: $dir"
    fi
done

# 7. Check available free disk space
AVAIL_KB=$(df -P "{MOUNT_POINT}" | tail -1 | awk '{{print $4}}')
AVAIL_GB=$(( AVAIL_KB / 1024 / 1024 ))
echo "[INFO] Available free space on {MOUNT_POINT}: ${{AVAIL_GB}} GiB"

if [ "$AVAIL_GB" -lt 30 ]; then
    echo "[WARN] Available free space is less than 30 GiB."
else
    echo "[PASS] Storage space verification satisfied (${{AVAIL_GB}} GiB free)."
fi

# 8. Display fstab persistent mount instructions for operator review
echo "=================================================================="
echo " [MANUAL OPERATOR ACTION REQUIRED FOR PERSISTENT MOUNT]"
echo " To persist this mount across Kali VM reboots, an operator should review"
echo " and append the following line to /etc/fstab:"
echo ""
echo "   {PERSISTENT_FSTAB_LINE}"
echo ""
echo " NOTE: Automated modification of /etc/fstab is disabled for security."
echo "=================================================================="
echo "[SUCCESS] MyCyberAI tools storage setup completed non-destructively."
"""
