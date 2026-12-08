"""FastAPI REST routes for Android APK Security & Malware Investigation."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from .android_analyzer import (
    AdbCommandValidator,
    AdbDeviceState,
    AndroidApkParser,
    AndroidDeviceInspector,
    OFFICIAL_APP_REFERENCES,
    ProvenanceClassifier,
    ProvenanceStatus,
    SimulatedAdbBridge,
)
from .secure_workspace import SecureWorkspaceManager
from .teaching_session import simplify_progressive


# =================================================================================================
# Request & Response Schemas
# =================================================================================================

class VerifyProvenanceRequest(BaseModel):
    package_name: str = Field(min_length=1, max_length=255)
    signing_cert_sha256: str = Field(min_length=64, max_length=64)
    is_debug_signed: bool = False
    installer_package: str | None = None


class ValidateAdbCommandRequest(BaseModel):
    command: str = Field(min_length=1, max_length=512)


class DeviceAuditRequest(BaseModel):
    simulate_unauthorized: bool = False


# =================================================================================================
# Router Factory
# =================================================================================================

def android_router(workspace_manager: SecureWorkspaceManager | None = None) -> APIRouter:
    if workspace_manager is None:
        workspace_manager = SecureWorkspaceManager()

    router = APIRouter(prefix="/api/android", tags=["android_security"])

    @router.post("/analyze-sample/{sample_id}")
    async def analyze_apk_sample(sample_id: str, request: Request) -> dict[str, Any]:
        """Perform safe offline static inspection on a quarantined APK file."""
        mgr_state = getattr(getattr(request, "app", None), "state", None)
        target_manager = getattr(mgr_state, "analysis_workspace", None) or workspace_manager
        sample = target_manager.db.get_sample(sample_id)
        if not sample:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Sample '{sample_id}' not found in workspace",
            )

        stored_path = Path(sample["stored_path"])
        if not stored_path.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Sample payload file missing from quarantine storage: {stored_path.name}",
            )

        try:
            report = AndroidApkParser.inspect_apk(stored_path)
            report_dict = report.to_dict()

            # Attach progressive pedagogical simplification layers
            teaching_info = simplify_progressive("android_apk_security")
            report_dict["teaching_context"] = {
                "topic": teaching_info.get("title"),
                "analogy": teaching_info.get("layer1_analogy"),
                "defensive_rule": teaching_info.get("layer2_rule"),
                "boundary": teaching_info.get("layer3_boundary"),
            }
            return report_dict
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to inspect APK statically: {e}",
            )

    @router.get("/reference-db")
    async def get_reference_database() -> dict[str, Any]:
        """Return curated official application reference database for provenance cross-checking."""
        refs = []
        for pkg, ref in OFFICIAL_APP_REFERENCES.items():
            refs.append({
                "package_name": ref.package_name,
                "app_label": ref.app_label,
                "vendor_name": ref.vendor_name,
                "official_sha256_cert": ref.official_sha256_cert,
                "official_store_url": ref.official_store_url,
                "description": ref.description,
            })
        return {
            "total_references": len(refs),
            "references": refs,
            "verification_principle": "Cryptographic certificate fingerprints are the sole immutable anchor of provenance; package names are not trusted.",
        }

    @router.post("/verify-provenance")
    async def verify_provenance(req: VerifyProvenanceRequest) -> dict[str, Any]:
        """Classify package provenance against reference database and installer metadata."""
        prov_status, details = ProvenanceClassifier.classify(
            package_name=req.package_name,
            signing_cert_sha256=req.signing_cert_sha256,
            is_debug_signed=req.is_debug_signed,
            installer_package=req.installer_package,
        )
        return {
            "package_name": req.package_name,
            "provenance_status": prov_status.value,
            "is_authentic_official": prov_status == ProvenanceStatus.VERIFIED_OFFICIAL,
            "is_identity_mismatch": prov_status == ProvenanceStatus.IDENTITY_MISMATCH,
            "details": details,
        }

    @router.get("/device/status")
    async def get_device_status(simulate_unauthorized: bool = Query(False)) -> dict[str, Any]:
        """Query ADB connection and authorization status (read-only, non-destructive)."""
        bridge = SimulatedAdbBridge(device_authorized=not simulate_unauthorized)
        state = bridge.get_device_state()
        return {
            "device_state": state.value,
            "authorized": state == AdbDeviceState.DEVICE,
            "instructions": (
                "Device ready for read-only security assessment."
                if state == AdbDeviceState.DEVICE
                else "Device is unauthorized. Please accept the RSA debugging key prompt on the phone screen."
            ),
        }

    @router.get("/device/inventory")
    async def get_device_inventory(simulate_unauthorized: bool = Query(False)) -> dict[str, Any]:
        """List third-party and installed packages from device (read-only)."""
        bridge = SimulatedAdbBridge(device_authorized=not simulate_unauthorized)
        try:
            packages = bridge.inventory_packages()
            return {
                "status": "SUCCESS",
                "package_count": len(packages),
                "packages": packages,
            }
        except PermissionError as e:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(e),
            )

    @router.post("/device/audit")
    async def run_device_audit(req: DeviceAuditRequest) -> dict[str, Any]:
        """Perform comprehensive, read-only device security posture assessment."""
        bridge = SimulatedAdbBridge(device_authorized=not req.simulate_unauthorized)
        inspector = AndroidDeviceInspector(bridge)
        audit_result = inspector.audit_device()
        return audit_result

    @router.post("/validate-adb-command")
    async def validate_adb_command(req: ValidateAdbCommandRequest) -> dict[str, Any]:
        """Validate whether an ADB command satisfies strict read-only, non-destructive safety policy."""
        try:
            AdbCommandValidator.validate_command(req.command)
            return {
                "command": req.command,
                "allowed": True,
                "reason": "Command matches read-only inspection allowlist.",
            }
        except ValueError as e:
            return {
                "command": req.command,
                "allowed": False,
                "reason": str(e),
            }

    @router.get("/simplify/{topic}")
    async def simplify_android_topic(topic: str) -> dict[str, Any]:
        """Progressive pedagogical breakdown of an Android security topic."""
        layers = simplify_progressive(topic)
        return {
            "topic": topic,
            "layers": layers,
        }

    return router
