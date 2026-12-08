"""FastAPI Router for MyCyberAI Cybersecurity Tools Hub.

Exposes REST APIs for tool exploration, deep profile inspection,
offline demonstrations, storage preparation plans, and download manifests.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, Request
from threading import Lock
from .models import (
    DemonstrationRequest,
    DemonstrationResult,
    DownloadManifest,
    KaliStoragePlanRecord,
    ToolDetail,
    ToolsHubAuditRecord,
)
from .service import ToolsHubService

router = APIRouter(prefix="/api/tools-hub", tags=["Tools Hub"])
_service: Optional[ToolsHubService] = None


_initialization = Lock()
def get_service(request: Request) -> ToolsHubService:
    with _initialization:
        if hasattr(request.app.state,'tools_hub_service'):return request.app.state.tools_hub_service
        if _service is not None:return _service  # Standalone dependency override; never preferred over mounted state.
        request.app.state.tools_hub_service=ToolsHubService()
        return request.app.state.tools_hub_service


@router.get("/overview")
async def get_overview(request: Request) -> Dict[str, Any]:
    """Return high-level summary metrics of the Tools Hub catalog and storage."""
    svc = get_service(request)
    tools = svc.list_all_tools()
    github_tools = [t for t in tools if t["source"] == "GITHUB_REPO"]
    kali_tools = [t for t in tools if t["source"] == "KALI_NATIVE"]
    categories = sorted(list({t["category_display"] for t in tools}))
    storage = svc.get_storage_plan()
    manifest = svc.get_download_manifest()

    return {
        "status": "ONLINE_OFFLINE_SIMULATION",
        "total_tools": len(tools),
        "github_tools_count": len(github_tools),
        "kali_tools_count": len(kali_tools),
        "categories_count": len(categories),
        "categories": categories,
        "storage": {
            "mount_point": storage.mount_point,
            "disk_uuid": storage.disk_uuid,
            "filesystem": storage.filesystem,
            "free_space_gb": storage.free_space_gb,
            "manifest_estimated_gb": manifest.total_estimated_storage_gb,
            "space_adequate": None,
            "estimated_plan_fits": manifest.total_estimated_storage_gb <= storage.free_space_gb,
            "verification_state": "UNVERIFIED_DECLARATIVE_PLAN",
        },
        "execution_posture": "SIMULATION_FIRST_OFFLINE_ONLY",
        "live_execution_enabled": False,
    }


@router.get("/tools")
async def list_tools(
    request: Request,
    q: Optional[str] = Query(None, description="Search term for name, purpose, or flags"),
    category: Optional[str] = Query(None, description="Filter by category key"),
    source: Optional[str] = Query(None, description="Filter by source (GITHUB_REPO or KALI_NATIVE)"),
    status: Optional[str] = Query(None, description="Filter by installation status"),
) -> List[Dict[str, Any]]:
    """List and filter tools across GitHub and Kali catalogs."""
    svc = get_service(request)
    return svc.list_all_tools(query=q, category=category, source=source, status=status)


@router.get("/tools/{tool_id}")
async def get_tool(tool_id: str, request: Request) -> ToolDetail:
    """Retrieve full 14-point detailed profile for a specific tool."""
    svc = get_service(request)
    detail = svc.get_tool_detail(tool_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Tool with ID '{tool_id}' not found in Tools Hub catalog.")
    return detail


@router.post("/demonstrations", response_model=DemonstrationResult)
async def run_demonstration(req: DemonstrationRequest, request: Request) -> DemonstrationResult:
    """Execute an offline, simulation-first educational demonstration.
    
    Zero live Kali tool execution is triggered.
    """
    svc = get_service(request)
    detail = svc.get_tool_detail(req.tool_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Tool with ID '{req.tool_id}' not found.")
    try:return svc.execute_demonstration(req)
    except (OSError,ValueError) as error:
        raise HTTPException(503,'Audit write failed or requires explicit recovery; no audited simulation completion claimed.') from error


@router.get("/manifest", response_model=DownloadManifest)
async def get_manifest(request: Request) -> DownloadManifest:
    """Retrieve declared, unverified download plan for all 32 GitHub repositories."""
    svc = get_service(request)
    return svc.get_download_manifest()


@router.get("/storage-plan", response_model=KaliStoragePlanRecord)
async def get_storage_plan(request: Request) -> KaliStoragePlanRecord:
    """Retrieve non-destructive Kali tools storage layout and UUID mounting instructions."""
    svc = get_service(request)
    return svc.get_storage_plan()


@router.get("/history", response_model=List[ToolsHubAuditRecord])
async def get_history(request: Request, tool_id: Optional[str] = Query(None,max_length=128), limit: int = Query(50,ge=1,le=200)) -> List[ToolsHubAuditRecord]:
    """Retrieve append-only demonstration audit history."""
    svc = get_service(request)
    try:return svc.get_audit_history(tool_id=tool_id, limit=limit)
    except (OSError,ValueError) as error:
        raise HTTPException(503,'Audit history unavailable or exceeds safety limits; original file preserved.') from error
