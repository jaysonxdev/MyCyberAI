"""FastAPI REST routes for the Secure File Upload & Reverse Engineering Workspace."""
from __future__ import annotations

import base64
from typing import Any, Literal
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .github_catalog import get_master_catalog
from .secure_workspace import (
    ArchiveBombError,
    InvalidStateTransitionError,
    SecureWorkspaceManager,
    SecurityViolationError,
)
from .teaching_session import simplify_progressive


# =================================================================================================
# Request & Response Schemas
# =================================================================================================

class UploadInitRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    total_size: int = Field(gt=0, le=524_288_000)  # max 500 MB
    total_chunks: int = Field(gt=0, le=10_000)
    chunk_size: int = Field(gt=0, le=10_485_760)   # max 10 MB


class UploadChunkRequest(BaseModel):
    session_id: str
    chunk_index: int = Field(ge=0)
    chunk_data_b64: str = Field(description="Base64 encoded binary chunk payload")


class UploadCompleteRequest(BaseModel):
    session_id: str


class UploadCancelRequest(BaseModel):
    session_id: str


class DirectUploadRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_b64: str = Field(description="Base64 encoded binary payload (up to 10 MB)")
    notes: str | None = None


class IngestLocalRequest(BaseModel):
    file_path: str = Field(min_length=1, max_length=1024)
    notes: str | None = None


class RunAnalysisRequest(BaseModel):
    tools: list[str] | None = None


# =================================================================================================
# Router Factory
# =================================================================================================

def analysis_router(manager: SecureWorkspaceManager | None = None) -> APIRouter:
    if manager is None:
        manager = SecureWorkspaceManager()

    router = APIRouter(prefix="/api/analysis", tags=["analysis_workspace"])

    @router.post("/upload/init")
    async def upload_init(req: UploadInitRequest) -> dict[str, Any]:
        """Initialize a chunked upload session with boundary and disk-space checks."""
        try:
            session = manager.uploads.init_session(
                filename=req.filename,
                total_size=req.total_size,
                total_chunks=req.total_chunks,
                chunk_size=req.chunk_size,
            )
            return {
                "session_id": session.session_id,
                "filename": session.filename,
                "total_size": session.total_size,
                "total_chunks": session.total_chunks,
                "chunk_size": session.chunk_size,
                "status": session.status,
            }
        except (ValueError, OSError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/upload/chunk")
    async def upload_chunk(req: UploadChunkRequest) -> dict[str, Any]:
        """Upload a single chunk of an in-progress session."""
        try:
            raw_data = base64.b64decode(req.chunk_data_b64)
            session = manager.uploads.append_chunk(
                session_id=req.session_id,
                chunk_index=req.chunk_index,
                data=raw_data,
            )
            return {
                "session_id": session.session_id,
                "chunk_index": req.chunk_index,
                "received_chunks": len(session.received_chunks),
                "total_chunks": session.total_chunks,
                "received_bytes": session.received_bytes,
                "progress_percent": session.progress_percent(),
                "status": session.status,
            }
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/upload/complete")
    async def upload_complete(req: UploadCompleteRequest) -> dict[str, Any]:
        """Assemble all chunks, compute cryptographic digests, and validate integrity."""
        try:
            payload_path, sha256, md5, total_bytes = manager.uploads.complete_session(req.session_id)
            sample_record = manager.pipeline.ingest_direct_upload(
                filename=payload_path.name,
                data=payload_path.read_bytes(),
                notes=f"Reassembled from chunked upload session {req.session_id}",
            )
            return {
                "message": "Chunked upload assembled and quarantined successfully",
                "sample": sample_record,
            }
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except (ValueError, ArchiveBombError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.post("/upload/cancel")
    async def upload_cancel(req: UploadCancelRequest) -> dict[str, Any]:
        """Cancel an in-progress upload session and clean up temporary parts."""
        manager.uploads.cancel_session(req.session_id)
        return {"message": "Upload session canceled and temporary chunks deleted"}

    @router.post("/upload/direct")
    async def upload_direct(req: DirectUploadRequest) -> dict[str, Any]:
        """Direct single-request upload for small to medium samples (up to 10 MB base64 payload)."""
        try:
            content = base64.b64decode(req.content_b64)
            if len(content) > 10_485_760:
                raise HTTPException(
                    status_code=413,
                    detail="Direct upload exceeds 10 MB limit; please use chunked upload API.",
                )
            sample_record = manager.pipeline.ingest_direct_upload(
                filename=req.filename,
                data=content,
                notes=req.notes,
            )
            return {
                "message": "File quarantined and validated successfully",
                "sample": sample_record,
            }
        except ArchiveBombError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to quarantine sample: {e}")

    @router.post("/upload/raw")
    async def upload_raw(
        request: Request,
        filename: str = Query(default="sample.bin"),
        notes: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Direct stream upload accepting raw binary body up to 10 MB without multipart dependencies."""
        content = await request.body()
        if len(content) > 10_485_760:
            raise HTTPException(
                status_code=413,
                detail="Raw upload exceeds 10 MB limit; please use chunked upload API.",
            )
        try:
            sample_record = manager.pipeline.ingest_direct_upload(
                filename=filename,
                data=content,
                notes=notes,
            )
            return {
                "message": "Raw payload quarantined and validated successfully",
                "sample": sample_record,
            }
        except ArchiveBombError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to quarantine sample: {e}")

    @router.post("/ingest-local")
    async def ingest_local(req: IngestLocalRequest) -> dict[str, Any]:
        """Ingest a sample from a local host path into quarantine after strict safety checks."""
        try:
            sample_record = manager.pipeline.ingest_local_file(
                source_path=req.file_path,
                notes=req.notes,
            )
            return {
                "message": "Local sample copied to quarantine successfully",
                "sample": sample_record,
            }
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except (SecurityViolationError, ArchiveBombError) as e:
            raise HTTPException(status_code=403, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Ingestion failed: {e}")

    @router.get("/samples")
    async def list_samples(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        """List all quarantined samples with metadata, digests, and lifecycle status."""
        samples = manager.db.list_samples(limit=limit)
        return {
            "total": len(samples),
            "samples": samples,
        }

    @router.get("/samples/{sample_id}")
    async def get_sample(sample_id: str) -> dict[str, Any]:
        """Retrieve details and metadata for a specific quarantined sample."""
        sample = manager.db.get_sample(sample_id)
        if not sample:
            raise HTTPException(status_code=404, detail=f"Sample not found: {sample_id}")
        return sample

    @router.delete("/samples/{sample_id}")
    async def delete_sample(sample_id: str) -> dict[str, Any]:
        """Delete a sample from the database and remove all quarantined artifacts."""
        deleted = manager.db.delete_sample(sample_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Sample not found: {sample_id}")
        manager.quarantine.remove_sample_dir(sample_id)
        return {"message": f"Sample {sample_id} and all related analyses removed"}

    @router.post("/samples/{sample_id}/analyze")
    async def analyze_sample(sample_id: str, req: RunAnalysisRequest | None = None) -> dict[str, Any]:
        """Execute simulation-only tool pipeline for the sample."""
        try:
            tools = req.tools if req else None
            analyses = manager.pipeline.run_analysis(sample_id=sample_id, tools=tools)
            return {
                "sample_id": sample_id,
                "status": "completed",
                "analysis_count": len(analyses),
                "is_simulated": True,
                "notice": "All outputs are generated via offline simulation. Live execution is disabled.",
                "analyses": analyses,
            }
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except InvalidStateTransitionError as e:
            raise HTTPException(status_code=409, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Analysis pipeline error: {e}")

    @router.get("/samples/{sample_id}/analyses")
    async def get_sample_analyses(sample_id: str) -> dict[str, Any]:
        """Retrieve all completed analyses and educational findings for a sample."""
        sample = manager.db.get_sample(sample_id)
        if not sample:
            raise HTTPException(status_code=404, detail=f"Sample not found: {sample_id}")
        analyses = manager.db.get_analyses_for_sample(sample_id)
        return {
            "sample_id": sample_id,
            "filename": sample["filename"],
            "detected_type": sample["detected_type"],
            "total_analyses": len(analyses),
            "analyses": analyses,
        }

    @router.get("/samples/{sample_id}/analyses/{analysis_id}/explain")
    async def explain_analysis(
        sample_id: str,
        analysis_id: str,
        level: Literal["beginner", "intermediate", "advanced"] = "beginner",
        simplify: bool = Query(default=False),
    ) -> dict[str, Any]:
        """Retrieve a beginner-friendly explanation, with optional x.x progressive simplification."""
        analysis = manager.db.get_analysis(analysis_id)
        if not analysis or analysis["sample_id"] != sample_id:
            raise HTTPException(status_code=404, detail=f"Analysis not found: {analysis_id}")

        base_explanation = analysis["beginner_explanation"]
        tool_key = analysis["tool_key"]

        if simplify:
            # Connect to progressive simplification engine
            simpler = simplify_progressive(topic=tool_key)
            explanation_text = (
                f"{base_explanation}\n\n"
                f"---\n"
                f"### Progressive Simplification (Layer 1 Analogy):\n"
                f"*{simpler['layer1_analogy']}*\n\n"
                f"**Core Defensive Rule:** {simpler['layer2_rule']}\n"
                f"**Boundary Limits:** {simpler['layer3_boundary']}"
            )
        else:
            explanation_text = base_explanation

        return {
            "analysis_id": analysis_id,
            "sample_id": sample_id,
            "tool_key": tool_key,
            "level": level,
            "simplified": simplify,
            "explanation": explanation_text,
        }

    @router.get("/catalog/master")
    async def master_catalog_endpoint() -> dict[str, Any]:
        """Return the master reconciled catalog across all 11 cybersecurity domains."""
        cat = get_master_catalog()
        return {
            "total_tools": len(cat),
            "tools": cat,
        }

    return router
