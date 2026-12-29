"""backend/app/routers/documents.py - document exchange endpoints (6.3.5)."""
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi.responses import Response
from pqdx_core.algorithms import AlgorithmRegistry
from pydantic import BaseModel, ConfigDict, Field

from ..config import Settings
from ..deps import (
    get_audit,
    get_db,
    get_registry,
    get_settings,
    get_storage,
    get_vault,
    require,
)
from ..services.audit_service import AuditService
from ..services.document_service import DocumentService
from ..services.key_service import KeyService
from ..services.key_vault import KeyVault
from ..storage.base import ObjectStorage

router = APIRouter(prefix="/api/v1/documents", tags=["documents"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PrepareRequest(Base):
    recipient_institution_ids: list[str] = Field(min_length=1, max_length=20)
    profile_id: int | None = None
    shelf_life_years: int | None = Field(default=None, ge=1, le=100)
    urgency: Literal["normal", "urgent"] = "normal"
    combiner: str = "PQDX2-KitchenSink"
    padding_mode: Literal["none", "padme"] = "none"


class RejectRequest(Base):
    reason: str = Field(min_length=3, max_length=500)


class RevokeRequest(Base):
    reason: Literal["sender_withdrawn", "error", "other"]
    note: str | None = None
    confirm_text: str


def _svc(
    db: Any,
    storage: ObjectStorage,
    cfg: Settings,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
) -> DocumentService:
    return DocumentService(db, storage, cfg, reg, vault, audit, KeyService(db, cfg, reg, vault, audit))


@router.post("", status_code=201)
async def upload_document(
    file: UploadFile = File(...),
    title: str = Form(..., min_length=1, max_length=200),
    document_type: Literal[
        "degree_certificate",
        "transcript",
        "medical_report",
        "financial_statement",
        "circular",
        "other",
    ] = Form(...),
    user: dict[str, Any] = Depends(require("doc.upload")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    data = await file.read()
    return await _svc(db, storage, cfg, reg, vault, audit).upload_document(
        user=user,
        filename=file.filename or "upload.bin",
        content_type=file.content_type or "",
        data=data,
        title=title,
        document_type=document_type,
    )


@router.get("")
async def list_documents(
    box: Literal["inbox", "outbox"] = Query(...),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).list_documents(
        user=user, box=box, limit=limit, offset=offset
    )


@router.get("/{doc_id}")
async def get_document(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).get_document_out(doc_id, user)


@router.post("/{doc_id}/prepare")
async def prepare_document(
    doc_id: str,
    body: PrepareRequest,
    user: dict[str, Any] = Depends(require("doc.send")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).prepare_document(
        doc_id=doc_id,
        user=user,
        recipient_institution_ids=body.recipient_institution_ids,
        profile_id=body.profile_id,
        shelf_life_years=body.shelf_life_years,
        urgency=body.urgency,
        combiner=body.combiner,
        padding_mode=body.padding_mode,
    )


@router.post("/{doc_id}/send")
async def send_document(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.send")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).send_document(doc_id=doc_id, user=user)


@router.post("/{doc_id}/accept")
async def accept_document(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).accept_document(doc_id, user)


@router.post("/{doc_id}/reject")
async def reject_document(
    doc_id: str,
    body: RejectRequest,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).reject_document(doc_id, user, body.reason)


@router.post("/{doc_id}/verify")
async def verify_document(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).verify_document(doc_id, user)


@router.get("/{doc_id}/report")
async def get_report(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).get_latest_report(doc_id, user)


@router.get("/{doc_id}/plaintext")
async def download_plaintext(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> Response:
    data, filename, mime = await _svc(db, storage, cfg, reg, vault, audit).decrypt_plaintext(doc_id, user)
    return Response(
        content=data,
        media_type=mime,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/{doc_id}/revoke")
async def revoke_document(
    doc_id: str,
    body: RevokeRequest,
    user: dict[str, Any] = Depends(require("doc.revoke")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _svc(db, storage, cfg, reg, vault, audit).revoke_document(
        doc_id, user, body.reason, body.note, body.confirm_text
    )


@router.get("/{doc_id}/timeline")
async def get_timeline(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Any = Depends(get_db),
    storage: ObjectStorage = Depends(get_storage),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> list[dict[str, Any]]:
    return await _svc(db, storage, cfg, reg, vault, audit).get_timeline(doc_id, user)
