"""backend/app/routers/audit.py - audit log (C9) and epoch seals (A9) endpoints (6.3.10, 6.3.12)."""
import json
import time
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.bundle import verify_audit_proof_checks
from pqdx_core.canonical import b64u_decode
from pydantic import BaseModel, ConfigDict

from ..config import Settings
from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_audit, get_current_user, get_db, get_registry, get_settings, get_vault, require
from ..services.audit_epoch_service import AuditEpochService
from ..services.audit_service import AuditService
from ..services.key_service import PLATFORM_INST_ID
from ..services.key_vault import KeyVault

router = APIRouter(prefix="/api/v1", tags=["audit"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class VerifyAuditProofIn(Base):
    proof: dict[str, Any]


def _epoch_svc(
    db: Database,
    cfg: Settings,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
) -> AuditEpochService:
    return AuditEpochService(db, cfg, reg, vault, audit)


def _check_audit_view(user: dict[str, Any]) -> bool:
    if "audit.view_all" in user["permissions"]:
        return True
    if "audit.view_own" in user["permissions"]:
        return False
    raise ApiError("FORBIDDEN", "Missing audit view permission.")


@router.get("/audit")
async def list_audit(
    event_type: str | None = None,
    entity_id: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    can_all = _check_audit_view(user)
    clauses: list[str] = []
    params: list[Any] = []
    if not can_all:
        clauses.append("actor_institution_id = ?")
        params.append(user["institution_id"])
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if entity_id:
        clauses.append("entity_id = ?")
        params.append(entity_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total_row = await db.fetch_one(f"SELECT COUNT(*) AS c FROM audit_log {where}", params)
    rows = await db.fetch_all(
        f"SELECT a.seq, a.ts, a.actor_user_id, a.actor_institution_id, a.event_type, "
        f"a.entity_type, a.entity_id, a.payload_json, a.prev_hash_hex, a.entry_hash_hex, "
        f"(SELECT e.epoch_no FROM audit_epochs e WHERE e.first_seq <= a.seq AND e.last_seq >= a.seq LIMIT 1) AS epoch_no "
        f"FROM audit_log a {where} ORDER BY a.seq DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    items = [
        {
            "seq": int(r["seq"]),
            "ts": r["ts"],
            "actor_user_id": r["actor_user_id"],
            "actor_institution_id": r["actor_institution_id"],
            "event_type": r["event_type"],
            "entity_type": r["entity_type"],
            "entity_id": r["entity_id"],
            "payload": json.loads(r["payload_json"]),
            "prev_hash_hex": r["prev_hash_hex"],
            "entry_hash_hex": r["entry_hash_hex"],
            "epoch_no": int(r["epoch_no"]) if r["epoch_no"] is not None else None,
        }
        for r in rows
    ]
    return {"items": items, "total": int((total_row or {})["c"]), "limit": limit, "offset": offset}


@router.get("/audit/verify")
async def verify_audit_chain(
    from_seq: int = Query(default=1, ge=1),
    to_seq: int | None = None,
    user: dict[str, Any] = Depends(require("audit.verify")),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    t0 = time.perf_counter()
    res = await audit.verify_chain(from_seq=from_seq, to_seq=to_seq)
    dur = round((time.perf_counter() - t0) * 1000, 2)
    await audit.append(
        "audit.integrity_checked",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="audit_log",
        payload={"ok": bool(res["ok"]), "checked": int(res["checked"])},
    )
    return {**res, "duration_ms": dur}


@router.get("/audit/export")
async def export_audit_jsonl(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Response:
    can_all = _check_audit_view(user)
    if can_all:
        rows = await db.fetch_all("SELECT * FROM audit_log ORDER BY seq ASC")
    else:
        rows = await db.fetch_all(
            "SELECT * FROM audit_log WHERE actor_institution_id = ? ORDER BY seq ASC",
            (user["institution_id"],),
        )
    lines = [
        json.dumps(
            {
                "seq": int(r["seq"]),
                "id": r["id"],
                "ts": r["ts"],
                "event_type": r["event_type"],
                "entity_type": r["entity_type"],
                "entity_id": r["entity_id"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash_hex": r["prev_hash_hex"],
                "entry_hash_hex": r["entry_hash_hex"],
            }
        )
        for r in rows
    ]
    return Response(
        content="\n".join(lines),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="audit-log.jsonl"'},
    )


# --- A9: epoch seals (static routes BEFORE /audit/epochs/{epoch_no}) ---
@router.get("/audit/epochs/status")
async def epoch_status(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    _check_audit_view(user)
    return await _epoch_svc(db, cfg, reg, vault, audit).status()


@router.post("/audit/epochs/seal", status_code=201)
async def seal_epoch_now(
    _user: dict[str, Any] = Depends(require("audit.seal")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _epoch_svc(db, cfg, reg, vault, audit).seal("manual")


@router.get("/audit/epochs/proof")
async def get_epoch_proof(
    seq: int = Query(..., ge=1),
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    _check_audit_view(user)
    return await _epoch_svc(db, cfg, reg, vault, audit).get_proof_for_seq(seq)


@router.get("/audit/epochs/verify")
async def verify_epochs(
    _user: dict[str, Any] = Depends(require("audit.verify")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _epoch_svc(db, cfg, reg, vault, audit).verify_all_epochs()


@router.get("/audit/epochs")
async def list_epochs(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    _check_audit_view(user)
    return await _epoch_svc(db, cfg, reg, vault, audit).list_epochs(limit, offset)


@router.post("/public/verify-audit-proof")
async def public_verify_audit_proof(
    body: VerifyAuditProofIn,
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    admin = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u, fingerprint_hex FROM keys "
        "WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if admin is None:
        raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
    admin_pk = b64u_decode(admin["public_key_b64u"])
    verdict, checks = verify_audit_proof_checks(
        reg,
        body.proof,
        trusted_admin_fingerprint_hex=admin["fingerprint_hex"],
        admin_public_key_bytes=admin_pk,
        admin_key_id=admin["id"],
        admin_algorithm=admin["algorithm"],
    )
    return {"verdict": verdict, "checks": [c.to_dict() for c in checks]}
