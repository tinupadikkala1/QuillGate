"""backend/app/routers/dashboard.py - dashboard summary, alerts (C13), and system info (C10)."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_audit, get_current_user, get_db, get_registry, get_settings, get_vault, require
from ..services.audit_service import AuditService
from ..services.key_vault import KeyVault
from ..services.maintenance_worker import run_maintenance_sweep

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard/summary")
async def dashboard_summary(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    inst_id = user["institution_id"]
    inbox_row = await db.fetch_one(
        "SELECT COUNT(*) AS c FROM document_recipients WHERE recipient_institution_id = ? AND status = 'DELIVERED'",
        (inst_id,),
    )
    outbox_row = await db.fetch_one(
        "SELECT COUNT(*) AS c FROM documents WHERE sender_institution_id = ?",
        (inst_id,),
    )
    keys_row = await db.fetch_one(
        "SELECT COUNT(*) AS c FROM keys WHERE institution_id = ? AND status = 'active'",
        (inst_id,),
    )
    alerts_row = await db.fetch_one(
        "SELECT COUNT(*) AS c FROM alerts WHERE (institution_id = ? OR (institution_id IS NULL AND ? = 'platform_admin')) "
        "AND acknowledged_at IS NULL",
        (inst_id, user["role"]),
    )
    epoch_row = await db.fetch_one(
        "SELECT epoch_no, last_seq, sealed_at FROM audit_epochs ORDER BY epoch_no DESC LIMIT 1"
    )
    audit_max = await db.fetch_one("SELECT MAX(seq) AS max_seq FROM audit_log")
    sealed_to = int(epoch_row["last_seq"]) if epoch_row else 0
    pending_audit = max(0, int((audit_max or {}).get("max_seq") or 0) - sealed_to)

    alerts = await db.fetch_all(
        "SELECT id, severity, kind, message, detail_json, created_at, acknowledged_at "
        "FROM alerts WHERE (institution_id = ? OR (institution_id IS NULL AND ? = 'platform_admin')) "
        "ORDER BY acknowledged_at IS NOT NULL ASC, created_at DESC LIMIT 10",
        (inst_id, user["role"]),
    )
    return {
        "cards": {
            "inbox_new": int((inbox_row or {})["c"]),
            "outbox_total": int((outbox_row or {})["c"]),
            "active_keys": int((keys_row or {})["c"]),
            "unack_alerts": int((alerts_row or {})["c"]),
            "sealed_epochs": int(epoch_row["epoch_no"]) if epoch_row else 0,
            "pending_audit": pending_audit,
        },
        "alerts": [
            {
                "id": a["id"],
                "severity": a["severity"],
                "kind": a["kind"],
                "message": a["message"],
                "detail": json.loads(a["detail_json"]),
                "created_at": a["created_at"],
                "acknowledged_at": a["acknowledged_at"],
            }
            for a in alerts
        ],
    }


@router.get("/alerts")
async def list_alerts(
    acknowledged: bool | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: dict[str, Any] = Depends(require("alerts.view_own")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    clauses = ["(institution_id = ? OR (institution_id IS NULL AND ? = 'platform_admin'))"]
    params: list[Any] = [user["institution_id"], user["role"]]
    if acknowledged is True:
        clauses.append("acknowledged_at IS NOT NULL")
    elif acknowledged is False:
        clauses.append("acknowledged_at IS NULL")
    where = "WHERE " + " AND ".join(clauses)
    total_row = await db.fetch_one(f"SELECT COUNT(*) AS c FROM alerts {where}", params)
    rows = await db.fetch_all(
        f"SELECT id, severity, kind, message, detail_json, created_at, acknowledged_at "
        f"FROM alerts {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    items = [
        {
            "id": r["id"],
            "severity": r["severity"],
            "kind": r["kind"],
            "message": r["message"],
            "detail": json.loads(r["detail_json"]),
            "created_at": r["created_at"],
            "acknowledged_at": r["acknowledged_at"],
        }
        for r in rows
    ]
    return {"items": items, "total": int((total_row or {})["c"]), "limit": limit, "offset": offset}


@router.post("/alerts/{alert_id}/ack")
async def acknowledge_alert(
    alert_id: str,
    user: dict[str, Any] = Depends(require("alerts.view_own")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    row = await db.fetch_one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    if row is None:
        raise ApiError("NOT_FOUND", "Alert not found.")
    if row["institution_id"] is None and user["role"] != "platform_admin":
        raise ApiError("NOT_FOUND", "Alert not found.")
    if row["institution_id"] is not None and row["institution_id"] != user["institution_id"] and user["role"] != "platform_admin":
        raise ApiError("NOT_FOUND", "Alert not found.")
    now = utc_now_iso()
    await db.execute(
        "UPDATE alerts SET acknowledged_at = ?, acknowledged_by_user_id = ? WHERE id = ?",
        (now, user["id"], alert_id),
    )
    return {
        "id": row["id"],
        "severity": row["severity"],
        "kind": row["kind"],
        "message": row["message"],
        "detail": json.loads(row["detail_json"]),
        "created_at": row["created_at"],
        "acknowledged_at": now,
    }


@router.get("/admin/system/info")
async def system_info(
    _user: dict[str, Any] = Depends(require("key.admin")),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    pol = await db.fetch_one("SELECT version FROM policies ORDER BY version DESC LIMIT 1")
    return {
        "app_version": "1.1.0",
        "demo_mode": cfg.demo_mode,
        "db_backend": cfg.db_backend,
        "storage_backend": cfg.storage_backend,
        "liboqs_version": reg.liboqs_version or "classical-only",
        "enabled_kem": reg.enabled_kem_names(),
        "enabled_sig": reg.enabled_sig_names(),
        "policy_version": int(pol["version"]) if pol else 0,
        "max_upload_bytes": cfg.max_upload_bytes,
    }


@router.post("/admin/maintenance/run")
async def trigger_maintenance_sweep(
    _user: dict[str, Any] = Depends(require("audit.seal")),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    db: Database = Depends(get_db),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await run_maintenance_sweep(db, cfg, reg, vault, audit)
