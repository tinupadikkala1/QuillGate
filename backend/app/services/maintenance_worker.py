"""backend/app/services/maintenance_worker.py - background maintenance sweep for expiring keys, A9 audit epochs, and A2 archival seal renewal."""
import asyncio
import json
from datetime import timedelta
from typing import Any

from pqdx_core.algorithms import AlgorithmRegistry

from ..config import Settings
from ..core.clock import utc_now, utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from .archival_seal_service import append_archival_seal
from .audit_epoch_service import AuditEpochService
from .audit_service import AuditService
from .key_vault import KeyVault


async def run_maintenance_sweep(
    db: Database,
    cfg: Settings,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
    *,
    expiry_warning_days: int = 30,
    seal_renewal_days: int | None = None,
) -> dict[str, Any]:
    """Run one idempotent maintenance sweep: flag expiring keys, seal A9 epochs, and renew due A2 SLH-DSA archival seals."""
    now_dt = utc_now()
    now_iso = utc_now_iso()
    horizon_iso = (now_dt + timedelta(days=expiry_warning_days)).isoformat().replace("+00:00", "Z")
    renewal_days = seal_renewal_days if seal_renewal_days is not None else cfg.seal_renewal_window_days
    stale_iso = (now_dt - timedelta(days=renewal_days)).isoformat().replace("+00:00", "Z")

    # 1. Flag active keys expiring within expiry_warning_days (deduplicated by unacknowledged alert)
    expiring_rows = await db.fetch_all(
        "SELECT id, institution_id, algorithm, purpose, valid_until FROM keys "
        "WHERE status = 'active' AND valid_until <= ?",
        (horizon_iso,),
    )
    flagged_keys: list[str] = []
    for k in expiring_rows:
        existing = await db.fetch_one(
            "SELECT id FROM alerts WHERE kind = 'KEY_EXPIRING' AND acknowledged_at IS NULL "
            "AND detail_json LIKE ?",
            (f'%"{k["id"]}"%',),
        )
        if existing is not None:
            continue
        await db.execute(
            "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
            "VALUES (?, ?, 'warning', 'KEY_EXPIRING', ?, ?, ?)",
            (
                new_id(),
                k["institution_id"],
                f"Active {k['purpose']} key ({k['algorithm']}) expires on {k['valid_until'][:10]}.",
                json.dumps({"key_id": k["id"], "algorithm": k["algorithm"], "valid_until": k["valid_until"]}),
                now_iso,
            ),
        )
        flagged_keys.append(k["id"])

    # 2. Seal pending audit log entries into an A9 epoch if any are pending
    epoch_svc = AuditEpochService(db, cfg, reg, vault, audit)
    epochs_sealed = 0
    seal_error: str | None = None
    try:
        res = await epoch_svc.seal("worker")
        epochs_sealed = len(res.get("sealed", []))
    except ApiError as exc:
        if exc.code != "NOTHING_TO_SEAL":
            seal_error = exc.message

    # 3. Renew due A2 SLH-DSA-SHA2-128s archival seals
    renewed_doc_ids: list[str] = []
    seal_renewal_error: str | None = None
    if "SLH-DSA-SHA2-128s" in reg.enabled_sig_names():
        sealed_docs = await db.fetch_all(
            "SELECT d.* FROM documents d JOIN evidence_records e ON e.document_id = d.id WHERE d.status = 'SENT'"
        )
        for doc in sealed_docs:
            latest = await db.fetch_one(
                "SELECT s.sealed_at, k.valid_until AS key_valid_until "
                "FROM archival_seals s JOIN keys k ON k.id = s.key_id "
                "WHERE s.document_id = ? ORDER BY s.seq DESC LIMIT 1",
                (doc["id"],),
            )
            due = (
                latest is None
                or str(latest["sealed_at"]) <= stale_iso
                or str(latest["key_valid_until"]) <= horizon_iso
            )
            if not due:
                continue
            try:
                await append_archival_seal(db, reg, vault, audit, doc, actor_user_id=None, trigger="worker")
                renewed_doc_ids.append(str(doc["id"]))
            except ApiError as exc:
                seal_renewal_error = exc.message
                break

    st = await epoch_svc.status()
    return {
        "checked_at": now_iso,
        "expiry_warning_days": expiry_warning_days,
        "seal_renewal_window_days": renewal_days,
        "expiring_keys_flagged": len(flagged_keys),
        "flagged_key_ids": flagged_keys,
        "epochs_sealed": epochs_sealed,
        "seals_renewed": len(renewed_doc_ids),
        "renewed_document_ids": renewed_doc_ids,
        "pending_audit_after": st["pending_entries"],
        "seal_error": seal_error,
        "seal_renewal_error": seal_renewal_error,
    }


async def run_maintenance_loop(
    db: Database,
    cfg: Settings,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
    interval_seconds: int,
) -> None:
    """Optional periodic scheduler loop started by app lifespan when MAINTENANCE_INTERVAL_SECONDS > 0."""
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await run_maintenance_sweep(db, cfg, reg, vault, audit)
        except asyncio.CancelledError:
            raise
        except Exception:
            continue
