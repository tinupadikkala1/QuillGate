"""backend/app/services/maintenance_worker.py - background maintenance sweep for expiring keys and A9 audit epoch sealing."""
import json
from datetime import timedelta
from typing import Any

from pqdx_core.algorithms import AlgorithmRegistry

from ..config import Settings
from ..core.clock import utc_now, utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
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
) -> dict[str, Any]:
    """Run one idempotent maintenance sweep: flag expiring keys and seal pending audit epochs."""
    now_dt = utc_now()
    now_iso = utc_now_iso()
    horizon_iso = (now_dt + timedelta(days=expiry_warning_days)).isoformat().replace("+00:00", "Z")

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

    st = await epoch_svc.status()
    return {
        "checked_at": now_iso,
        "expiry_warning_days": expiry_warning_days,
        "expiring_keys_flagged": len(flagged_keys),
        "flagged_key_ids": flagged_keys,
        "epochs_sealed": epochs_sealed,
        "pending_audit_after": st["pending_entries"],
        "seal_error": seal_error,
    }
