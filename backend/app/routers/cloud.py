"""backend/app/routers/cloud.py - Cloud Status page endpoints (E5)."""
from typing import Any

from fastapi import APIRouter, Depends, Request
from pqdx_core.algorithms import AlgorithmRegistry

from ..cloud.client import CloudClient
from ..config import Settings
from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_audit, get_db, get_registry, get_settings, require
from ..services.audit_service import AuditService
from ..services.cloud_service import check_integrity

router = APIRouter(prefix="/api/v1", tags=["cloud"])

PINGS = 10


@router.get("/cloud/status")
async def cloud_mode(cfg: Settings = Depends(get_settings)) -> dict[str, Any]:
    return {
        "configured": cfg.uses_cloud,
        "storage_backend": cfg.storage_backend,
        "db_backend": cfg.db_backend,
        "mode": "cloud" if cfg.uses_cloud else "local-only",
    }


@router.get("/admin/cloud/usage")
async def cloud_usage(
    _user: dict[str, Any] = Depends(require("key.admin")),
    cfg: Settings = Depends(get_settings),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Packages the database knows about, including private copies made by re-encryption."""
    row = await db.fetch_one(
        "SELECT (SELECT COUNT(*) FROM documents WHERE package_object_key IS NOT NULL) AS documents, "
        "(SELECT COUNT(DISTINCT package_object_key) FROM key_wraps WHERE package_object_key IS NOT NULL) AS copies, "
        "(SELECT COALESCE(SUM(package_size_bytes), 0) FROM documents) AS package_bytes"
    )
    assert row is not None
    return {
        "worker_url": cfg.cloud_worker_url or None,
        "object_count": int(row["documents"]) + int(row["copies"]),
        "package_bytes": int(row["package_bytes"]),
    }


@router.post("/admin/cloud/ping")
async def cloud_ping(
    request: Request,
    _user: dict[str, Any] = Depends(require("key.admin")),
) -> dict[str, list[float]]:
    cloud: CloudClient | None = request.app.state.cloud
    if cloud is None:
        raise ApiError("CONFLICT", "Cloud mode is off.")
    return {"latencies_ms": [await cloud.health_ms() for _ in range(PINGS)]}


@router.post("/admin/cloud/integrity-check")
async def cloud_integrity_check(
    user: dict[str, Any] = Depends(require("key.admin")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    checks = await check_integrity(db, reg, audit)
    await audit.append(
        "cloud.integrity_checked",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="cloud",
        payload={name: c["status"] for name, c in checks.items()},
    )
    return checks
