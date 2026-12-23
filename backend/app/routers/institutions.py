"""backend/app/routers/institutions.py - institutions and send-permissions matrix (6.3.2)."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, EmailStr, Field

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..db.base import Database, Stmt
from ..deps import get_audit, get_current_user, get_db, require
from ..services.audit_service import AuditService
from ..services.key_service import PLATFORM_INST_ID

router = APIRouter(prefix="/api/v1", tags=["institutions"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReviewRequest(Base):
    note: str | None = None


class InstitutionMePatch(Base):
    officer_roles: list[str] | None = None
    contact_email: EmailStr | None = None


class SendPermissionItem(Base):
    sender_institution_id: str
    recipient_institution_id: str
    allowed: bool


class SendPermissionsPut(Base):
    items: list[SendPermissionItem] = Field(min_length=1, max_length=400)


async def _shape_inst(db: Database, row: dict[str, Any]) -> dict[str, Any]:
    counts = await db.fetch_one(
        "SELECT SUM(CASE WHEN status = 'active' AND is_standby = 0 THEN 1 ELSE 0 END) AS active_keys, "
        "SUM(CASE WHEN status = 'active' AND is_standby = 1 THEN 1 ELSE 0 END) AS standby_keys "
        "FROM keys WHERE institution_id = ?",
        (row["id"],),
    )
    return {
        "id": row["id"],
        "slug": row["slug"],
        "name": row["name"],
        "institution_type": row["institution_type"],
        "contact_email": row["contact_email"],
        "officer_roles": json.loads(row["officer_roles_json"]),
        "status": row["status"],
        "review_note": row["review_note"],
        "created_at": row["created_at"],
        "reviewed_at": row["reviewed_at"],
        "key_summary": {
            "active_keys": int((counts or {}).get("active_keys") or 0),
            "standby_keys": int((counts or {}).get("standby_keys") or 0),
        },
    }


@router.get("/institutions")
async def list_institutions(
    status: str | None = None,
    q: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _user: dict[str, Any] = Depends(require("institution.view_all")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if q:
        clauses.append("(LOWER(name) LIKE ? OR LOWER(slug) LIKE ?)")
        like = f"%{q.lower()}%"
        params.extend([like, like])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total_row = await db.fetch_one(f"SELECT COUNT(*) AS c FROM institutions {where}", params)
    rows = await db.fetch_all(
        f"SELECT id, slug, name, institution_type, contact_email, officer_roles_json, status, "
        f"review_note, created_at, reviewed_at FROM institutions {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    items = [await _shape_inst(db, r) for r in rows]
    return {"items": items, "total": int((total_row or {})["c"]), "limit": limit, "offset": offset}


@router.get("/institutions/directory")
async def institutions_directory(
    q: str | None = None,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    params: list[Any] = [user["institution_id"], PLATFORM_INST_ID]
    extra = ""
    if q:
        extra = "AND (LOWER(name) LIKE ? OR LOWER(slug) LIKE ?)"
        like = f"%{q.lower()}%"
        params.extend([like, like])
    rows = await db.fetch_all(
        f"SELECT id, slug, name, institution_type FROM institutions "
        f"WHERE status = 'approved' AND id <> ? AND id <> ? {extra} ORDER BY name ASC",
        params,
    )
    out: list[dict[str, Any]] = []
    for r in rows:
        kem = await db.fetch_one(
            "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'kem' AND status = 'active' LIMIT 1",
            (r["id"],),
        )
        sig = await db.fetch_one(
            "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'sig' AND status = 'active' LIMIT 1",
            (r["id"],),
        )
        out.append(
            {
                "id": r["id"],
                "slug": r["slug"],
                "name": r["name"],
                "institution_type": r["institution_type"],
                "usable_kem": kem is not None,
                "usable_sig": sig is not None,
            }
        )
    return out


async def _transition_inst(
    inst_id: str,
    *,
    allowed_from: set[str],
    to_status: str,
    require_note: bool,
    note: str | None,
    event_type: str,
    reviewer: dict[str, Any],
    db: Database,
    audit: AuditService,
) -> dict[str, Any]:
    if inst_id == PLATFORM_INST_ID:
        raise ApiError("INVALID_STATE", "The platform institution cannot be changed.")
    if require_note and (not note or len(note.strip()) < 3):
        raise ApiError("VALIDATION_ERROR", "A review note of at least 3 characters is required.")
    row = await db.fetch_one(
        "SELECT id, slug, name, institution_type, contact_email, officer_roles_json, status, "
        "review_note, created_at, reviewed_at FROM institutions WHERE id = ?",
        (inst_id,),
    )
    if row is None:
        raise ApiError("NOT_FOUND", "Institution not found.")
    if row["status"] not in allowed_from:
        raise ApiError(
            "INVALID_STATE",
            f"Cannot transition from {row['status']} to {to_status}.",
            {"from": row["status"], "to": to_status},
        )
    now = utc_now_iso()
    await db.execute(
        "UPDATE institutions SET status = ?, review_note = ?, reviewed_at = ?, reviewed_by_user_id = ? WHERE id = ?",
        (to_status, note.strip() if note else None, now, reviewer["id"], inst_id),
    )
    await audit.append(
        event_type,
        actor_user_id=reviewer["id"],
        actor_institution_id=reviewer["institution_id"],
        entity_type="institution",
        entity_id=inst_id,
        payload={"from": row["status"], "to": to_status},
    )
    updated = await db.fetch_one(
        "SELECT id, slug, name, institution_type, contact_email, officer_roles_json, status, "
        "review_note, created_at, reviewed_at FROM institutions WHERE id = ?",
        (inst_id,),
    )
    assert updated is not None
    return await _shape_inst(db, updated)


@router.post("/institutions/{inst_id}/approve")
async def approve_institution(
    inst_id: str,
    body: ReviewRequest,
    user: dict[str, Any] = Depends(require("institution.review")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _transition_inst(
        inst_id,
        allowed_from={"pending"},
        to_status="approved",
        require_note=False,
        note=body.note,
        event_type="institution.approved",
        reviewer=user,
        db=db,
        audit=audit,
    )


@router.post("/institutions/{inst_id}/reject")
async def reject_institution(
    inst_id: str,
    body: ReviewRequest,
    user: dict[str, Any] = Depends(require("institution.review")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _transition_inst(
        inst_id,
        allowed_from={"pending"},
        to_status="rejected",
        require_note=True,
        note=body.note,
        event_type="institution.rejected",
        reviewer=user,
        db=db,
        audit=audit,
    )


@router.post("/institutions/{inst_id}/suspend")
async def suspend_institution(
    inst_id: str,
    body: ReviewRequest,
    user: dict[str, Any] = Depends(require("institution.review")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _transition_inst(
        inst_id,
        allowed_from={"approved"},
        to_status="suspended",
        require_note=True,
        note=body.note,
        event_type="institution.suspended",
        reviewer=user,
        db=db,
        audit=audit,
    )


@router.post("/institutions/{inst_id}/reinstate")
async def reinstate_institution(
    inst_id: str,
    body: ReviewRequest,
    user: dict[str, Any] = Depends(require("institution.review")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _transition_inst(
        inst_id,
        allowed_from={"suspended"},
        to_status="approved",
        require_note=False,
        note=body.note,
        event_type="institution.reinstated",
        reviewer=user,
        db=db,
        audit=audit,
    )


@router.get("/send-permissions")
async def get_send_permissions(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    if "send_permission.manage" in user["permissions"]:
        rows = await db.fetch_all(
            "SELECT sender_institution_id, recipient_institution_id, allowed FROM send_permissions"
        )
    else:
        rows = await db.fetch_all(
            "SELECT sender_institution_id, recipient_institution_id, allowed FROM send_permissions "
            "WHERE sender_institution_id = ?",
            (user["institution_id"],),
        )
    return [
        {
            "sender_institution_id": r["sender_institution_id"],
            "recipient_institution_id": r["recipient_institution_id"],
            "allowed": bool(r["allowed"]),
        }
        for r in rows
    ]


@router.put("/send-permissions")
async def put_send_permissions(
    body: SendPermissionsPut,
    user: dict[str, Any] = Depends(require("send_permission.manage")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> list[dict[str, Any]]:
    now = utc_now_iso()
    stmts: list[Stmt] = []
    for item in body.items:
        if item.sender_institution_id == item.recipient_institution_id:
            raise ApiError("VALIDATION_ERROR", "Sender and recipient cannot be the same institution.")
        stmts.append(
            Stmt(
                "INSERT INTO send_permissions (sender_institution_id, recipient_institution_id, allowed, updated_by_user_id, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(sender_institution_id, recipient_institution_id) DO UPDATE SET "
                "allowed = excluded.allowed, updated_by_user_id = excluded.updated_by_user_id, updated_at = excluded.updated_at",
                (item.sender_institution_id, item.recipient_institution_id, 1 if item.allowed else 0, user["id"], now),
            )
        )
    await db.batch(stmts)
    await audit.append(
        "send_permission.changed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="send_permissions",
        payload={"count": len(body.items)},
    )
    return await get_send_permissions(user, db)


@router.post("/send-permissions/allow-all")
async def allow_all_send_permissions(
    user: dict[str, Any] = Depends(require("send_permission.manage")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, int]:
    insts = await db.fetch_all(
        "SELECT id FROM institutions WHERE status = 'approved' AND id <> ?",
        (PLATFORM_INST_ID,),
    )
    now = utc_now_iso()
    stmts: list[Stmt] = []
    for a in insts:
        for b in insts:
            if a["id"] == b["id"]:
                continue
            stmts.append(
                Stmt(
                    "INSERT INTO send_permissions (sender_institution_id, recipient_institution_id, allowed, updated_by_user_id, updated_at) "
                    "VALUES (?, ?, 1, ?, ?) "
                    "ON CONFLICT(sender_institution_id, recipient_institution_id) DO UPDATE SET "
                    "allowed = 1, updated_by_user_id = excluded.updated_by_user_id, updated_at = excluded.updated_at",
                    (a["id"], b["id"], user["id"], now),
                )
            )
    if stmts:
        for i in range(0, len(stmts), 50):
            await db.batch(stmts[i : i + 50])
    await audit.append(
        "send_permission.changed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="send_permissions",
        payload={"action": "allow_all", "updated": len(stmts)},
    )
    return {"updated": len(stmts)}
