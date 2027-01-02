"""backend/app/routers/users.py - institution user management (6.3.2)."""
import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..core.security import make_password_hasher, validate_password_policy
from ..db.base import Database
from ..deps import get_audit, get_current_user, get_db, get_settings
from ..services.audit_service import AuditService
from ..services.auth_service import shape_user_out

router = APIRouter(prefix="/api/v1/users", tags=["users"])

EmailAddress = Annotated[str, Field(min_length=5, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")]


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UserCreateRequest(Base):
    institution_id: str | None = None
    email: EmailAddress
    display_name: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=12, max_length=128)
    role: Literal["inst_admin", "officer", "staff", "auditor"]
    officer_role: str | None = None


class UserPatchRequest(Base):
    display_name: str | None = Field(default=None, min_length=2, max_length=80)
    role: Literal["inst_admin", "officer", "staff", "auditor"] | None = None
    officer_role: str | None = None
    is_active: bool | None = None


def _check_manage(user: dict[str, Any]) -> bool:
    if "user.manage_all" in user["permissions"]:
        return True
    if "user.manage_own" in user["permissions"]:
        if user["institution_status"] != "approved":
            raise ApiError("INSTITUTION_NOT_APPROVED", "Your institution must be approved before you can manage people.")
        return False
    raise ApiError("FORBIDDEN", "Missing user management permission.")


async def _user_out(db: Database, user_id: str) -> dict[str, Any]:
    row = await db.fetch_one(
        "SELECT u.id, u.institution_id, u.email, u.display_name, u.role, u.officer_role, "
        "u.is_active, u.last_login_at, i.slug AS institution_slug, i.name AS institution_name, "
        "i.status AS institution_status FROM users u JOIN institutions i ON i.id = u.institution_id "
        "WHERE u.id = ?",
        (user_id,),
    )
    assert row is not None
    return shape_user_out(row)


async def _editable(db: Database, user: dict[str, Any], user_id: str) -> dict[str, Any]:
    """The account to change, if this administrator may change it."""
    can_all = _check_manage(user)
    target = await db.fetch_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if target is None or (not can_all and target["institution_id"] != user["institution_id"]):
        raise ApiError("NOT_FOUND", "User not found.")
    if target["role"] == "platform_admin":
        raise ApiError("CONFLICT", "The platform administrator account cannot be changed here.")
    return target


async def _keep_one_admin(db: Database, target: dict[str, Any]) -> None:
    if target["role"] != "inst_admin" or not target["is_active"]:
        return
    cnt = await db.fetch_one(
        "SELECT COUNT(*) AS c FROM users WHERE institution_id = ? AND role = 'inst_admin' AND is_active = 1",
        (target["institution_id"],),
    )
    if int((cnt or {})["c"]) <= 1:
        raise ApiError("CONFLICT", "An institution must keep at least one active administrator.")


async def _check_officer_role(db: Database, institution_id: str, role: str, officer_role: str | None) -> None:
    inst = await db.fetch_one("SELECT officer_roles_json FROM institutions WHERE id = ?", (institution_id,))
    if inst is None:
        raise ApiError("NOT_FOUND", "Institution not found.")
    if role == "officer":
        allowed = json.loads(inst["officer_roles_json"])
        if officer_role not in allowed:
            raise ApiError("VALIDATION_ERROR", f"Officer role must be one of {allowed}.")
    elif officer_role is not None:
        raise ApiError("VALIDATION_ERROR", "officer_role is only valid when role='officer'.")


@router.get("")
async def list_users(
    institution_id: str | None = None,
    role: str | None = None,
    q: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    can_all = _check_manage(user)
    clauses: list[str] = []
    params: list[Any] = []
    if not can_all:
        clauses.append("u.institution_id = ?")
        params.append(user["institution_id"])
    elif institution_id:
        clauses.append("u.institution_id = ?")
        params.append(institution_id)
    if role:
        clauses.append("u.role = ?")
        params.append(role)
    if q:
        clauses.append("(LOWER(u.display_name) LIKE ? OR LOWER(u.email) LIKE ?)")
        like = f"%{q.lower()}%"
        params.extend([like, like])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total_row = await db.fetch_one(f"SELECT COUNT(*) AS c FROM users u {where}", params)
    rows = await db.fetch_all(
        f"SELECT u.id, u.institution_id, u.email, u.display_name, u.role, u.officer_role, "
        f"u.is_active, u.last_login_at, i.slug AS institution_slug, i.name AS institution_name, "
        f"i.status AS institution_status FROM users u JOIN institutions i ON i.id = u.institution_id "
        f"{where} ORDER BY u.created_at DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    # Officer positions are set per institution, so they are known only when the list is for one
    scope = institution_id if can_all else user["institution_id"]
    inst = await db.fetch_one("SELECT officer_roles_json FROM institutions WHERE id = ?", (scope,)) if scope else None
    return {
        "officer_roles": json.loads(inst["officer_roles_json"]) if inst else None,
        "items": [shape_user_out(r) for r in rows],
        "total": int((total_row or {})["c"]),
        "limit": limit,
        "offset": offset,
    }


@router.post("", status_code=201)
async def create_user(
    body: UserCreateRequest,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    can_all = _check_manage(user)
    target_inst_id = body.institution_id if (can_all and body.institution_id) else user["institution_id"]
    if not can_all and body.institution_id and body.institution_id != user["institution_id"]:
        raise ApiError("FORBIDDEN_CROSS_INSTITUTION", "Cannot create users in another institution.")

    await _check_officer_role(db, target_inst_id, body.role, body.officer_role)

    pw_err = validate_password_policy(body.password, str(body.email), cfg.password_min_length)
    if pw_err:
        raise ApiError("VALIDATION_ERROR", pw_err)
    if await db.fetch_one("SELECT id FROM users WHERE email = ?", (str(body.email),)):
        raise ApiError("CONFLICT", "An account with this email already exists.", {"field": "email"})

    ph = make_password_hasher(1, 8192, 1) if cfg.app_env == "test" else make_password_hasher(3, 65536, 4)
    uid = new_id()
    now = utc_now_iso()
    await db.execute(
        "INSERT INTO users (id, institution_id, email, display_name, password_hash, role, officer_role, "
        "is_active, must_change_password, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)",
        (uid, target_inst_id, str(body.email), body.display_name, ph.hash(body.password), body.role, body.officer_role, now, now),
    )
    await audit.append(
        "user.created",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="user",
        entity_id=uid,
        payload={"role": body.role, "officer_role": body.officer_role},
    )
    return await _user_out(db, uid)


@router.patch("/{user_id}")
async def update_user(
    user_id: str,
    body: UserPatchRequest,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    """Change a name or role, or let a deactivated person sign in again."""
    target = await _editable(db, user, user_id)
    role = body.role or str(target["role"])
    officer_role = (body.officer_role or target["officer_role"]) if role == "officer" else body.officer_role
    await _check_officer_role(db, target["institution_id"], role, officer_role)
    active = bool(target["is_active"]) if body.is_active is None else body.is_active
    if role != "inst_admin" or not active:
        await _keep_one_admin(db, target)
    await db.execute(
        "UPDATE users SET display_name = ?, role = ?, officer_role = ?, is_active = ?, updated_at = ? WHERE id = ?",
        (body.display_name or target["display_name"], role, officer_role, int(active), utc_now_iso(), user_id),
    )
    await audit.append(
        "user.updated",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="user",
        entity_id=user_id,
        payload={"role": role, "officer_role": officer_role, "is_active": active},
    )
    return await _user_out(db, user_id)


@router.post("/{user_id}/deactivate")
async def deactivate_user(
    user_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    await _keep_one_admin(db, await _editable(db, user, user_id))
    now = utc_now_iso()
    await db.execute("UPDATE users SET is_active = 0, updated_at = ? WHERE id = ?", (now, user_id))
    await audit.append(
        "user.deactivated",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="user",
        entity_id=user_id,
    )
    return await _user_out(db, user_id)
