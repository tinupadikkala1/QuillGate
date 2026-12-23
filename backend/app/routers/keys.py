"""backend/app/routers/keys.py - key directory, lifecycle, vault unlock/lock, and coverage (6.3.3)."""
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import canonical_json
from pqdx_core.tlog import build_tlog_event

from pydantic import BaseModel, ConfigDict, Field

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database, Stmt
from ..deps import (
    get_audit,
    get_current_user,
    get_db,
    get_registry,
    get_settings,
    get_vault,
    require,
)
from ..services.audit_service import AuditService
from ..services.key_service import PLATFORM_INST_ID, KeyService
from ..services.key_vault import KeyVault

router = APIRouter(prefix="/api/v1", tags=["keys"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GenerateKeyRequest(Base):
    purpose: Literal["kem", "sig", "officer_sig"]
    algorithm: str
    passphrase: str = Field(min_length=12, max_length=128)
    valid_days: int | None = Field(default=None, ge=1, le=1825)
    is_standby: bool = False


class RotateKeyRequest(Base):
    passphrase: str = Field(min_length=12, max_length=128)
    valid_days: int | None = Field(default=None, ge=1, le=1825)


class RevokeKeyRequest(Base):
    reason: Literal[
        "key_compromise",
        "superseded",
        "affiliation_changed",
        "cessation_of_operation",
        "other",
    ]
    note: str | None = None
    effective_at: str | None = None


class UnlockRequest(Base):
    key_ids: list[str] = Field(min_length=1, max_length=20)
    passphrase: str


class LockRequest(Base):
    key_ids: list[str] | None = None


def _make_svc(
    db: Database,
    cfg: Settings,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
) -> KeyService:
    return KeyService(db, cfg, reg, vault, audit)


@router.get("/keys")
async def list_keys(
    institution_id: str | None = None,
    purpose: str | None = None,
    algorithm: str | None = None,
    status: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _user: dict[str, Any] = Depends(require("key.view_directory")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if institution_id:
        clauses.append("k.institution_id = ?")
        params.append(institution_id)
    if purpose:
        clauses.append("k.purpose = ?")
        params.append(purpose)
    if algorithm:
        clauses.append("k.algorithm = ?")
        params.append(algorithm)
    if status:
        clauses.append("k.status = ?")
        params.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total_row = await db.fetch_one(f"SELECT COUNT(*) AS c FROM keys k {where}", params)
    rows = await db.fetch_all(
        f"SELECT k.id, k.institution_id, k.owner_user_id, k.purpose, k.algorithm, k.family, "
        f"k.public_key_b64u, k.fingerprint_hex, k.status, k.is_standby, k.valid_from, k.valid_until, "
        f"k.created_at, k.retired_at, k.supersedes_key_id, k.directory_signature_b64u, k.tlog_leaf_index, "
        f"i.slug AS institution_slug, i.name AS institution_name "
        f"FROM keys k JOIN institutions i ON i.id = k.institution_id {where} "
        f"ORDER BY k.created_at DESC LIMIT ? OFFSET ?",
        [*params, limit, offset],
    )
    svc = _make_svc(db, cfg, reg, vault, audit)
    items = [await svc.shape_key_out(r) for r in rows]
    return {"items": items, "total": int((total_row or {})["c"]), "limit": limit, "offset": offset}


@router.get("/keys/mine")
async def my_keys(
    user: dict[str, Any] = Depends(require("key.view_directory")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> list[dict[str, Any]]:
    if user["role"] == "officer":
        rows = await db.fetch_all(
            "SELECT k.id, k.institution_id, k.owner_user_id, k.purpose, k.algorithm, k.family, "
            "k.public_key_b64u, k.fingerprint_hex, k.status, k.is_standby, k.valid_from, k.valid_until, "
            "k.created_at, k.retired_at, k.supersedes_key_id, k.directory_signature_b64u, k.tlog_leaf_index, "
            "i.slug AS institution_slug, i.name AS institution_name "
            "FROM keys k JOIN institutions i ON i.id = k.institution_id "
            "WHERE k.institution_id = ? AND k.owner_user_id = ? ORDER BY k.created_at DESC",
            (user["institution_id"], user["id"]),
        )
    else:
        rows = await db.fetch_all(
            "SELECT k.id, k.institution_id, k.owner_user_id, k.purpose, k.algorithm, k.family, "
            "k.public_key_b64u, k.fingerprint_hex, k.status, k.is_standby, k.valid_from, k.valid_until, "
            "k.created_at, k.retired_at, k.supersedes_key_id, k.directory_signature_b64u, k.tlog_leaf_index, "
            "i.slug AS institution_slug, i.name AS institution_name "
            "FROM keys k JOIN institutions i ON i.id = k.institution_id "
            "WHERE k.institution_id = ? ORDER BY k.purpose, k.algorithm, k.created_at DESC",
            (user["institution_id"],),
        )
    unlocked = vault.unlocked_key_ids(user["id"])
    svc = _make_svc(db, cfg, reg, vault, audit)
    return [await svc.shape_key_out(r, unlocked) for r in rows]


@router.get("/keys/coverage")
async def key_coverage(
    user: dict[str, Any] = Depends(require("key.view_directory")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> list[dict[str, Any]]:
    svc = _make_svc(db, cfg, reg, vault, audit)
    return await svc.coverage_for_institution(user["institution_id"])


@router.get("/keys/unlocked")
async def list_unlocked(
    user: dict[str, Any] = Depends(get_current_user),
    vault: KeyVault = Depends(get_vault),
) -> list[dict[str, Any]]:
    return [{"key_id": kid, "expires_at": exp} for kid, exp in vault.unlocked_key_ids(user["id"]).items()]


@router.post("/keys/generate", status_code=201)
async def generate_key(
    body: GenerateKeyRequest,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    if user["institution_status"] != "approved":
        raise ApiError("INSTITUTION_NOT_APPROVED", "Your institution must be approved first.")
    if body.purpose == "officer_sig":
        if "key.unlock_own" not in user["permissions"]:
            raise ApiError("FORBIDDEN", "Missing permission to generate officer key.")
        owner_id = user["id"]
    else:
        if "key.manage_own" not in user["permissions"]:
            raise ApiError("FORBIDDEN", "Missing key.manage_own permission.")
        owner_id = None

    svc = _make_svc(db, cfg, reg, vault, audit)
    key_out = await svc.generate_key(
        institution_id=user["institution_id"],
        institution_slug=user["institution_slug"],
        owner_user_id=owner_id,
        created_by_user_id=user["id"],
        purpose=body.purpose,
        algorithm=body.algorithm,
        passphrase=body.passphrase,
        valid_days=body.valid_days,
        is_standby=body.is_standby,
    )
    await svc.issue_status_list()
    return key_out


@router.post("/keys/{key_id}/rotate", status_code=201)
async def rotate_key(
    key_id: str,
    body: RotateKeyRequest,
    user: dict[str, Any] = Depends(require("key.manage_own")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    old = await db.fetch_one(
        "SELECT id, institution_id, owner_user_id, purpose, algorithm, status FROM keys WHERE id = ?",
        (key_id,),
    )
    if old is None or old["institution_id"] != user["institution_id"]:
        raise ApiError("NOT_FOUND", "Key not found.")
    if old["status"] != "active":
        raise ApiError("INVALID_STATE", "Only an active key can be rotated.")
    now = utc_now_iso()
    svc = _make_svc(db, cfg, reg, vault, audit)
    new_key = await svc.generate_key(
        institution_id=user["institution_id"],
        institution_slug=user["institution_slug"],
        owner_user_id=old["owner_user_id"],
        created_by_user_id=user["id"],
        purpose=old["purpose"],
        algorithm=old["algorithm"],
        passphrase=body.passphrase,
        valid_days=body.valid_days,
        supersedes_key_id=old["id"],
        extra_stmts=[Stmt("UPDATE keys SET status = 'retired', retired_at = ? WHERE id = ?", (now, old["id"]))],
        allow_existing=True,
    )
    await svc.issue_status_list()
    return new_key


@router.post("/keys/{key_id}/revoke")
async def revoke_key(
    key_id: str,
    body: RevokeKeyRequest,
    user: dict[str, Any] = Depends(require("key.manage_own")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    old = await db.fetch_one(
        "SELECT id, institution_id, purpose, algorithm, fingerprint_hex, status, valid_from, valid_until "
        "FROM keys WHERE id = ?",
        (key_id,),
    )
    if old is None or old["institution_id"] != user["institution_id"]:
        raise ApiError("NOT_FOUND", "Key not found.")
    if old["status"] == "revoked":
        raise ApiError("INVALID_STATE", "Key is already revoked.")
    now = utc_now_iso()
    eff = now
    if body.reason == "key_compromise" and body.effective_at:
        if old["valid_from"] <= body.effective_at <= now:
            eff = body.effective_at

    svc = _make_svc(db, cfg, reg, vault, audit)
    tlog_event = build_tlog_event(
        event="key_revoked",
        institution_id=old["institution_id"],
        key_id=old["id"],
        fingerprint_hex=old["fingerprint_hex"],
        algorithm=old["algorithm"],
        purpose=old["purpose"],
        valid_until=old["valid_until"],
        supersedes_key_id=None,
        revocation={"reason": body.reason, "effective_at": eff},
        at=now,
    )
    async with svc.tlog_lock:
        _, tlog_stmts = await svc._tlog_append_stmts(tlog_event, old["id"], old["institution_id"])
        stmts = [
            Stmt(
                "INSERT INTO revocations (id, entity_type, entity_id, reason, note, effective_at, revoked_at, revoked_by_user_id) "
                "VALUES (?, 'key', ?, ?, ?, ?, ?, ?)",
                (new_id(), old["id"], body.reason, body.note, eff, now, user["id"]),
            ),
            Stmt("UPDATE keys SET status = 'revoked' WHERE id = ?", (old["id"],)),
            Stmt(
                "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
                "VALUES (?, ?, 'critical', 'KEY_REVOKED', ?, ?, ?)",
                (
                    new_id(),
                    old["institution_id"],
                    f"Key {old['algorithm']} ({old['id'][:8]}) revoked: {body.reason}.",
                    canonical_json({"key_id": old["id"], "reason": body.reason}).decode("utf-8"),
                    now,
                ),
            ),
            *tlog_stmts,
        ]
        await db.batch(stmts)
    await svc.issue_status_list()
    await audit.append(
        "key.revoked",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="key",
        entity_id=old["id"],
        payload={"reason": body.reason, "effective_at": eff},
    )
    return await svc.get_key_out(old["id"])


@router.post("/keys/unlock")
async def unlock_keys(
    body: UnlockRequest,
    user: dict[str, Any] = Depends(require("key.unlock_own")),
    db: Database = Depends(get_db),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    unlocked_out: list[dict[str, Any]] = []
    for kid in body.key_ids:
        row = await db.fetch_one(
            "SELECT id, institution_id, owner_user_id, purpose, key_file_path FROM keys WHERE id = ?",
            (kid,),
        )
        if row is None or row["institution_id"] != user["institution_id"]:
            raise ApiError("NOT_FOUND", "Key not found.")
        if row["purpose"] == "officer_sig" and row["owner_user_id"] != user["id"]:
            raise ApiError("FORBIDDEN", "Officers can only unlock their own keys.")
        try:
            exp = vault.unlock_file(
                scope=user["id"],
                key_id=row["id"],
                rel_path=row["key_file_path"],
                passphrase=body.passphrase,
            )
        except ApiError:
            await audit.append(
                "key.unlock_failed",
                actor_user_id=user["id"],
                actor_institution_id=user["institution_id"],
                entity_type="key",
                entity_id=row["id"],
            )
            raise
        await audit.append(
            "key.unlocked",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="key",
            entity_id=row["id"],
        )
        unlocked_out.append({"key_id": row["id"], "expires_at": exp})
    return {"unlocked": unlocked_out}


@router.post("/keys/lock", status_code=204)
async def lock_keys(
    body: LockRequest,
    user: dict[str, Any] = Depends(require("key.unlock_own")),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> None:
    vault.lock(user["id"], body.key_ids)
    await audit.append(
        "key.locked",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="key",
    )


@router.get("/keys/{key_id}/verify-entry")
async def verify_key_entry(
    key_id: str,
    _user: dict[str, Any] = Depends(require("key.view_directory")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    svc = _make_svc(db, cfg, reg, vault, audit)
    k = await svc.get_key_out(key_id)
    now = utc_now_iso()
    within = k["valid_from"] <= now <= k["valid_until"]
    not_revoked = k["revocation"] is None
    return {
        "key_id": key_id,
        "directory_signature_valid": k["directory_signature_valid"],
        "within_validity": within,
        "not_revoked": not_revoked,
        "tlog_included": k["tlog_leaf_index"] is not None,
    }


@router.get("/public/trust-anchor")
async def public_trust_anchor(db: Database = Depends(get_db)) -> dict[str, Any]:
    admin = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u, fingerprint_hex FROM keys "
        "WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if admin is None:
        raise ApiError("NOT_FOUND", "Platform trust anchor not bootstrapped yet.")
    return {
        "format": "pqdx-trust-anchor/1",
        "algorithm": admin["algorithm"],
        "key_id": admin["id"],
        "public_key_b64u": admin["public_key_b64u"],
        "fingerprint_hex": admin["fingerprint_hex"],
    }


@router.get("/public/key-status-list")
async def public_key_status_list(db: Database = Depends(get_db)) -> dict[str, Any]:
    import json

    row = await db.fetch_one(
        "SELECT list_json, signature_b64u, signing_key_id, issued_at, valid_until "
        "FROM key_status_lists ORDER BY issued_at DESC LIMIT 1"
    )
    if row is None:
        raise ApiError("NOT_FOUND", "No key-status list issued yet.")
    return {
        "list": json.loads(row["list_json"]),
        "signature_b64u": row["signature_b64u"],
        "signing_key_id": row["signing_key_id"],
        "issued_at": row["issued_at"],
        "valid_until": row["valid_until"],
    }
