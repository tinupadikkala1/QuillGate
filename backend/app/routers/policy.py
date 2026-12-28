"""backend/app/routers/policy.py - A1 crypto policy center, versioning, and emergency mode."""
import json
from typing import Any

from fastapi import APIRouter, Depends
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, canonical_json
from pqdx_core.policy_rules import Policy, PolicyError, validate_new_policy
from pqdx_core.profiles import PROFILES, is_profile_enabled
from pqdx_core.signing import ctx_policy, sign_single, verify_single
from pydantic import BaseModel, ConfigDict, Field

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_audit, get_db, get_registry, get_vault, require
from ..services.audit_service import AuditService
from ..services.key_service import PLATFORM_INST_ID
from ..services.key_vault import KeyVault

router = APIRouter(prefix="/api/v1/policy", tags=["policy"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreatePolicyIn(Base):
    allowed_profile_ids: list[int] = Field(min_length=1)
    default_profile_id: int
    min_rank: int = Field(ge=0, le=100)
    emergency_mode: bool = False
    allow_lowering: bool = False
    confirm_text: str | None = None
    reason: str = Field(min_length=3, max_length=500)


class EmergencyIn(Base):
    confirm_text: str
    reason: str = Field(default="Activated lattice emergency mode.", min_length=3, max_length=500)


def _row_to_policy(row: dict[str, Any]) -> Policy:
    return Policy(
        version=int(row["version"]),
        effective_from=row["effective_from"],
        allowed_profile_ids=tuple(int(x) for x in json.loads(row["allowed_profile_ids_json"])),
        default_profile_id=int(row["default_profile_id"]),
        min_rank=int(row["min_rank"]),
        emergency_mode=bool(row["emergency_mode"]),
    )


async def _get_admin_key(db: Database) -> dict[str, Any]:
    row = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u FROM keys "
        "WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if row is None:
        raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
    return row


def _shape_policy(row: dict[str, Any], reg: AlgorithmRegistry, admin_key: dict[str, Any]) -> dict[str, Any]:
    doc_bytes = row["document_json"].encode("utf-8")
    admin_pk = b64u_decode(admin_key["public_key_b64u"])
    sig_ok = verify_single(
        reg,
        admin_key["algorithm"],
        admin_pk,
        row["signature_b64u"],
        b"policy/v2",
        ctx_policy(int(row["version"])),
        doc_bytes,
    )
    allowed_ids = [int(x) for x in json.loads(row["allowed_profile_ids_json"])]
    return {
        "version": int(row["version"]),
        "effective_from": row["effective_from"],
        "created_by_user_id": row["created_by_user_id"],
        "allowed_profile_ids": allowed_ids,
        "allowed_profiles": [PROFILES[pid].name for pid in allowed_ids if pid in PROFILES],
        "default_profile_id": int(row["default_profile_id"]),
        "default_profile_name": PROFILES[int(row["default_profile_id"])].name
        if int(row["default_profile_id"]) in PROFILES
        else str(row["default_profile_id"]),
        "min_rank": int(row["min_rank"]),
        "emergency_mode": bool(row["emergency_mode"]),
        "lowered_min_rank": bool(row["lowered_min_rank"]),
        "reason": row["reason"],
        "signing_key_id": row["signing_key_id"],
        "signature_valid": sig_ok,
    }


def _enabled_profile_ids(reg: AlgorithmRegistry) -> set[int]:
    ek = reg.enabled_kem_names()
    es = reg.enabled_sig_names()
    out: set[int] = set()
    for pid in PROFILES:
        ok, _ = is_profile_enabled(pid, ek, es)
        if ok:
            out.add(pid)
    return out


async def _insert_new_policy(
    *,
    db: Database,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
    user: dict[str, Any],
    allowed_profile_ids: list[int],
    default_profile_id: int,
    min_rank: int,
    emergency_mode: bool,
    allow_lowering: bool,
    confirm_text: str | None,
    reason: str,
) -> dict[str, Any]:
    prev_row = await db.fetch_one("SELECT * FROM policies ORDER BY version DESC LIMIT 1")
    if prev_row is None:
        raise ApiError("INTERNAL_ERROR", "No base policy found. Run platform bootstrap.")
    prev = _row_to_policy(prev_row)
    now = utc_now_iso()
    new_version = prev.version + 1
    new_pol = Policy(
        version=new_version,
        effective_from=now,
        allowed_profile_ids=tuple(sorted(set(allowed_profile_ids))),
        default_profile_id=default_profile_id,
        min_rank=min_rank,
        emergency_mode=emergency_mode,
    )
    enabled = _enabled_profile_ids(reg)
    try:
        lowered = validate_new_policy(
            prev,
            new_pol,
            enabled_profile_ids=enabled,
            allow_lowering=allow_lowering,
            confirm_text=confirm_text,
        )
    except PolicyError as exc:
        raise ApiError(exc.code, exc.message) from exc

    admin_key = await _get_admin_key(db)
    admin_sk = vault.get_secret("platform", admin_key["id"])
    doc = {
        "version": new_version,
        "effective_from": now,
        "allowed_profile_ids": list(new_pol.allowed_profile_ids),
        "default_profile_id": new_pol.default_profile_id,
        "min_rank": new_pol.min_rank,
        "emergency_mode": new_pol.emergency_mode,
        "lowered_min_rank": lowered,
        "reason": reason,
    }
    doc_bytes = canonical_json(doc)
    sig = sign_single(
        reg,
        admin_key["algorithm"],
        admin_sk,
        b"policy/v2",
        ctx_policy(new_version),
        doc_bytes,
    )
    await db.execute(
        "INSERT INTO policies (version, effective_from, created_by_user_id, allowed_profile_ids_json, "
        "default_profile_id, min_rank, emergency_mode, lowered_min_rank, reason, document_json, signature_b64u, signing_key_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            new_version,
            now,
            user["id"],
            json.dumps(list(new_pol.allowed_profile_ids)),
            new_pol.default_profile_id,
            new_pol.min_rank,
            1 if new_pol.emergency_mode else 0,
            1 if lowered else 0,
            reason,
            doc_bytes.decode("utf-8"),
            sig,
            admin_key["id"],
        ),
    )
    if new_pol.emergency_mode and not prev.emergency_mode:
        await db.execute(
            "UPDATE keys SET is_standby = 0 WHERE status = 'active' AND algorithm IN ('HQC-192', 'SLH-DSA-SHA2-128s')"
        )
    elif not new_pol.emergency_mode and prev.emergency_mode:
        await db.execute(
            "UPDATE keys SET is_standby = 1 WHERE status = 'active' AND algorithm IN ('HQC-192', 'SLH-DSA-SHA2-128s')"
        )
    await audit.append(
        "policy.updated",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="policy",
        entity_id=str(new_version),
        payload={
            "version": new_version,
            "min_rank": new_pol.min_rank,
            "emergency_mode": new_pol.emergency_mode,
            "lowered_min_rank": lowered,
            "reason": reason,
        },
    )
    saved = await db.fetch_one("SELECT * FROM policies WHERE version = ?", (new_version,))
    assert saved is not None
    return _shape_policy(saved, reg, admin_key)


@router.get("/current")
async def get_current_policy(
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    row = await db.fetch_one("SELECT * FROM policies ORDER BY version DESC LIMIT 1")
    if row is None:
        raise ApiError("NOT_FOUND", "No policy configured.")
    admin_key = await _get_admin_key(db)
    enabled = sorted(_enabled_profile_ids(reg))
    return {
        **_shape_policy(row, reg, admin_key),
        "enabled_profile_ids": enabled,
        "emergency_ready": 4 in enabled,
    }


@router.get("/history")
async def get_policy_history(
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    admin_key = await _get_admin_key(db)
    rows = await db.fetch_all("SELECT * FROM policies ORDER BY version DESC")
    return {"items": [_shape_policy(r, reg, admin_key) for r in rows], "total": len(rows)}


@router.post("", status_code=201)
async def create_policy(
    body: CreatePolicyIn,
    user: dict[str, Any] = Depends(require("policy.manage")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    return await _insert_new_policy(
        db=db,
        reg=reg,
        vault=vault,
        audit=audit,
        user=user,
        allowed_profile_ids=body.allowed_profile_ids,
        default_profile_id=body.default_profile_id,
        min_rank=body.min_rank,
        emergency_mode=body.emergency_mode,
        allow_lowering=body.allow_lowering,
        confirm_text=body.confirm_text,
        reason=body.reason,
    )


@router.post("/emergency/activate", status_code=201)
async def activate_emergency_mode(
    body: EmergencyIn,
    user: dict[str, Any] = Depends(require("policy.manage")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    enabled = _enabled_profile_ids(reg)
    allowed = [4, 5] if 5 in enabled else [4]
    return await _insert_new_policy(
        db=db,
        reg=reg,
        vault=vault,
        audit=audit,
        user=user,
        allowed_profile_ids=allowed,
        default_profile_id=4,
        min_rank=50,
        emergency_mode=True,
        allow_lowering=False,
        confirm_text=body.confirm_text,
        reason=body.reason,
    )
