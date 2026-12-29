"""backend/app/routers/recovery.py - Quantum-Safe Key Recovery (PQ-VSS-Lite) endpoints (R6)."""
from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, b64u_encode, canonical_json
from pqdx_core.pq_vss import reconstruct_secret, split_secret, verify_share_merkle
from pqdx_core.signing import sign_single, verify_single

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_current_user, get_db, get_registry, get_vault
from ..services.key_vault import KeyVault
from .advanced import _get_unlocked_inst_sig_key

router = APIRouter(prefix="/api/v1/keys/recovery", tags=["keys"])


class SplitIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(default="Institution Recovery Key", min_length=1, max_length=120)
    threshold_t: int = Field(default=2, ge=2, le=10)
    total_n: int = Field(default=3, ge=2, le=10)
    secret_b64u: str | None = None  # If omitted, generates fresh 32-byte recovery secret


class VerifyShareIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    share_card: dict[str, Any]


class ReconstructIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    set_id: str
    share_cards: list[dict[str, Any]] = Field(min_length=1, max_length=10)


@router.get("/sets")
async def list_recovery_sets(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, institution_id, label, threshold_t, total_n, secret_length_bytes, "
        "secret_sha256_hex, merkle_root_hex, signing_key_id, signing_algorithm, created_at "
        "FROM recovery_sets WHERE institution_id = ? ORDER BY created_at DESC LIMIT 50",
        (user["institution_id"],),
    )
    return {"items": rows, "total": len(rows)}


@router.post("/split", status_code=201)
async def split_recovery_secret(
    body: SplitIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
) -> dict[str, Any]:
    if body.threshold_t > body.total_n:
        raise ApiError("VALIDATION_ERROR", "threshold_t must be <= total_n.")
    krow, sk = await _get_unlocked_inst_sig_key(db, vault, user["institution_id"], user["id"])
    secret = b64u_decode(body.secret_b64u) if body.secret_b64u else os.urandom(32)
    set_id = new_id()
    now = utc_now_iso()
    try:
        meta, share_cards = split_secret(secret, body.threshold_t, body.total_n, set_id=set_id)
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc))
    ctx = canonical_json({"set_id": set_id, "institution_id": user["institution_id"], "kind": "pq-vss-lite"})
    sig_b64u = sign_single(reg, krow["algorithm"], sk, b"recovery-set/v1", ctx, canonical_json(meta))
    await db.execute(
        "INSERT INTO recovery_sets (id, institution_id, label, threshold_t, total_n, secret_length_bytes, "
        "secret_sha256_hex, merkle_root_hex, signing_key_id, signing_algorithm, signature_b64u, "
        "created_by_user_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            set_id,
            user["institution_id"],
            body.label,
            body.threshold_t,
            body.total_n,
            meta["secret_length_bytes"],
            meta["secret_sha256_hex"],
            meta["merkle_root_hex"],
            krow["id"],
            krow["algorithm"],
            sig_b64u,
            user["id"],
            now,
        ),
    )
    for card in share_cards:
        card["issuer_signature_b64u"] = sig_b64u
        card["signing_key_id"] = krow["id"]
        card["signing_algorithm"] = krow["algorithm"]
    return {
        "metadata": {**meta, "label": body.label, "signing_algorithm": krow["algorithm"], "created_at": now},
        "share_cards": share_cards,
    }


@router.post("/verify-share")
async def verify_recovery_share(
    body: VerifyShareIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    set_id = str(body.share_card.get("set_id") or "")
    row = await db.fetch_one(
        "SELECT * FROM recovery_sets WHERE id = ? AND institution_id = ?",
        (set_id, user["institution_id"]),
    )
    if row is None:
        return {"valid": False, "merkle_valid": False, "signature_valid": False, "reason": "recovery_set_not_found"}
    ok_m, reason = verify_share_merkle(body.share_card, row["merkle_root_hex"], int(row["total_n"]))
    krow = await db.fetch_one("SELECT public_key_b64u, algorithm FROM keys WHERE id = ?", (row["signing_key_id"],))
    sig_ok = False
    if krow is not None:
        meta = {
            "set_id": row["id"],
            "threshold_t": int(row["threshold_t"]),
            "total_n": int(row["total_n"]),
            "secret_length_bytes": int(row["secret_length_bytes"]),
            "secret_sha256_hex": row["secret_sha256_hex"],
            "merkle_root_hex": row["merkle_root_hex"],
        }
        ctx = canonical_json({"set_id": row["id"], "institution_id": user["institution_id"], "kind": "pq-vss-lite"})
        sig_ok = verify_single(
            reg,
            krow["algorithm"],
            b64u_decode(krow["public_key_b64u"]),
            row["signature_b64u"],
            b"recovery-set/v1",
            ctx,
            canonical_json(meta),
        )
    return {
        "valid": bool(ok_m and sig_ok),
        "merkle_valid": bool(ok_m),
        "signature_valid": bool(sig_ok),
        "reason": reason if not ok_m else ("ok" if sig_ok else "invalid_signature"),
    }


@router.post("/reconstruct")
async def reconstruct_recovery_secret(
    body: ReconstructIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    row = await db.fetch_one(
        "SELECT * FROM recovery_sets WHERE id = ? AND institution_id = ?",
        (body.set_id, user["institution_id"]),
    )
    if row is None:
        raise ApiError("NOT_FOUND", "Recovery set not found.")
    ok, recovered, reason = reconstruct_secret(
        body.share_cards,
        set_id=row["id"],
        threshold_t=int(row["threshold_t"]),
        total_n=int(row["total_n"]),
        expected_root_hex=row["merkle_root_hex"],
        expected_secret_sha256_hex=row["secret_sha256_hex"],
    )
    if not ok or recovered is None:
        return {"ok": False, "reason": reason, "secret_sha256_hex": None}
    return {
        "ok": True,
        "reason": "ok",
        "secret_sha256_hex": row["secret_sha256_hex"],
        "secret_b64u": b64u_encode(recovered),
    }
