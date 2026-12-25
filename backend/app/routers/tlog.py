"""backend/app/routers/tlog.py - A7 key transparency log monitor, STH, and Merkle proofs."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, canonical_json, hex_decode
from pqdx_core.merkle import audit_path, consistency_proof, root_from_leaf_hashes
from pqdx_core.signing import ctx_sth, verify_single
from pqdx_core.tlog import build_sth_body, check_consistency_proof, check_inclusion_proof

from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_db, get_registry
from ..services.key_service import PLATFORM_INST_ID

router = APIRouter(prefix="/api/v1/tlog", tags=["tlog"])


async def _get_tlog_key(db: Database) -> dict[str, Any]:
    row = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u FROM keys "
        "WHERE institution_id = ? AND purpose = 'tlog_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if row is None:
        raise ApiError("INTERNAL_ERROR", "Platform tlog_sig key not found.")
    return row


def _verify_sth_row(row: dict[str, Any], reg: AlgorithmRegistry, tlog_key: dict[str, Any]) -> bool:
    pk = b64u_decode(tlog_key["public_key_b64u"])
    body = build_sth_body(int(row["tree_size"]), row["root_hash_hex"], row["timestamp"])
    return verify_single(
        reg,
        tlog_key["algorithm"],
        pk,
        row["signature_b64u"],
        b"sth/v2",
        ctx_sth(),
        canonical_json(body),
    )


@router.get("/sth")
async def get_latest_sth(
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    row = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if row is None:
        return {"tree_size": 0, "root_hash_hex": None, "timestamp": None, "signature_valid": True}
    tlog_key = await _get_tlog_key(db)
    sig_ok = _verify_sth_row(row, reg, tlog_key)
    return {
        "tree_size": int(row["tree_size"]),
        "root_hash_hex": row["root_hash_hex"],
        "timestamp": row["timestamp"],
        "signature_b64u": row["signature_b64u"],
        "signing_key_id": row["signing_key_id"],
        "signature_algorithm": tlog_key["algorithm"],
        "signature_valid": sig_ok,
    }


@router.get("/entries")
async def list_tlog_entries(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    total_row = await db.fetch_one("SELECT COUNT(*) AS c FROM tlog_entries")
    rows = await db.fetch_all(
        "SELECT seq, event_type, institution_id, key_id, event_json, leaf_hash_hex, created_at "
        "FROM tlog_entries ORDER BY seq DESC LIMIT ? OFFSET ?",
        (limit, offset),
    )
    items = [
        {
            "seq": int(r["seq"]),
            "event_type": r["event_type"],
            "institution_id": r["institution_id"],
            "key_id": r["key_id"],
            "event": json.loads(r["event_json"]),
            "leaf_hash_hex": r["leaf_hash_hex"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
    return {"items": items, "total": int((total_row or {})["c"]), "limit": limit, "offset": offset}


@router.get("/inclusion")
async def get_inclusion_proof(
    seq: int = Query(..., ge=0),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    sth = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if sth is None:
        raise ApiError("NOT_FOUND", "Transparency log is empty.")
    rows = await db.fetch_all("SELECT seq, event_json, leaf_hash_hex FROM tlog_entries ORDER BY seq ASC")
    if seq >= len(rows):
        raise ApiError("NOT_FOUND", f"No transparency log entry at seq {seq}.")
    leaf_hashes = [hex_decode(r["leaf_hash_hex"], 32) for r in rows]
    tree_size = int(sth["tree_size"])
    if tree_size > len(leaf_hashes):
        raise ApiError("INTERNAL_ERROR", "STH tree_size exceeds stored tlog entries.")
    scoped_lh = leaf_hashes[:tree_size]
    if seq >= tree_size:
        raise ApiError("CONFLICT", "Entry seq is not yet covered by the latest STH.")
    path = [p.hex() for p in audit_path(seq, scoped_lh)]
    event_obj = json.loads(rows[seq]["event_json"])
    valid = check_inclusion_proof(event_obj, seq, tree_size, sth["root_hash_hex"], path)
    tlog_key = await _get_tlog_key(db)
    sth_valid = _verify_sth_row(sth, reg, tlog_key)
    return {
        "seq": seq,
        "tree_size": tree_size,
        "root_hash_hex": sth["root_hash_hex"],
        "leaf_hash_hex": rows[seq]["leaf_hash_hex"],
        "event": event_obj,
        "path_hex": path,
        "inclusion_valid": valid,
        "sth_signature_valid": sth_valid,
    }


@router.get("/consistency")
async def get_consistency_proof(
    first: int = Query(..., ge=1),
    second: int = Query(..., ge=1),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    if first > second:
        raise ApiError("VALIDATION_ERROR", "'first' must be <= 'second'.")
    rows = await db.fetch_all("SELECT leaf_hash_hex FROM tlog_entries ORDER BY seq ASC")
    if second > len(rows):
        raise ApiError("NOT_FOUND", f"Requested tree size {second} exceeds current size {len(rows)}.")
    lh = [hex_decode(r["leaf_hash_hex"], 32) for r in rows[:second]]
    first_root = root_from_leaf_hashes(lh[:first]).hex()
    second_root = root_from_leaf_hashes(lh).hex()
    path = [p.hex() for p in consistency_proof(first, lh)]
    valid = check_consistency_proof(first, second, first_root, second_root, path)
    return {
        "first": first,
        "second": second,
        "first_root_hex": first_root,
        "second_root_hex": second_root,
        "path_hex": path,
        "consistency_valid": valid,
    }


@router.get("/verify")
async def verify_tlog(
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    sth = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    rows = await db.fetch_all("SELECT seq, leaf_hash_hex FROM tlog_entries ORDER BY seq ASC")
    if sth is None and not rows:
        return {"ok": True, "entries_checked": 0, "tree_size": 0, "reason": None}
    if sth is None:
        return {"ok": False, "entries_checked": len(rows), "tree_size": 0, "reason": "missing_sth"}
    # Check gap-free seq 0..N-1
    for idx, r in enumerate(rows):
        if int(r["seq"]) != idx:
            return {
                "ok": False,
                "entries_checked": idx,
                "tree_size": int(sth["tree_size"]),
                "reason": f"seq_gap_at_{idx}",
            }
    tree_size = int(sth["tree_size"])
    if tree_size > len(rows):
        return {
            "ok": False,
            "entries_checked": len(rows),
            "tree_size": tree_size,
            "reason": "missing_entries_for_sth",
        }
    lh = [hex_decode(r["leaf_hash_hex"], 32) for r in rows[:tree_size]]
    computed_root = root_from_leaf_hashes(lh).hex()
    root_ok = computed_root == sth["root_hash_hex"]
    tlog_key = await _get_tlog_key(db)
    sig_ok = _verify_sth_row(sth, reg, tlog_key)
    ok = root_ok and sig_ok
    reason = None if ok else ("root_mismatch" if not root_ok else "sth_signature_invalid")
    return {
        "ok": ok,
        "entries_checked": tree_size,
        "tree_size": tree_size,
        "root_hash_hex": sth["root_hash_hex"],
        "computed_root_hex": computed_root,
        "signature_valid": sig_ok,
        "reason": reason,
    }
