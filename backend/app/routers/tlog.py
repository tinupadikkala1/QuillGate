"""backend/app/routers/tlog.py - A7 key transparency log monitor, STH, and Merkle proofs."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, canonical_json, hex_decode
from pqdx_core.merkle import audit_path, consistency_proof, root_from_leaf_hashes
from pqdx_core.signing import compute_fingerprint_hex, ctx_sth, sign_single, verify_single
from pqdx_core.tlog import build_sth_body, check_consistency_proof, check_inclusion_proof

from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_current_user, get_db, get_registry, get_vault, require
from ..services.key_service import PLATFORM_INST_ID
from ..services.key_vault import KeyVault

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


async def _verify_witness_row(db: Database, row: dict[str, Any], reg: AlgorithmRegistry) -> tuple[bool | None, str | None, str | None]:
    w_sig = row.get("witness_signature_b64u")
    w_kid = row.get("witness_key_id")
    if not w_sig or not w_kid:
        return None, w_kid, None
    wk = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (w_kid,))
    if wk is None:
        return False, w_kid, None
    body = build_sth_body(int(row["tree_size"]), row["root_hash_hex"], row["timestamp"])
    ok = verify_single(
        reg,
        wk["algorithm"],
        b64u_decode(wk["public_key_b64u"]),
        w_sig,
        b"sth-witness/v2",
        ctx_sth(),
        canonical_json(body),
    )
    return ok, w_kid, wk["algorithm"]


@router.get("/sth")
async def get_latest_sth(
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    row = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if row is None:
        return {
            "tree_size": 0,
            "root_hash_hex": None,
            "timestamp": None,
            "signature_valid": True,
            "witness_signature_valid": None,
            "witness_mode": "local_prototype_key",
        }
    tlog_key = await _get_tlog_key(db)
    sig_ok = _verify_sth_row(row, reg, tlog_key)
    w_ok, w_kid, w_alg = await _verify_witness_row(db, row, reg)
    return {
        "tree_size": int(row["tree_size"]),
        "root_hash_hex": row["root_hash_hex"],
        "timestamp": row["timestamp"],
        "signature_b64u": row["signature_b64u"],
        "signing_key_id": row["signing_key_id"],
        "signature_algorithm": tlog_key["algorithm"],
        "signature_valid": sig_ok,
        "witness_key_id": w_kid,
        "witness_algorithm": w_alg,
        "witness_signature_valid": w_ok,
        "witness_mode": "local_prototype_key",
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


async def check_key_against_log(
    db: Database, reg: AlgorithmRegistry, key_id: str, presented_public_key_b64u: str
) -> dict[str, Any]:
    """What an institution's monitor does: is this the public key the signed log recorded for `key_id`?

    `kind` names the first failed step: signature, not_logged, inclusion or key_mismatch.
    """
    krow = await db.fetch_one("SELECT algorithm FROM keys WHERE id = ?", (key_id,))
    sth = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if krow is None or sth is None:
        raise ApiError("NOT_FOUND", "Key not found, or the transparency log is empty.")
    presented = compute_fingerprint_hex(krow["algorithm"], b64u_decode(presented_public_key_b64u))
    out: dict[str, Any] = {"ok": False, "kind": None, "seq": None, "logged_fingerprint_hex": None, "presented_fingerprint_hex": presented}

    if not _verify_sth_row(sth, reg, await _get_tlog_key(db)):
        return {**out, "kind": "signature"}
    tree_size = int(sth["tree_size"])
    rows = await db.fetch_all(
        "SELECT seq, key_id, event_json, leaf_hash_hex FROM tlog_entries WHERE seq < ? ORDER BY seq ASC", (tree_size,)
    )
    entry = next((r for r in rows if r["key_id"] == key_id), None)
    if entry is None:
        return {**out, "kind": "not_logged"}
    seq, event = int(entry["seq"]), json.loads(entry["event_json"])
    out.update(seq=seq, logged_fingerprint_hex=event["fingerprint_hex"])
    path = [p.hex() for p in audit_path(seq, [hex_decode(r["leaf_hash_hex"], 32) for r in rows])]
    if not check_inclusion_proof(event, seq, tree_size, sth["root_hash_hex"], path):
        return {**out, "kind": "inclusion"}
    if event["key_id"] != key_id or event["fingerprint_hex"] != presented:
        return {**out, "kind": "key_mismatch"}
    return {**out, "ok": True}


@router.get("/keys/{key_id}/check")
async def check_directory_key(
    key_id: str,
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    """Compare the public key the directory serves now with the one in the signed log."""
    krow = await db.fetch_one("SELECT public_key_b64u FROM keys WHERE id = ?", (key_id,))
    if krow is None:
        raise ApiError("NOT_FOUND", "Key not found.")
    return {"key_id": key_id, **await check_key_against_log(db, reg, key_id, krow["public_key_b64u"])}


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
    w_ok, w_kid, w_alg = await _verify_witness_row(db, sth, reg)
    ok = root_ok and sig_ok and (w_ok is not False)
    reason = None
    if not root_ok:
        reason = "root_mismatch"
    elif not sig_ok:
        reason = "sth_signature_invalid"
    elif w_ok is False:
        reason = "witness_signature_invalid"
    return {
        "ok": ok,
        "entries_checked": tree_size,
        "tree_size": tree_size,
        "root_hash_hex": sth["root_hash_hex"],
        "computed_root_hex": computed_root,
        "signature_valid": sig_ok,
        "witness_key_id": w_kid,
        "witness_algorithm": w_alg,
        "witness_signature_valid": w_ok,
        "witness_mode": "local_prototype_key",
        "reason": reason,
    }


@router.post("/sth/witness")
async def witness_latest_sth(
    _user: dict[str, Any] = Depends(require("key.admin")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
) -> dict[str, Any]:
    sth = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if sth is None:
        raise ApiError("NOT_FOUND", "No STH available to witness.")
    wit_key = await db.fetch_one(
        "SELECT id, algorithm FROM keys WHERE institution_id = ? AND purpose = 'witness_sig' "
        "AND status = 'active' ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if wit_key is None:
        raise ApiError("NO_SIGNING_KEY", "Platform witness_sig key is not configured.")
    wit_sk = vault.get_secret("platform", wit_key["id"])
    body = build_sth_body(int(sth["tree_size"]), sth["root_hash_hex"], sth["timestamp"])
    w_sig = sign_single(reg, wit_key["algorithm"], wit_sk, b"sth-witness/v2", ctx_sth(), canonical_json(body))
    await db.execute(
        "UPDATE tlog_sth SET witness_signature_b64u = ?, witness_key_id = ? WHERE tree_size = ?",
        (w_sig, wit_key["id"], int(sth["tree_size"])),
    )
    return {
        "tree_size": int(sth["tree_size"]),
        "witness_key_id": wit_key["id"],
        "witness_algorithm": wit_key["algorithm"],
        "witness_signature_valid": True,
        "witness_mode": "local_prototype_key",
    }


@router.get("/head-exchange")
async def list_head_exchanges(
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, institution_id, tree_size, root_hash_hex, sth_timestamp, posted_at "
        "FROM tlog_head_exchange ORDER BY posted_at DESC LIMIT 50"
    )
    return {"items": rows, "total": len(rows)}


@router.post("/head-exchange", status_code=201)
async def record_head_exchange(
    body: dict[str, Any],
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    from ..core.clock import utc_now_iso
    from ..core.ids import new_id

    requested_inst = body.get("institution_id")
    if requested_inst and str(requested_inst) != user["institution_id"] and user["role"] != "platform_admin":
        raise ApiError("FORBIDDEN", "Cannot record head exchange for another institution.")
    inst_id = str(requested_inst) if requested_inst else user["institution_id"]

    sth = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if sth is None:
        raise ApiError("NOT_FOUND", "No STH available for gossip exchange.")
    observed_size = int(body.get("tree_size", sth["tree_size"]))
    if observed_size < 1:
        raise ApiError("VALIDATION_ERROR", "tree_size must be >= 1.")
    observed_root = str(body.get("root_hash_hex", sth["root_hash_hex"]))
    try:
        hex_decode(observed_root, 32)
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", "root_hash_hex must be 64 lowercase hex characters.") from exc

    fork_detected = observed_size == int(sth["tree_size"]) and observed_root != sth["root_hash_hex"]
    hid = new_id()
    now = utc_now_iso()
    existing = await db.fetch_one(
        "SELECT id FROM tlog_head_exchange WHERE institution_id = ? AND tree_size = ?",
        (inst_id, observed_size),
    )
    if existing is None:
        await db.execute(
            "INSERT INTO tlog_head_exchange (id, institution_id, tree_size, root_hash_hex, sth_timestamp, sth_signature_b64u, posted_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (hid, inst_id, observed_size, observed_root, sth["timestamp"], sth["signature_b64u"], now),
        )
    else:
        hid = existing["id"]
    if fork_detected:
        await db.execute(
            "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
            "VALUES (?, NULL, 'critical', 'TLOG_INCONSISTENCY', ?, ?, ?)",
            (
                new_id(),
                f"Split-view fork detected at tree_size={observed_size}.",
                json.dumps({"observed_root": observed_root, "platform_root": sth["root_hash_hex"], "reported_by": user["id"]}),
                now,
            ),
        )
    return {
        "id": hid,
        "institution_id": inst_id,
        "tree_size": observed_size,
        "observed_root_hex": observed_root,
        "platform_root_hex": sth["root_hash_hex"],
        "fork_detected": fork_detected,
        "verdict": "FORK_DETECTED" if fork_detected else "CONSISTENT",
    }


@router.post("/simulations/{sim_id}/restore")
async def restore_simulation(
    sim_id: str,
    _user: dict[str, Any] = Depends(require("key.admin")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    from ..core.clock import utc_now_iso

    row = await db.fetch_one("SELECT id, restored_at FROM attack_simulations WHERE id = ?", (sim_id,))
    if row is None:
        raise ApiError("NOT_FOUND", "Simulation record not found.")
    now = row["restored_at"] or utc_now_iso()
    await db.execute("UPDATE attack_simulations SET restored_at = ? WHERE id = ?", (now, sim_id))
    return {"id": sim_id, "restored_at": now}


from pydantic import BaseModel, ConfigDict


class AddCheckpointIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str


@router.get("/witness/checkpoint")
async def get_c2sp_checkpoint(
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    from pqdx_core.c2sp_witness import format_checkpoint_note

    sth = await db.fetch_one("SELECT tree_size, root_hash_hex, timestamp FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if sth is None:
        raise ApiError("NOT_FOUND", "No signed tree head found.")
    note = format_checkpoint_note("quillgate.local/pqdx/tlog/v2", int(sth["tree_size"]), str(sth["root_hash_hex"]))
    return {
        "origin": "quillgate.local/pqdx/tlog/v2",
        "tree_size": int(sth["tree_size"]),
        "root_hex": str(sth["root_hash_hex"]),
        "created_at": sth["timestamp"],
        "checkpoint_note": note,
    }


@router.post("/witness/add-checkpoint", status_code=201)
async def add_c2sp_checkpoint(
    body: AddCheckpointIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    import json
    from pqdx_core.c2sp_witness import parse_checkpoint_note, verify_witness_transition
    from ..core.clock import utc_now_iso
    from ..core.ids import new_id

    try:
        parsed = parse_checkpoint_note(body.note)
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc))

    prev = await db.fetch_one(
        "SELECT digest_hex, meta_json FROM external_anchors "
        "WHERE target_type = 'sth' AND provider = 'c2sp_http' ORDER BY created_at DESC LIMIT 1"
    )
    prev_size = int(json.loads(prev["meta_json"])["tree_size"]) if prev else None
    prev_root = str(prev["digest_hex"]) if prev else None
    rows = await db.fetch_all("SELECT leaf_hash_hex FROM tlog_entries ORDER BY seq ASC LIMIT ?", (parsed.tree_size,))
    lh = [hex_decode(r["leaf_hash_hex"], 32) for r in rows]
    grew = prev_size is not None and 0 < prev_size < parsed.tree_size == len(lh)
    path = [p.hex() for p in consistency_proof(prev_size, lh)] if grew and prev_size else []
    ok, reason = verify_witness_transition(prev_size, prev_root, parsed.tree_size, parsed.root_hex, path)
    if ok and (len(lh) != parsed.tree_size or root_from_leaf_hashes(lh).hex() != parsed.root_hex):
        ok, reason = False, "root_not_from_this_log"
    if not ok:
        raise ApiError("TLOG_FORK_DETECTED", f"Witness rejected checkpoint: {reason}", {"reason": reason})

    aid = new_id()
    now = utc_now_iso()
    meta_json = json.dumps({"origin": parsed.origin, "tree_size": parsed.tree_size, "reason": reason})
    await db.execute(
        "INSERT INTO external_anchors (id, target_type, target_id, digest_hex, provider, receipt_b64u, status, meta_json, created_at) "
        "VALUES (?, 'sth', ?, ?, 'c2sp_http', '', 'confirmed', ?, ?)",
        (aid, f"tree-{parsed.tree_size}", parsed.root_hex, meta_json, now),
    )
    return {"id": aid, "status": "confirmed", "reason": reason, "tree_size": parsed.tree_size, "root_hex": parsed.root_hex}


@router.post("/sth/anchor-ots", status_code=201)
async def anchor_sth_opentimestamps(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    import json
    from ..core.clock import utc_now_iso
    from ..core.ids import new_id
    from ..services.ots_service import submit_digest_to_ots

    sth = await db.fetch_one("SELECT tree_size, root_hash_hex FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")
    if sth is None:
        raise ApiError("NOT_FOUND", "No signed tree head found.")
    receipt = await submit_digest_to_ots(str(sth["root_hash_hex"]))
    aid = new_id()
    now = utc_now_iso()
    meta_json = json.dumps({"tree_size": int(sth["tree_size"]), "calendar_url": receipt["calendar_url"]})
    await db.execute(
        "INSERT INTO external_anchors (id, target_type, target_id, digest_hex, provider, receipt_b64u, status, meta_json, created_at) "
        "VALUES (?, 'sth', ?, ?, 'ots', ?, ?, ?, ?)",
        (aid, f"tree-{int(sth['tree_size'])}", str(sth["root_hash_hex"]), receipt["receipt_b64u"], receipt["status"], meta_json, now),
    )
    return {
        "id": aid,
        "provider": "ots",
        "status": receipt["status"],
        "tree_size": int(sth["tree_size"]),
        "digest_hex": str(sth["root_hash_hex"]),
        "created_at": now,
    }


@router.get("/anchors")
async def list_external_anchors(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    import json

    rows = await db.fetch_all(
        "SELECT id, target_type, target_id, digest_hex, provider, status, meta_json, created_at "
        "FROM external_anchors ORDER BY created_at DESC LIMIT 50"
    )
    items = [
        {**{k: v for k, v in r.items() if k != "meta_json"}, "meta": json.loads(r["meta_json"])}
        for r in rows
    ]
    return {"items": items, "total": len(items)}


@router.get("/anchors/{anchor_id}/ots")
async def download_ots_receipt(
    anchor_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Any:
    from fastapi.responses import Response
    from pqdx_core.canonical import b64u_decode

    row = await db.fetch_one("SELECT provider, receipt_b64u, digest_hex FROM external_anchors WHERE id = ?", (anchor_id,))
    if row is None or row["provider"] != "ots" or not row["receipt_b64u"]:
        raise ApiError("NOT_FOUND", "OpenTimestamps receipt not found.")
    return Response(
        content=b64u_decode(row["receipt_b64u"]),
        media_type="application/vnd.opentimestamps.v1",
        headers={"Content-Disposition": f'attachment; filename="sth-{row["digest_hex"][:12]}.ots"'},
    )

