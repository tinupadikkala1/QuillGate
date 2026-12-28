"""backend/app/services/archival_seal_service.py - shared A2 SLH-DSA-SHA2-128s archival seal creation and renewal."""
import json
from typing import Any

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import canonical_json
from pqdx_core.evidence import evidence_hash_hex, seal_hash_hex, snapshot_hash_hex
from pqdx_core.signing import ctx_evidence, ctx_seal, sign_single

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from .audit_service import AuditService
from .key_service import PLATFORM_INST_ID
from .key_vault import KeyVault


async def _build_key_status_snapshot(db: Database, key_ids: list[str], at_iso: str) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for kid in sorted(set(key_ids)):
        kr = await db.fetch_one("SELECT id, valid_from, valid_until FROM keys WHERE id = ?", (kid,))
        if kr is None:
            continue
        rev = await db.fetch_one(
            "SELECT effective_at FROM revocations WHERE entity_type = 'key' AND entity_id = ?",
            (kid,),
        )
        entries.append(
            {
                "key_id": kr["id"],
                "valid_from": kr["valid_from"],
                "valid_until": kr["valid_until"],
                "revoked_effective_at": rev["effective_at"] if rev else None,
            }
        )
    return {"at": at_iso, "keys": entries}


async def append_archival_seal(
    db: Database,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    audit: AuditService,
    doc: dict[str, Any],
    *,
    actor_user_id: str | None = None,
    actor_institution_id: str = PLATFORM_INST_ID,
    trigger: str = "manual",
) -> dict[str, Any]:
    """Create the initial evidence record (if absent) and append a chained SLH-DSA-SHA2-128s archival seal."""
    doc_id = str(doc["id"])
    if not doc["manifest_json"] or not doc["manifest_hash_hex"] or not doc["sent_at"]:
        raise ApiError("CONFLICT", "Only sent documents can receive archival seals.")

    if "SLH-DSA-SHA2-128s" not in reg.enabled_sig_names():
        raise ApiError("FEATURE_UNAVAILABLE", "SLH-DSA-SHA2-128s is not available in this runtime.")

    arch_key = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u, valid_from, valid_until FROM keys "
        "WHERE institution_id = ? AND purpose = 'archive_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if arch_key is None:
        raise ApiError("FEATURE_UNAVAILABLE", "Platform archive_sig (SLH-DSA-SHA2-128s) key not configured.")
    arch_sk = vault.get_secret("platform", arch_key["id"])

    admin_key = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u FROM keys "
        "WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if admin_key is None:
        raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
    admin_sk = vault.get_secret("platform", admin_key["id"])
    now = utc_now_iso()

    manifest = json.loads(doc["manifest_json"])
    sender_kids: list[str] = list(manifest.get("sender", {}).get("key_ids", []))
    tracked_kids = list(set(sender_kids + [arch_key["id"]]))

    ev_row = await db.fetch_one("SELECT * FROM evidence_records WHERE document_id = ?", (doc_id,))
    if ev_row is None:
        ev_snap = await _build_key_status_snapshot(db, tracked_kids, now)
        ev_record = {
            "v": 2,
            "doc_id": doc_id,
            "manifest_hash_hex": doc["manifest_hash_hex"],
            "sent_at": doc["sent_at"],
            "timestamp": now,
            "key_status_digest_hex": snapshot_hash_hex(ev_snap),
        }
        ev_wrapper = {"record": ev_record, "snapshot": ev_snap}
        ev_sig = sign_single(
            reg,
            admin_key["algorithm"],
            admin_sk,
            b"evidence/v2",
            ctx_evidence(doc_id),
            canonical_json(ev_record),
        )
        ev_hash = evidence_hash_hex(ev_record)
        ev_id = new_id()
        await db.execute(
            "INSERT INTO evidence_records (id, document_id, record_json, record_hash_hex, signature_b64u, signing_key_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (ev_id, doc_id, canonical_json(ev_wrapper).decode("utf-8"), ev_hash, ev_sig, admin_key["id"], now),
        )
    else:
        ev_hash = ev_row["record_hash_hex"]

    prev = await db.fetch_one(
        "SELECT id, seq, seal_hash_hex FROM archival_seals WHERE document_id = ? ORDER BY seq DESC LIMIT 1",
        (doc_id,),
    )
    seq = (int(prev["seq"]) if prev else 0) + 1
    prev_seal_id = prev["id"] if prev else None
    prev_seal_hash = prev["seal_hash_hex"] if prev else None

    seal_snap = await _build_key_status_snapshot(db, tracked_kids, now)
    seal_body = {
        "v": 2,
        "doc_id": doc_id,
        "seq": seq,
        "timestamp": now,
        "evidence_record_hash_hex": ev_hash,
        "prev_seal_hash_hex": prev_seal_hash,
        "status_snapshot_hash_hex": snapshot_hash_hex(seal_snap),
        "key_valid_until": arch_key["valid_until"],
    }
    seal_sig = sign_single(
        reg,
        arch_key["algorithm"],
        arch_sk,
        b"seal/v2",
        ctx_seal(doc_id, seq),
        canonical_json(seal_body),
    )
    s_hash = seal_hash_hex(seal_body)
    seal_wrapper = {"seal": seal_body, "snapshot": seal_snap}
    seal_id = new_id()
    await db.execute(
        "INSERT INTO archival_seals (id, document_id, seq, prev_seal_id, seal_json, seal_hash_hex, algorithm, key_id, signature_b64u, sealed_at, created_by_user_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            seal_id,
            doc_id,
            seq,
            prev_seal_id,
            canonical_json(seal_wrapper).decode("utf-8"),
            s_hash,
            arch_key["algorithm"],
            arch_key["id"],
            seal_sig,
            now,
            actor_user_id,
        ),
    )
    await audit.append(
        "archival_seal.renewed" if trigger == "worker" else "archival_seal.created",
        actor_user_id=actor_user_id,
        actor_institution_id=actor_institution_id,
        entity_type="document",
        entity_id=doc_id,
        payload={"seal_id": seal_id, "seq": seq, "algorithm": arch_key["algorithm"], "trigger": trigger},
    )
    return {
        "id": seal_id,
        "document_id": doc_id,
        "seq": seq,
        "algorithm": arch_key["algorithm"],
        "key_id": arch_key["id"],
        "seal_hash_hex": s_hash,
        "evidence_record_hash_hex": ev_hash,
        "sealed_at": now,
    }
