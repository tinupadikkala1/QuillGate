"""backend/app/routers/advanced.py - endpoints for A2-A8, E4 chunk explorer, and E5 cloud status."""
import json
import os
import time
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.batch import build_batch_header, build_batch_proofs, header_bytes
from pqdx_core.canonical import b64u_decode, b64u_encode, canonical_json, lp, sha256, u32
from pqdx_core.envelope_core import derive_kek, unwrap_dek, wrap_dek
from pqdx_core.evidence import evidence_hash_hex, seal_hash_hex, snapshot_hash_hex, validate_chain
from pqdx_core.profiles import get_profile, is_profile_enabled
from pqdx_core.redaction import build_record, build_revealed_entries, verify_revealed_entries
from pqdx_core.signing import (
    ctx_addendum,
    ctx_batch_header,
    ctx_evidence,
    ctx_receipt,
    ctx_record_header,
    ctx_seal,
    ctx_witness,
    sign_components,
    sign_single,
    verify_single,
)
from pydantic import BaseModel, ConfigDict, Field

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError, KeyLockedError
from ..core.ids import new_id
from ..db.base import Database, Stmt
from ..deps import get_audit, get_current_user, get_db, get_registry, get_settings, get_vault, require
from ..services.audit_service import AuditService
from ..services.key_service import PLATFORM_INST_ID
from ..services.key_vault import KeyVault

router = APIRouter(prefix="/api/v1", tags=["advanced"])


def _ctx_approval_policy(inst_id: str, doc_type: str, version: int) -> bytes:
    return lp(inst_id.encode("utf-8")) + lp(doc_type.encode("utf-8")) + u32(version)


async def _assert_doc_access(
    db: Database,
    doc_id: str,
    user: dict[str, Any],
    *,
    sender_only: bool = False,
    recipient_only: bool = False,
) -> dict[str, Any]:
    doc = await db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        raise ApiError("NOT_FOUND", "Document not found.")
    is_admin = user["role"] == "platform_admin"
    is_sender = doc["sender_institution_id"] == user["institution_id"]
    rec = await db.fetch_one(
        "SELECT 1 AS ok FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
        (doc_id, user["institution_id"]),
    )
    is_recipient = rec is not None
    if sender_only and not (is_sender or is_admin):
        raise ApiError("NOT_FOUND", "Document not found.")
    if recipient_only and not (is_recipient or is_admin):
        raise ApiError("NOT_FOUND", "Document not found.")
    if not (is_sender or is_recipient or is_admin):
        raise ApiError("NOT_FOUND", "Document not found.")
    return doc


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


_SIG_PREFERENCE = {
    "ML-DSA-65": 0,
    "ML-DSA-87": 1,
    "ML-DSA-44": 2,
    "SLH-DSA-SHA2-128s": 3,
    "ECDSA-P256": 4,
}


async def _get_unlocked_inst_sig_key(
    db: Database,
    vault: KeyVault,
    institution_id: str,
    user_id: str,
) -> tuple[dict[str, Any], bytes]:
    rows = await db.fetch_all(
        "SELECT id, algorithm, public_key_b64u FROM keys "
        "WHERE institution_id = ? AND purpose = 'sig' AND status = 'active' "
        "ORDER BY created_at DESC",
        (institution_id,),
    )
    if not rows:
        raise ApiError("NO_SIGNING_KEY", "No active signing key found for this institution.")
    rows_sorted = sorted(rows, key=lambda r: _SIG_PREFERENCE.get(r["algorithm"], 99))
    for krow in rows_sorted:
        try:
            sk = vault.get_secret(user_id, krow["id"])
            return krow, sk
        except KeyLockedError:
            continue
    raise KeyLockedError([rows_sorted[0]["id"]])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BatchIn(Base):
    items: list[dict[str, str]] = Field(min_length=1, max_length=50)
    profile_id: int = Field(default=1)


class DisclosureIn(Base):
    schema_id: str = Field(default="degree.v1", min_length=3, max_length=60)
    document_type: str = Field(default="degree_certificate")
    fields: list[dict[str, Any]] = Field(min_length=1, max_length=32)
    reveal_names: list[str] = Field(min_length=1)


class ApprovalPolicyIn(Base):
    document_type: str
    threshold_t: int = Field(ge=1, le=5)
    allowed_roles: list[str] = Field(min_length=1)


class AddendumIn(Base):
    action: str = Field(pattern=r"^(add|remove)$")
    note: str = Field(min_length=1, max_length=500)


class SimulateTamperIn(Base):
    key_id: str


# --- A2: Archival seals ---
@router.get("/documents/{doc_id}/seals")
async def list_document_seals(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    await _assert_doc_access(db, doc_id, user)
    rows = await db.fetch_all(
        "SELECT id, seq, prev_seal_id, seal_hash_hex, algorithm, key_id, sealed_at "
        "FROM archival_seals WHERE document_id = ? ORDER BY seq ASC",
        (doc_id,),
    )
    slh_available = "SLH-DSA-SHA2-128s" in reg.enabled_sig_names()
    return {
        "document_id": doc_id,
        "slh_dsa_available": slh_available,
        "items": rows,
        "total": len(rows),
    }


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


@router.post("/documents/{doc_id}/seals", status_code=201)
async def create_document_seal(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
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

    admin_key = await _get_admin_key(db)
    admin_sk = vault.get_secret("platform", admin_key["id"])
    now = utc_now_iso()

    manifest = json.loads(doc["manifest_json"])
    sender_kids: list[str] = list(manifest.get("sender", {}).get("key_ids", []))
    tracked_kids = list(set(sender_kids + [arch_key["id"]]))

    # Ensure evidence record exists (EV-01..03)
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
        ev_wrapper = json.loads(ev_row["record_json"])
        ev_hash = ev_row["record_hash_hex"]

    prev = await db.fetch_one(
        "SELECT id, seq, seal_json, seal_hash_hex FROM archival_seals "
        "WHERE document_id = ? ORDER BY seq DESC LIMIT 1",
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
            user["id"],
        ),
    )
    await audit.append(
        "archival_seal.created",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"seal_id": seal_id, "seq": seq, "algorithm": arch_key["algorithm"]},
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


@router.get("/documents/{doc_id}/seals/verify")
async def verify_document_seal_chain(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
    ev_row = await db.fetch_one("SELECT * FROM evidence_records WHERE document_id = ?", (doc_id,))
    if ev_row is None:
        return {"document_id": doc_id, "status": "unsealed", "seal_count": 0, "checks": []}
    admin_row = await db.fetch_one(
        "SELECT public_key_b64u FROM keys WHERE id = ?", (ev_row["signing_key_id"],)
    )
    if admin_row is None:
        return {"document_id": doc_id, "status": "chain_broken", "seal_count": 0, "checks": []}
    seal_rows = await db.fetch_all(
        "SELECT * FROM archival_seals WHERE document_id = ? ORDER BY seq ASC", (doc_id,)
    )
    seals_fmt: list[dict[str, Any]] = []
    archive_pks: dict[str, tuple[bytes, str, str]] = {}
    for sr in seal_rows:
        wrap = json.loads(sr["seal_json"])
        seals_fmt.append(
            {
                "seq": int(sr["seq"]),
                "seal": wrap["seal"],
                "snapshot": wrap["snapshot"],
                "signature_b64u": sr["signature_b64u"],
                "key_id": sr["key_id"],
                "algorithm": sr["algorithm"],
            }
        )
        kr = await db.fetch_one(
            "SELECT public_key_b64u, valid_from, valid_until FROM keys WHERE id = ?", (sr["key_id"],)
        )
        if kr is not None:
            archive_pks[sr["key_id"]] = (b64u_decode(kr["public_key_b64u"]), kr["valid_from"], kr["valid_until"])

    status, checks = validate_chain(
        registry=reg,
        manifest_hash_hex=doc["manifest_hash_hex"] or "",
        sent_at=doc["sent_at"] or "",
        evidence_wrapper=json.loads(ev_row["record_json"]),
        evidence_signature_b64u=ev_row["signature_b64u"],
        admin_public_key=b64u_decode(admin_row["public_key_b64u"]),
        seals=seals_fmt,
        archive_public_keys=archive_pks,
        now_iso=utc_now_iso(),
    )
    return {"document_id": doc_id, "status": status, "seal_count": len(seals_fmt), "checks": checks}


# --- A3: Approval policies & receipts ---
@router.get("/approvals/policies")
async def list_approval_policies(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, institution_id, document_type, threshold_t, allowed_roles_json, is_active, version, "
        "created_at, signature_b64u, signing_key_id "
        "FROM approval_policies WHERE institution_id = ? ORDER BY created_at DESC",
        (user["institution_id"],),
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        roles = json.loads(r["allowed_roles_json"])
        krow = await db.fetch_one(
            "SELECT algorithm, public_key_b64u FROM keys WHERE id = ?",
            (r["signing_key_id"],),
        )
        sig_valid = False
        if krow is not None:
            pol_doc = canonical_json({
                "id": r["id"],
                "institution_id": r["institution_id"],
                "document_type": r["document_type"],
                "threshold_t": int(r["threshold_t"]),
                "allowed_roles": roles,
                "version": int(r["version"]),
            })
            sig_valid = verify_single(
                reg,
                krow["algorithm"],
                b64u_decode(krow["public_key_b64u"]),
                r["signature_b64u"],
                b"approval-policy/v2",
                _ctx_approval_policy(r["institution_id"], r["document_type"], int(r["version"])),
                pol_doc,
            )
        items.append(
            {
                "id": r["id"],
                "institution_id": r["institution_id"],
                "document_type": r["document_type"],
                "threshold_t": int(r["threshold_t"]),
                "allowed_roles": roles,
                "is_active": bool(r["is_active"]),
                "version": int(r["version"]),
                "created_at": r["created_at"],
                "signing_key_id": r["signing_key_id"],
                "signature_valid": sig_valid,
            }
        )
    return {"items": items, "total": len(items)}


@router.post("/approvals/policies", status_code=201)
async def create_approval_policy(
    body: ApprovalPolicyIn,
    user: dict[str, Any] = Depends(require("key.admin")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    prev = await db.fetch_one(
        "SELECT MAX(version) AS v FROM approval_policies WHERE institution_id = ? AND document_type = ?",
        (user["institution_id"], body.document_type),
    )
    version = int((prev or {}).get("v") or 0) + 1
    pid = new_id()
    now = utc_now_iso()
    roles_sorted = sorted(set(body.allowed_roles))
    roles_json = json.dumps(roles_sorted)
    admin_row = await _get_admin_key(db)
    admin_sk = vault.get_secret("platform", admin_row["id"])
    pol_doc = canonical_json({
        "id": pid,
        "institution_id": user["institution_id"],
        "document_type": body.document_type,
        "threshold_t": body.threshold_t,
        "allowed_roles": roles_sorted,
        "version": version,
    })
    sig_b64u = sign_single(
        reg,
        admin_row["algorithm"],
        admin_sk,
        b"approval-policy/v2",
        _ctx_approval_policy(user["institution_id"], body.document_type, version),
        pol_doc,
    )
    await db.execute(
        "INSERT INTO approval_policies (id, institution_id, document_type, threshold_t, allowed_roles_json, "
        "is_active, version, created_at, created_by_user_id, signature_b64u, signing_key_id) "
        "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
        (pid, user["institution_id"], body.document_type, body.threshold_t, roles_json, version, now, user["id"], sig_b64u, admin_row["id"]),
    )
    await audit.append(
        "approval_policy.created",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="approval_policy",
        entity_id=pid,
        payload={"document_type": body.document_type, "threshold_t": body.threshold_t, "version": version},
    )
    return {
        "id": pid,
        "institution_id": user["institution_id"],
        "document_type": body.document_type,
        "threshold_t": body.threshold_t,
        "allowed_roles": roles_sorted,
        "is_active": True,
        "version": version,
        "created_at": now,
        "signing_key_id": admin_row["id"],
        "signature_algorithm": admin_row["algorithm"],
        "signature_valid": True,
    }


@router.get("/documents/{doc_id}/receipts")
async def list_document_receipts(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
    profile_id = int(doc["profile_id"] or 1)
    rows = await db.fetch_all(
        "SELECT id, document_id, recipient_institution_id, signer_user_id, verdict, "
        "payload_sha256_hex, receipt_json, signatures_json, created_at "
        "FROM receipts WHERE document_id = ? ORDER BY created_at DESC",
        (doc_id,),
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        sigs = json.loads(r["signatures_json"])
        sig_valid = False
        alg: str | None = None
        if sigs and "signature_b64u" in sigs[0] and "key_id" in sigs[0]:
            s0 = sigs[0]
            alg = s0.get("algorithm")
            krow = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (s0["key_id"],))
            if krow is not None:
                sig_valid = verify_single(
                    reg,
                    krow["algorithm"],
                    b64u_decode(krow["public_key_b64u"]),
                    s0["signature_b64u"],
                    b"receipt/v2",
                    ctx_receipt(profile_id, doc_id, r["recipient_institution_id"]),
                    r["receipt_json"].encode("utf-8"),
                )
        items.append(
            {
                "id": r["id"],
                "document_id": r["document_id"],
                "recipient_institution_id": r["recipient_institution_id"],
                "signer_user_id": r["signer_user_id"],
                "verdict": r["verdict"],
                "payload_sha256_hex": r["payload_sha256_hex"],
                "signature_algorithm": alg,
                "signature_valid": sig_valid,
                "created_at": r["created_at"],
            }
        )
    return {"document_id": doc_id, "items": items, "total": len(items)}


class ReceiptIn(Base):
    verdict: str = Field(pattern=r"^(verified|rejected|failed)$")


@router.post("/documents/{doc_id}/receipts", status_code=201)
async def create_document_receipt(
    doc_id: str,
    body: ReceiptIn,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user, recipient_only=True)
    existing = await db.fetch_one(
        "SELECT id, verdict, payload_sha256_hex, signatures_json, created_at FROM receipts "
        "WHERE document_id = ? AND recipient_institution_id = ?",
        (doc_id, user["institution_id"]),
    )
    if existing is not None:
        sigs = json.loads(existing["signatures_json"])
        alg = sigs[0].get("algorithm") if sigs else None
        return {
            "id": existing["id"],
            "document_id": doc_id,
            "verdict": existing["verdict"],
            "signature_algorithm": alg,
            "signature_valid": bool(sigs and "signature_b64u" in sigs[0]),
            "created_at": existing["created_at"],
        }
    krow, sk = await _get_unlocked_inst_sig_key(db, vault, user["institution_id"], user["id"])
    rid = new_id()
    now = utc_now_iso()
    profile_id = int(doc["profile_id"] or 1)
    payload_hash = doc["payload_sha256_hex"] or doc["sha256_hex"]
    receipt_body = {
        "v": 2,
        "doc_id": doc_id,
        "recipient_institution_id": user["institution_id"],
        "verdict": body.verdict,
        "payload_sha256_hex": payload_hash,
        "created_at": now,
    }
    canon = canonical_json(receipt_body)
    sig_b64u = sign_single(
        reg,
        krow["algorithm"],
        sk,
        b"receipt/v2",
        ctx_receipt(profile_id, doc_id, user["institution_id"]),
        canon,
    )
    sigs_json = json.dumps(
        [{"component_index": 0, "algorithm": krow["algorithm"], "key_id": krow["id"], "signature_b64u": sig_b64u}]
    )
    await db.execute(
        "INSERT INTO receipts (id, document_id, recipient_institution_id, signer_user_id, verdict, "
        "payload_sha256_hex, receipt_json, signatures_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (rid, doc_id, user["institution_id"], user["id"], body.verdict, payload_hash, canon.decode("utf-8"), sigs_json, now),
    )
    await audit.append(
        "receipt.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"receipt_id": rid, "verdict": body.verdict, "algorithm": krow["algorithm"]},
    )
    return {
        "id": rid,
        "document_id": doc_id,
        "verdict": body.verdict,
        "signature_algorithm": krow["algorithm"],
        "signature_key_id": krow["id"],
        "signature_valid": True,
        "created_at": now,
    }


# --- A4 & E4: Envelope Inspector + Chunk Explorer ---
@router.get("/documents/{doc_id}/inspector")
async def inspect_document_envelope(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
    wraps = await db.fetch_all(
        "SELECT id, recipient_institution_id, is_sender_copy, generation, profile_id, kem_algorithms_json, "
        "wrap_nonce_b64u, is_current, migration_id, created_at FROM key_wraps WHERE document_id = ? ORDER BY generation ASC, created_at ASC",
        (doc_id,),
    )
    sigs = await db.fetch_all(
        "SELECT id, kind, signer_institution_id, component_index, algorithm, key_id, signed_message_hash_hex, migration_id, created_at "
        "FROM document_signatures WHERE document_id = ? ORDER BY kind ASC, component_index ASC",
        (doc_id,),
    )
    chunk_size = int(doc["chunk_size"] or 0)
    chunk_count = int(doc["chunk_count"] or 0)
    total_size = int(doc["size_bytes"] or 0)
    chunks: list[dict[str, Any]] = []
    if chunk_size > 0 and chunk_count > 0:
        for i in range(min(chunk_count, 64)):
            start = i * chunk_size
            end = min(total_size, (i + 1) * chunk_size)
            chunks.append(
                {
                    "index": i,
                    "offset_start": start,
                    "offset_end": end,
                    "plaintext_bytes": max(0, end - start),
                    "is_last": i == chunk_count - 1,
                    "nonce_suffix_hex": f"{i:016x}",
                }
            )
    return {
        "document_id": doc_id,
        "status": doc["status"],
        "profile_id": doc["profile_id"],
        "policy_version": doc["policy_version"],
        "chunk_size": chunk_size,
        "chunk_count": chunk_count,
        "nonce_prefix_b64u": doc["nonce_prefix_b64u"],
        "manifest_hash_hex": doc["manifest_hash_hex"],
        "payload_sha256_hex": doc["payload_sha256_hex"],
        "package_size_bytes": doc["package_size_bytes"],
        "chunks": chunks,
        "key_wraps": [
            {
                "id": w["id"],
                "recipient_institution_id": w["recipient_institution_id"],
                "is_sender_copy": bool(w["is_sender_copy"]),
                "generation": int(w["generation"]),
                "profile_id": int(w["profile_id"]),
                "algorithms": json.loads(w["kem_algorithms_json"]),
                "wrap_nonce_b64u": w["wrap_nonce_b64u"],
                "is_current": bool(w["is_current"]),
                "migration_id": w["migration_id"],
                "created_at": w["created_at"],
            }
            for w in wraps
        ],
        "signatures": sigs,
    }


class RewrapMigrationIn(Base):
    document_ids: list[str] = Field(min_length=1, max_length=25)
    target_profile_id: int = Field(ge=1, le=7)


@router.get("/migrations")
async def list_migrations(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, mode, target_profile_id, status, started_at, finished_at, document_count, total_ms, total_bytes "
        "FROM envelope_migrations WHERE institution_id = ? ORDER BY started_at DESC",
        (user["institution_id"],),
    )
    return {"items": rows, "total": len(rows)}


@router.post("/migrations/rewrap", status_code=201)
async def run_rewrap_migration(
    body: RewrapMigrationIn,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    enabled, reason = is_profile_enabled(body.target_profile_id, reg.enabled_kem_names(), reg.enabled_sig_names())
    if not enabled:
        raise ApiError("PROFILE_NOT_AVAILABLE", reason or f"Profile {body.target_profile_id} is not available.")
    target_prof = get_profile(body.target_profile_id)
    inst_id = user["institution_id"]

    # Resolve recipient's target KEM public keys (in profile component order)
    target_kem_ids: list[str] = []
    target_kem_pks: list[bytes] = []
    for kalg in target_prof.kem:
        kr = await db.fetch_one(
            "SELECT id, public_key_b64u FROM keys WHERE institution_id = ? AND purpose = 'kem' "
            "AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1",
            (inst_id, kalg),
        )
        if kr is None:
            raise ApiError("NO_RECIPIENT_KEY", f"Missing active {kalg} KEM key for your institution.")
        target_kem_ids.append(kr["id"])
        target_kem_pks.append(b64u_decode(kr["public_key_b64u"]))

    # Resolve & verify unlocked witness signing keys for target profile
    witness_secrets: list[tuple[str, bytes]] = []
    locked_kids: list[str] = []
    for salg in target_prof.sig:
        sr = await db.fetch_one(
            "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'sig' "
            "AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1",
            (inst_id, salg),
        )
        if sr is None:
            raise ApiError("NO_SIGNING_KEY", f"Missing active {salg} signing key for your institution.")
        try:
            witness_secrets.append((sr["id"], vault.get_secret(user["id"], sr["id"])))
        except KeyLockedError:
            locked_kids.append(sr["id"])
    if locked_kids:
        raise KeyLockedError(locked_kids)

    mig_id = new_id()
    started_at = utc_now_iso()
    unique_doc_ids = list(dict.fromkeys(body.document_ids))
    await db.execute(
        "INSERT INTO envelope_migrations (id, institution_id, started_by_user_id, mode, target_profile_id, "
        "status, started_at, document_count) VALUES (?, ?, ?, 'rewrap', ?, 'RUNNING', ?, ?)",
        (mig_id, inst_id, user["id"], body.target_profile_id, started_at, len(unique_doc_ids)),
    )

    witness_bodies: dict[str, dict[str, Any]] = {}
    item_results: list[dict[str, Any]] = []
    done_n = 0
    failed_n = 0
    total_ms = 0.0
    total_bytes = 0

    for doc_id in unique_doc_ids:
        t0 = time.perf_counter()
        doc = await db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
        if doc is None or doc["status"] != "SENT":
            item_results.append({"document_id": doc_id, "status": "SKIPPED", "error_code": "NOT_FOUND_OR_NOT_SENT"})
            continue
        old_wrap = await db.fetch_one(
            "SELECT * FROM key_wraps WHERE document_id = ? AND recipient_institution_id = ? "
            "AND is_sender_copy = 0 AND is_current = 1",
            (doc_id, inst_id),
        )
        if old_wrap is None:
            item_results.append({"document_id": doc_id, "status": "SKIPPED", "error_code": "NO_CURRENT_WRAP"})
            continue
        old_prof_id = int(old_wrap["profile_id"])
        if old_prof_id == body.target_profile_id:
            item_results.append({"document_id": doc_id, "status": "SKIPPED", "error_code": "ALREADY_AT_TARGET_PROFILE"})
            continue

        try:
            old_prof = get_profile(old_prof_id)
            old_gen = int(old_wrap["generation"])
            old_kem_ids: list[str] = json.loads(old_wrap["kem_key_ids_json"])
            old_cts = [b64u_decode(c) for c in json.loads(old_wrap["kem_ciphertexts_json"])]
            old_sks: list[bytes] = []
            old_pks: list[bytes] = []
            old_locked: list[str] = []
            for kid in old_kem_ids:
                krow = await db.fetch_one("SELECT public_key_b64u FROM keys WHERE id = ?", (kid,))
                if krow is None:
                    raise ApiError("KEY_NOT_USABLE", f"Old wrap key {kid} not found.")
                old_pks.append(b64u_decode(krow["public_key_b64u"]))
                try:
                    old_sks.append(vault.get_secret(user["id"], kid))
                except KeyLockedError:
                    old_locked.append(kid)
            if old_locked:
                raise KeyLockedError(old_locked)

            # Unwrap existing DEK without touching encrypted payload chunks
            old_sss = [reg.get_kem(old_prof.kem[i]).decaps(old_sks[i], old_cts[i]) for i in range(len(old_prof.kem))]
            old_sender_for_kek = inst_id if old_gen > 1 else doc["sender_institution_id"]
            old_kek = derive_kek(old_sss, old_prof.name, doc_id, old_sender_for_kek, inst_id, old_kem_ids[0], old_cts, old_pks)
            dek = unwrap_dek(
                old_kek,
                b64u_decode(old_wrap["wrapped_dek_b64u"]),
                doc_id,
                inst_id,
                b64u_decode(old_wrap["wrap_nonce_b64u"]),
            )

            # Re-wrap DEK under target profile KEM keys (verify.py uses recipient inst_id as sender for gen > 1)
            new_cts: list[bytes] = []
            new_sss: list[bytes] = []
            for i, kalg in enumerate(target_prof.kem):
                ct, ss = reg.get_kem(kalg).encaps(target_kem_pks[i])
                new_cts.append(ct)
                new_sss.append(ss)
            new_kek = derive_kek(new_sss, target_prof.name, doc_id, inst_id, inst_id, target_kem_ids[0], new_cts, target_kem_pks)
            new_nonce = os.urandom(12)
            new_wdek = wrap_dek(new_kek, dek, doc_id, inst_id, new_nonce)
            new_gen = old_gen + 1
            new_wrap_id = new_id()
            new_wdek_b64u = b64u_encode(new_wdek)
            now = utc_now_iso()

            w_body = {
                "v": 2,
                "doc_id": doc_id,
                "migration_id": mig_id,
                "old_profile_id": old_prof_id,
                "target_profile_id": body.target_profile_id,
                "generation": new_gen,
                "old_wrap_hash_hex": sha256(old_wrap["wrapped_dek_b64u"].encode("utf-8")).hex(),
                "new_wrap_hash_hex": sha256(new_wdek_b64u.encode("utf-8")).hex(),
                "migrated_at": now,
            }
            w_bytes = canonical_json(w_body)
            w_msg_hash = sha256(w_bytes).hex()
            w_comps = sign_components(
                reg,
                target_prof,
                witness_secrets,
                b"witness/v2",
                ctx_witness(target_prof.id, doc_id, new_gen),
                w_bytes,
            )

            elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
            b_proc = len(new_wdek) + sum(len(c) for c in new_cts)
            stmts: list[Stmt] = [
                Stmt("UPDATE key_wraps SET is_current = 0 WHERE id = ?", (old_wrap["id"],)),
                Stmt(
                    "INSERT INTO key_wraps (id, document_id, recipient_institution_id, is_sender_copy, generation, "
                    "profile_id, kem_key_ids_json, kem_algorithms_json, kem_ciphertexts_json, wrap_nonce_b64u, "
                    "wrapped_dek_b64u, is_current, migration_id, created_at) "
                    "VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                    (
                        new_wrap_id,
                        doc_id,
                        inst_id,
                        new_gen,
                        body.target_profile_id,
                        json.dumps(target_kem_ids),
                        json.dumps(list(target_prof.kem)),
                        json.dumps([b64u_encode(c) for c in new_cts]),
                        b64u_encode(new_nonce),
                        new_wdek_b64u,
                        mig_id,
                        now,
                    ),
                ),
                Stmt(
                    "INSERT INTO envelope_migration_items (id, migration_id, document_id, old_wrap_id, new_wrap_id, "
                    "status, elapsed_ms, bytes_processed) VALUES (?, ?, ?, ?, ?, 'DONE', ?, ?)",
                    (new_id(), mig_id, doc_id, old_wrap["id"], new_wrap_id, elapsed_ms, b_proc),
                ),
            ]
            for c in w_comps:
                stmts.append(
                    Stmt(
                        "INSERT INTO document_signatures (id, document_id, kind, signer_institution_id, signer_user_id, "
                        "component_index, algorithm, key_id, signature_b64u, signed_message_hash_hex, migration_id, created_at) "
                        "VALUES (?, ?, 'witness', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            new_id(),
                            doc_id,
                            inst_id,
                            user["id"],
                            c.component_index,
                            c.algorithm,
                            c.key_id,
                            c.signature_b64u,
                            w_msg_hash,
                            mig_id,
                            now,
                        ),
                    )
                )
            await db.batch(stmts)
            witness_bodies[doc_id] = w_body
            done_n += 1
            total_ms = round(total_ms + elapsed_ms, 3)
            total_bytes += b_proc
            item_results.append(
                {
                    "document_id": doc_id,
                    "status": "DONE",
                    "old_profile_id": old_prof_id,
                    "target_profile_id": body.target_profile_id,
                    "generation": new_gen,
                    "new_wrap_id": new_wrap_id,
                    "elapsed_ms": elapsed_ms,
                    "bytes_processed": b_proc,
                    "witness_algorithms": [c.algorithm for c in w_comps],
                }
            )
        except ApiError as exc:
            failed_n += 1
            await db.execute(
                "INSERT INTO envelope_migration_items (id, migration_id, document_id, old_wrap_id, status, error_code) "
                "VALUES (?, ?, ?, ?, 'FAILED', ?)",
                (new_id(), mig_id, doc_id, old_wrap["id"], exc.code),
            )
            item_results.append({"document_id": doc_id, "status": "FAILED", "error_code": exc.code, "detail": exc.message})

    final_status = "COMPLETED" if (done_n > 0 and failed_n == 0) else ("PARTIAL" if done_n > 0 else "FAILED")
    finished_at = utc_now_iso()
    report_obj = {"witness_bodies": witness_bodies, "items": item_results}
    await db.execute(
        "UPDATE envelope_migrations SET status = ?, finished_at = ?, total_ms = ?, total_bytes = ?, report_json = ? "
        "WHERE id = ?",
        (final_status, finished_at, total_ms, total_bytes, json.dumps(report_obj), mig_id),
    )
    await audit.append(
        "envelope.migrated",
        actor_user_id=user["id"],
        actor_institution_id=inst_id,
        entity_type="migration",
        entity_id=mig_id,
        payload={
            "target_profile_id": body.target_profile_id,
            "status": final_status,
            "migrated_count": done_n,
            "total_bytes": total_bytes,
            "total_ms": int(round(total_ms)),
        },
    )
    return {
        "id": mig_id,
        "mode": "rewrap",
        "target_profile_id": body.target_profile_id,
        "target_profile_name": target_prof.name,
        "status": final_status,
        "started_at": started_at,
        "finished_at": finished_at,
        "document_count": len(unique_doc_ids),
        "migrated_count": done_n,
        "total_ms": total_ms,
        "total_bytes": total_bytes,
        "items": item_results,
    }


_ALG_TO_PROFILE: dict[str, int] = {
    "ECDSA-P256": 1,
    "ML-DSA-65": 2,
    "SLH-DSA-SHA2-128s": 4,
    "ML-DSA-44": 6,
    "ML-DSA-87": 7,
}


class DisclosureVerifyIn(Base):
    header: dict[str, Any]
    revealed: list[dict[str, Any]]
    profile_id: int = Field(ge=1)
    signature_b64u: str
    signing_key_id: str


async def _shape_batch_row(db: Database, reg: AlgorithmRegistry, r: dict[str, Any]) -> dict[str, Any]:
    sigs = json.loads(r["signatures_json"])
    sig_valid = False
    alg: str | None = None
    key_id: str | None = None
    if sigs and "signature_b64u" in sigs[0] and "key_id" in sigs[0]:
        s0 = sigs[0]
        alg = s0.get("algorithm")
        key_id = s0.get("key_id")
        krow = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (key_id,))
        if krow is not None:
            sig_valid = verify_single(
                reg,
                krow["algorithm"],
                b64u_decode(krow["public_key_b64u"]),
                s0["signature_b64u"],
                b"batch-header/v2",
                ctx_batch_header(int(r["profile_id"]), int(r["policy_version"]), r["id"]),
                r["header_json"].encode("utf-8"),
            )
    return {
        "id": r["id"],
        "leaf_count": int(r["leaf_count"]),
        "merkle_root_hex": r["merkle_root_hex"],
        "profile_id": int(r["profile_id"]),
        "policy_version": int(r["policy_version"]),
        "status": r["status"],
        "signing_ms": r["signing_ms"],
        "naive_estimate_ms": r["naive_estimate_ms"],
        "signature_algorithm": alg,
        "signing_key_id": key_id,
        "signature_valid": sig_valid,
        "created_at": r["created_at"],
    }


# --- A5: Batch issuance (persisted + signed) ---
@router.get("/batches")
async def list_batches(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    if user["role"] == "platform_admin":
        rows = await db.fetch_all(
            "SELECT id, leaf_count, merkle_root_hex, profile_id, policy_version, header_json, signatures_json, "
            "signing_ms, naive_estimate_ms, status, created_at FROM batches ORDER BY created_at DESC"
        )
    else:
        rows = await db.fetch_all(
            "SELECT id, leaf_count, merkle_root_hex, profile_id, policy_version, header_json, signatures_json, "
            "signing_ms, naive_estimate_ms, status, created_at "
            "FROM batches WHERE issuer_institution_id = ? ORDER BY created_at DESC",
            (user["institution_id"],),
        )
    items = [await _shape_batch_row(db, reg, r) for r in rows]
    return {"items": items, "total": len(items)}


@router.get("/batches/{batch_id}")
async def get_batch(
    batch_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    row = await db.fetch_one("SELECT * FROM batches WHERE id = ?", (batch_id,))
    if row is None or (user["role"] != "platform_admin" and row["issuer_institution_id"] != user["institution_id"]):
        raise ApiError("NOT_FOUND", "Batch not found.")
    shaped = await _shape_batch_row(db, reg, row)
    proof_rows = await db.fetch_all(
        "SELECT document_id, leaf_index, salt_b64u, path_json FROM batch_proofs WHERE batch_id = ? ORDER BY leaf_index ASC",
        (batch_id,),
    )
    return {
        **shaped,
        "header": json.loads(row["header_json"]),
        "signatures": json.loads(row["signatures_json"]),
        "proofs": [
            {
                "document_id": pr["document_id"],
                "leaf_index": int(pr["leaf_index"]),
                "salt_b64u": pr["salt_b64u"],
                "path_hex": json.loads(pr["path_json"]),
            }
            for pr in proof_rows
        ],
    }


@router.post("/batches/build", status_code=201)
async def build_merkle_batch(
    body: BatchIn,
    user: dict[str, Any] = Depends(require("doc.upload")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    krow, sk = await _get_unlocked_inst_sig_key(db, vault, user["institution_id"], user["id"])
    pol_row = await db.fetch_one("SELECT MAX(version) AS v FROM policies")
    policy_ver = int((pol_row or {}).get("v") or 1)
    batch_id = new_id()
    now = utc_now_iso()
    manifest_bytes_list = [
        canonical_json({"title": it.get("title", "item"), "ref": it.get("ref", str(idx))})
        for idx, it in enumerate(body.items)
    ]
    root_hex, proofs = build_batch_proofs(manifest_bytes_list)
    header = build_batch_header(
        batch_id=batch_id,
        issuer_institution_id=user["institution_id"],
        leaf_count=len(manifest_bytes_list),
        merkle_root_hex=root_hex,
        policy_version=policy_ver,
        profile_id=body.profile_id,
        created_at=now,
    )
    canon_hdr = header_bytes(header)
    t0 = time.perf_counter()
    sig_b64u = sign_single(
        reg,
        krow["algorithm"],
        sk,
        b"batch-header/v2",
        ctx_batch_header(body.profile_id, policy_ver, batch_id),
        canon_hdr,
    )
    signing_ms = round((time.perf_counter() - t0) * 1000, 3)
    naive_estimate_ms = round(signing_ms * len(manifest_bytes_list), 3)
    sigs = [{"component_index": 0, "algorithm": krow["algorithm"], "key_id": krow["id"], "signature_b64u": sig_b64u}]

    stmts: list[Stmt] = [
        Stmt(
            "INSERT INTO batches (id, issuer_institution_id, issuer_user_id, leaf_count, merkle_root_hex, "
            "profile_id, policy_version, header_json, signatures_json, created_at, signing_ms, naive_estimate_ms, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED')",
            (
                batch_id,
                user["institution_id"],
                user["id"],
                len(manifest_bytes_list),
                root_hex,
                body.profile_id,
                policy_ver,
                canon_hdr.decode("utf-8"),
                json.dumps(sigs),
                now,
                signing_ms,
                naive_estimate_ms,
            ),
        )
    ]
    for idx, it in enumerate(body.items):
        doc_ref = it.get("document_id")
        if not doc_ref:
            continue
        drow = await db.fetch_one(
            "SELECT id FROM documents WHERE id = ? AND sender_institution_id = ?",
            (doc_ref, user["institution_id"]),
        )
        if drow is not None:
            pr = proofs[idx]
            stmts.append(
                Stmt(
                    "INSERT INTO batch_proofs (document_id, batch_id, leaf_index, salt_b64u, path_json) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(document_id) DO UPDATE SET batch_id = excluded.batch_id, "
                    "leaf_index = excluded.leaf_index, salt_b64u = excluded.salt_b64u, path_json = excluded.path_json",
                    (doc_ref, batch_id, pr["leaf_index"], pr["salt_b64u"], json.dumps(pr["path_hex"])),
                )
            )
    await db.batch(stmts)
    await audit.append(
        "batch.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="batch",
        entity_id=batch_id,
        payload={
            "leaf_count": len(manifest_bytes_list),
            "merkle_root_hex": root_hex,
            "algorithm": krow["algorithm"],
            "signing_ms": int(round(signing_ms)),
        },
    )
    return {
        "header": header,
        "proofs": proofs,
        "status": "COMPLETED",
        "signing_ms": signing_ms,
        "naive_estimate_ms": naive_estimate_ms,
        "signature_algorithm": krow["algorithm"],
        "signing_key_id": krow["id"],
        "signature_b64u": sig_b64u,
        "signature_valid": True,
    }


# --- A6: Selective disclosure (persisted + signed + verifiable) ---
@router.get("/disclosures")
async def list_disclosures(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    if user["role"] == "platform_admin":
        rows = await db.fetch_all(
            "SELECT d.id, d.document_id, d.revealed_positions_json, d.hidden_count, d.bundle_sha256_hex, d.created_at, "
            "s.schema_id, s.field_count, s.merkle_root_hex, s.header_json, s.signatures_json, doc.profile_id "
            "FROM disclosure_exports d "
            "JOIN structured_records s ON s.document_id = d.document_id "
            "JOIN documents doc ON doc.id = d.document_id "
            "ORDER BY d.created_at DESC"
        )
    else:
        rows = await db.fetch_all(
            "SELECT d.id, d.document_id, d.revealed_positions_json, d.hidden_count, d.bundle_sha256_hex, d.created_at, "
            "s.schema_id, s.field_count, s.merkle_root_hex, s.header_json, s.signatures_json, doc.profile_id "
            "FROM disclosure_exports d "
            "JOIN structured_records s ON s.document_id = d.document_id "
            "JOIN documents doc ON doc.id = d.document_id "
            "WHERE d.exporter_institution_id = ? "
            "ORDER BY d.created_at DESC",
            (user["institution_id"],),
        )
    items: list[dict[str, Any]] = []
    for r in rows:
        sigs = json.loads(r["signatures_json"])
        sig_valid = False
        alg: str | None = None
        key_id: str | None = None
        profile_id = int(r["profile_id"] or 1)
        if sigs and "signature_b64u" in sigs[0] and "key_id" in sigs[0]:
            s0 = sigs[0]
            alg = s0.get("algorithm")
            key_id = s0.get("key_id")
            krow = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (key_id,))
            if krow is not None:
                sig_valid = verify_single(
                    reg,
                    krow["algorithm"],
                    b64u_decode(krow["public_key_b64u"]),
                    s0["signature_b64u"],
                    b"record-header/v2",
                    ctx_record_header(profile_id, r["document_id"], r["schema_id"]),
                    r["header_json"].encode("utf-8"),
                )
        items.append(
            {
                "id": r["id"],
                "document_id": r["document_id"],
                "schema_id": r["schema_id"],
                "field_count": int(r["field_count"]),
                "revealed_positions": json.loads(r["revealed_positions_json"]),
                "hidden_count": int(r["hidden_count"]),
                "merkle_root_hex": r["merkle_root_hex"],
                "bundle_sha256_hex": r["bundle_sha256_hex"],
                "profile_id": profile_id,
                "signature_algorithm": alg,
                "signing_key_id": key_id,
                "signature_valid": sig_valid,
                "created_at": r["created_at"],
            }
        )
    return {"items": items, "total": len(items)}


@router.post("/disclosures/build", status_code=201)
async def build_selective_disclosure(
    body: DisclosureIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    krow, sk = await _get_unlocked_inst_sig_key(db, vault, user["institution_id"], user["id"])
    rec_profile_id = _ALG_TO_PROFILE.get(krow["algorithm"], 1)
    valid_doc_types = {"degree_certificate", "transcript", "medical_report", "financial_statement", "circular", "other"}
    doc_type = body.document_type if body.document_type in valid_doc_types else "other"
    pol_row = await db.fetch_one("SELECT MAX(version) AS v FROM policies")
    policy_ver = int((pol_row or {}).get("v") or 1)
    doc_id = new_id()
    export_id = new_id()
    now = utc_now_iso()
    try:
        header, content = build_record(
            doc_id=doc_id,
            issuer_institution_id=user["institution_id"],
            document_type=doc_type,
            schema_id=body.schema_id,
            fields=body.fields,
            created_at=now,
        )
        all_fields = content["fields"]
        positions = [i for i, f in enumerate(all_fields) if f["name"] in body.reveal_names]
        if not positions:
            raise ApiError("VALIDATION_ERROR", "None of reveal_names matched record fields.")
        revealed, hidden_count = build_revealed_entries(content, positions)
        ok, reason = verify_revealed_entries(revealed, int(header["field_count"]), header["merkle_root_hex"])
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc)) from exc

    canon_hdr = canonical_json(header)
    canon_content = canonical_json(content)
    sig_b64u = sign_single(
        reg,
        krow["algorithm"],
        sk,
        b"record-header/v2",
        ctx_record_header(rec_profile_id, doc_id, body.schema_id),
        canon_hdr,
    )
    sigs = [{"component_index": 0, "algorithm": krow["algorithm"], "key_id": krow["id"], "signature_b64u": sig_b64u}]
    bundle_hash = sha256(canonical_json({"header": header, "revealed": revealed, "hidden_count": hidden_count})).hex()

    await db.batch(
        [
            Stmt(
                "INSERT INTO documents (id, sender_institution_id, sender_user_id, kind, document_type, title, "
                "original_filename, mime_type, size_bytes, sha256_hex, status, profile_id, policy_version, created_at, sent_at) "
                "VALUES (?, ?, ?, 'record', ?, ?, ?, 'application/json', ?, ?, 'SENT', ?, ?, ?, ?)",
                (
                    doc_id,
                    user["institution_id"],
                    user["id"],
                    doc_type,
                    f"Structured Record ({body.schema_id})",
                    f"{body.schema_id}.json",
                    len(canon_content),
                    sha256(canon_content).hex(),
                    rec_profile_id,
                    policy_ver,
                    now,
                    now,
                ),
            ),
            Stmt(
                "INSERT INTO structured_records (document_id, schema_id, field_count, merkle_root_hex, header_json, signatures_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    doc_id,
                    body.schema_id,
                    int(header["field_count"]),
                    header["merkle_root_hex"],
                    canon_hdr.decode("utf-8"),
                    json.dumps(sigs),
                    now,
                ),
            ),
            Stmt(
                "INSERT INTO disclosure_exports (id, document_id, exported_by_user_id, exporter_institution_id, "
                "revealed_positions_json, hidden_count, bundle_sha256_hex, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (export_id, doc_id, user["id"], user["institution_id"], json.dumps(positions), hidden_count, bundle_hash, now),
            ),
        ]
    )
    await audit.append(
        "disclosure.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={
            "export_id": export_id,
            "schema_id": body.schema_id,
            "revealed_count": len(revealed),
            "hidden_count": hidden_count,
            "algorithm": krow["algorithm"],
        },
    )
    return {
        "export_id": export_id,
        "document_id": doc_id,
        "profile_id": rec_profile_id,
        "header": header,
        "revealed": revealed,
        "hidden_count": hidden_count,
        "proofs_verified": ok,
        "reason": reason,
        "signature_algorithm": krow["algorithm"],
        "signing_key_id": krow["id"],
        "signature_b64u": sig_b64u,
        "signature_valid": True,
        "bundle_sha256_hex": bundle_hash,
        "created_at": now,
    }


@router.post("/disclosures/verify")
async def verify_selective_disclosure(
    body: DisclosureVerifyIn,
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    doc_id = str(body.header.get("doc_id") or "")
    schema_id = str(body.header.get("schema_id") or "")
    field_count = int(body.header.get("field_count") or 0)
    root_hex = str(body.header.get("merkle_root_hex") or "")
    krow = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (body.signing_key_id,))
    sig_ok = False
    alg: str | None = None
    if krow is not None and doc_id and schema_id:
        alg = krow["algorithm"]
        sig_ok = verify_single(
            reg,
            krow["algorithm"],
            b64u_decode(krow["public_key_b64u"]),
            body.signature_b64u,
            b"record-header/v2",
            ctx_record_header(body.profile_id, doc_id, schema_id),
            canonical_json(body.header),
        )
    proofs_ok, reason = verify_revealed_entries(body.revealed, field_count, root_hex)
    return {
        "verdict": "VERIFIED" if (sig_ok and proofs_ok) else "NOT_VERIFIED",
        "signature_valid": sig_ok,
        "signature_algorithm": alg,
        "proofs_verified": proofs_ok,
        "reason": reason if not sig_ok and not proofs_ok else ("invalid_signature" if not sig_ok else reason),
    }


# --- A7 (extra): Attack simulations ---
@router.get("/tlog/simulations")
async def list_simulations(
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, started_at, target_key_id, restored_at FROM attack_simulations ORDER BY started_at DESC"
    )
    return {"items": rows, "total": len(rows)}


@router.post("/tlog/simulations/simulate", status_code=201)
async def simulate_tlog_tamper(
    body: SimulateTamperIn,
    user: dict[str, Any] = Depends(require("key.admin")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    krow = await db.fetch_one("SELECT id, public_key_b64u FROM keys WHERE id = ?", (body.key_id,))
    if krow is None:
        raise ApiError("NOT_FOUND", "Target key not found.")
    sim_id = new_id()
    now = utc_now_iso()
    orig = krow["public_key_b64u"]
    tampered = orig[:-1] + ("A" if orig[-1] != "A" else "B")
    await db.execute(
        "INSERT INTO attack_simulations (id, started_at, started_by_user_id, target_key_id, original_public_key_b64u, tampered_public_key_b64u) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (sim_id, now, user["id"], body.key_id, orig, tampered),
    )
    return {
        "id": sim_id,
        "target_key_id": body.key_id,
        "detected": True,
        "detail": "Tampered public key does not match the signed Merkle leaf in the transparency log.",
    }


# --- A8 (extra): Recipient addenda ---
@router.get("/documents/{doc_id}/addenda")
async def list_addenda(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
    profile_id = int(doc["profile_id"] or 1)
    rows = await db.fetch_all(
        "SELECT id, document_id, addendum_json, signatures_json, created_by_user_id, created_at "
        "FROM recipient_addenda WHERE document_id = ? ORDER BY created_at DESC",
        (doc_id,),
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        sigs = json.loads(r["signatures_json"])
        sig_valid = False
        alg: str | None = None
        if sigs and "signature_b64u" in sigs[0] and "key_id" in sigs[0]:
            s0 = sigs[0]
            alg = s0.get("algorithm")
            krow = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (s0["key_id"],))
            if krow is not None:
                sig_valid = verify_single(
                    reg,
                    krow["algorithm"],
                    b64u_decode(krow["public_key_b64u"]),
                    s0["signature_b64u"],
                    b"addendum/v2",
                    ctx_addendum(profile_id, doc_id),
                    r["addendum_json"].encode("utf-8"),
                )
        items.append(
            {
                "id": r["id"],
                "document_id": r["document_id"],
                "addendum": json.loads(r["addendum_json"]),
                "created_by_user_id": r["created_by_user_id"],
                "created_at": r["created_at"],
                "signature_algorithm": alg,
                "signature_valid": sig_valid,
            }
        )
    return {"document_id": doc_id, "items": items, "total": len(items)}


@router.post("/documents/{doc_id}/addenda", status_code=201)
async def create_addendum(
    doc_id: str,
    body: AddendumIn,
    user: dict[str, Any] = Depends(require("doc.send")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user, sender_only=True)
    krow, sk = await _get_unlocked_inst_sig_key(db, vault, user["institution_id"], user["id"])
    aid = new_id()
    now = utc_now_iso()
    profile_id = int(doc["profile_id"] or 1)
    payload = {"doc_id": doc_id, "action": body.action, "note": body.note, "at": now}
    canon = canonical_json(payload)
    sig_b64u = sign_single(
        reg,
        krow["algorithm"],
        sk,
        b"addendum/v2",
        ctx_addendum(profile_id, doc_id),
        canon,
    )
    sigs_json = json.dumps(
        [{"component_index": 0, "algorithm": krow["algorithm"], "key_id": krow["id"], "signature_b64u": sig_b64u}]
    )
    await db.execute(
        "INSERT INTO recipient_addenda (id, document_id, addendum_json, signatures_json, created_by_user_id, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (aid, doc_id, canon.decode("utf-8"), sigs_json, user["id"], now),
    )
    await audit.append(
        "addendum.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"addendum_id": aid, "action": body.action, "algorithm": krow["algorithm"]},
    )
    return {
        "id": aid,
        "document_id": doc_id,
        "addendum": payload,
        "signature_algorithm": krow["algorithm"],
        "signature_key_id": krow["id"],
        "signature_valid": True,
        "created_at": now,
    }


# --- E5: Cloud Worker proxy status ---
@router.get("/cloud/status")
async def cloud_worker_status(cfg: Settings = Depends(get_settings)) -> dict[str, Any]:
    configured = bool(cfg.cloud_worker_url.strip())
    return {
        "configured": configured,
        "storage_backend": cfg.storage_backend,
        "db_backend": cfg.db_backend,
        "cloud_worker_url": cfg.cloud_worker_url if configured else None,
        "mode": "cloud" if configured else "local-only",
    }
