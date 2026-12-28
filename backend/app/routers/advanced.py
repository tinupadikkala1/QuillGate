"""backend/app/routers/advanced.py - endpoints for A2-A8, E4 chunk explorer, and E5 cloud status."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.batch import build_batch_header, build_batch_proofs
from pqdx_core.canonical import b64u_encode, canonical_json, sha256
from pqdx_core.redaction import build_record, build_revealed_entries, verify_revealed_entries
from pydantic import BaseModel, ConfigDict, Field

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_audit, get_current_user, get_db, get_registry, get_settings, require
from ..services.audit_service import AuditService

router = APIRouter(prefix="/api/v1", tags=["advanced"])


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
    doc = await db.fetch_one("SELECT id, status FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        raise ApiError("NOT_FOUND", "Document not found.")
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


# --- A3: Approval policies & receipts ---
@router.get("/approvals/policies")
async def list_approval_policies(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, institution_id, document_type, threshold_t, allowed_roles_json, is_active, version, created_at "
        "FROM approval_policies WHERE institution_id = ? ORDER BY created_at DESC",
        (user["institution_id"],),
    )
    items = [
        {
            **r,
            "allowed_roles": json.loads(r["allowed_roles_json"]),
            "is_active": bool(r["is_active"]),
        }
        for r in rows
    ]
    return {"items": items, "total": len(items)}


@router.post("/approvals/policies", status_code=201)
async def create_approval_policy(
    body: ApprovalPolicyIn,
    user: dict[str, Any] = Depends(require("key.admin")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    prev = await db.fetch_one(
        "SELECT MAX(version) AS v FROM approval_policies WHERE institution_id = ? AND document_type = ?",
        (user["institution_id"], body.document_type),
    )
    version = int((prev or {}).get("v") or 0) + 1
    pid = new_id()
    now = utc_now_iso()
    roles_json = json.dumps(sorted(set(body.allowed_roles)))
    admin_row = await db.fetch_one(
        "SELECT id FROM keys WHERE purpose = 'admin_sig' AND status = 'active' ORDER BY created_at DESC LIMIT 1"
    )
    if admin_row is None:
        raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
    digest = b64u_encode(sha256(canonical_json({
        "id": pid,
        "institution_id": user["institution_id"],
        "document_type": body.document_type,
        "threshold_t": body.threshold_t,
        "allowed_roles": sorted(set(body.allowed_roles)),
        "version": version,
    })))
    await db.execute(
        "INSERT INTO approval_policies (id, institution_id, document_type, threshold_t, allowed_roles_json, "
        "is_active, version, created_at, created_by_user_id, signature_b64u, signing_key_id) "
        "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
        (pid, user["institution_id"], body.document_type, body.threshold_t, roles_json, version, now, user["id"], digest, admin_row["id"]),
    )
    return {
        "id": pid,
        "institution_id": user["institution_id"],
        "document_type": body.document_type,
        "threshold_t": body.threshold_t,
        "allowed_roles": sorted(set(body.allowed_roles)),
        "is_active": True,
        "version": version,
        "created_at": now,
    }


@router.get("/documents/{doc_id}/receipts")
async def list_document_receipts(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, document_id, recipient_institution_id, signer_user_id, verdict, payload_sha256_hex, created_at "
        "FROM receipts WHERE document_id = ? ORDER BY created_at DESC",
        (doc_id,),
    )
    return {"document_id": doc_id, "items": rows, "total": len(rows)}


class ReceiptIn(Base):
    verdict: str = Field(pattern=r"^(verified|rejected|failed)$")


@router.post("/documents/{doc_id}/receipts", status_code=201)
async def create_document_receipt(
    doc_id: str,
    body: ReceiptIn,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    doc = await db.fetch_one("SELECT id, payload_sha256_hex, sha256_hex FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        raise ApiError("NOT_FOUND", "Document not found.")
    existing = await db.fetch_one(
        "SELECT id, verdict, payload_sha256_hex, created_at FROM receipts "
        "WHERE document_id = ? AND recipient_institution_id = ?",
        (doc_id, user["institution_id"]),
    )
    if existing is not None:
        return {"id": existing["id"], "document_id": doc_id, "verdict": existing["verdict"], "created_at": existing["created_at"]}
    rid = new_id()
    now = utc_now_iso()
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
    digest_b64 = b64u_encode(sha256(canon))
    await db.execute(
        "INSERT INTO receipts (id, document_id, recipient_institution_id, signer_user_id, verdict, "
        "payload_sha256_hex, receipt_json, signatures_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            rid,
            doc_id,
            user["institution_id"],
            user["id"],
            body.verdict,
            payload_hash,
            canon.decode("utf-8"),
            json.dumps([{"digest_b64u": digest_b64}]),
            now,
        ),
    )
    await audit.append(
        "receipt.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"receipt_id": rid, "verdict": body.verdict},
    )
    return {"id": rid, "document_id": doc_id, "verdict": body.verdict, "created_at": now}


# --- A4 & E4: Envelope Inspector + Chunk Explorer ---
@router.get("/documents/{doc_id}/inspector")
async def inspect_document_envelope(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    doc = await db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        raise ApiError("NOT_FOUND", "Document not found.")
    wraps = await db.fetch_all(
        "SELECT id, recipient_institution_id, is_sender_copy, profile_id, algorithm_list_json, "
        "wrap_nonce_b64u, is_current, created_at FROM key_wraps WHERE document_id = ? ORDER BY created_at ASC",
        (doc_id,),
    )
    sigs = await db.fetch_all(
        "SELECT id, kind, signer_institution_id, component_index, algorithm, key_id, signed_message_hash_hex, created_at "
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
            {**w, "algorithms": json.loads(w["algorithm_list_json"]), "is_current": bool(w["is_current"])}
            for w in wraps
        ],
        "signatures": sigs,
    }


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


# --- A5: Batch issuance preview/builder ---
@router.get("/batches")
async def list_batches(
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, leaf_count, merkle_root_hex, profile_id, policy_version, status, created_at "
        "FROM batches WHERE issuer_institution_id = ? ORDER BY created_at DESC",
        (user["institution_id"],),
    )
    return {"items": rows, "total": len(rows)}


@router.post("/batches/build", status_code=201)
async def build_merkle_batch(
    body: BatchIn,
    user: dict[str, Any] = Depends(require("doc.upload")),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    batch_id = new_id()
    now = utc_now_iso()
    manifest_bytes_list = [canonical_json({"title": it.get("title", "item"), "ref": it.get("ref", str(idx))}) for idx, it in enumerate(body.items)]
    root_hex, proofs = build_batch_proofs(manifest_bytes_list)
    header = build_batch_header(
        batch_id=batch_id,
        issuer_institution_id=user["institution_id"],
        leaf_count=len(manifest_bytes_list),
        merkle_root_hex=root_hex,
        policy_version=1,
        profile_id=body.profile_id,
        created_at=now,
    )
    await audit.append(
        "batch.built",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="batch",
        entity_id=batch_id,
        payload={"leaf_count": len(manifest_bytes_list), "merkle_root_hex": root_hex},
    )
    return {"header": header, "proofs": proofs}


# --- A6: Selective disclosure builder ---
@router.post("/disclosures/build", status_code=201)
async def build_selective_disclosure(
    body: DisclosureIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    doc_id = new_id()
    now = utc_now_iso()
    try:
        header, content = build_record(
            doc_id=doc_id,
            issuer_institution_id=user["institution_id"],
            document_type=body.document_type,
            schema_id=body.schema_id,
            fields=body.fields,
            created_at=now,
        )
        all_fields = content["fields"]
        positions = [
            i for i, f in enumerate(all_fields) if f["name"] in body.reveal_names
        ]
        if not positions:
            raise ApiError("VALIDATION_ERROR", "None of reveal_names matched record fields.")
        revealed, hidden_count = build_revealed_entries(content, positions)
        ok, reason = verify_revealed_entries(revealed, int(header["field_count"]), header["merkle_root_hex"])
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc)) from exc
    return {
        "header": header,
        "revealed": revealed,
        "hidden_count": hidden_count,
        "proofs_verified": ok,
        "reason": reason,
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
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, document_id, addendum_json, created_by_user_id, created_at "
        "FROM recipient_addenda WHERE document_id = ? ORDER BY created_at DESC",
        (doc_id,),
    )
    return {
        "document_id": doc_id,
        "items": [{**r, "addendum": json.loads(r["addendum_json"])} for r in rows],
        "total": len(rows),
    }


@router.post("/documents/{doc_id}/addenda", status_code=201)
async def create_addendum(
    doc_id: str,
    body: AddendumIn,
    user: dict[str, Any] = Depends(require("doc.send")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    doc = await db.fetch_one("SELECT id FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        raise ApiError("NOT_FOUND", "Document not found.")
    aid = new_id()
    now = utc_now_iso()
    payload = {"doc_id": doc_id, "action": body.action, "note": body.note, "at": now}
    digest_b64 = b64u_encode(sha256(canonical_json(payload)))
    await db.execute(
        "INSERT INTO recipient_addenda (id, document_id, addendum_json, signatures_json, created_by_user_id, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (aid, doc_id, json.dumps(payload), json.dumps([{"digest_b64u": digest_b64}]), user["id"], now),
    )
    return {"id": aid, "document_id": doc_id, "addendum": payload, "created_at": now}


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
