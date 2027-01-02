"""backend/app/routers/verify.py - E3 offline evidence bundle export, trust anchor, and public verifier."""
import json
from typing import Any

from fastapi import APIRouter, Depends
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.bundle import verify_offline_bundle
from pqdx_core.canonical import b64u_decode
from pydantic import BaseModel, ConfigDict

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_audit, get_db, get_registry, get_settings, get_vault, require
from ..services.audit_epoch_service import DOC_PROOF_EVENTS, AuditEpochService
from ..services.audit_service import AuditService
from ..services.document_service import load_cosignatures
from ..services.evidence_service import anchor_from_row, build_key_evidence, get_admin_key_row
from ..services.key_vault import KeyVault

router = APIRouter(prefix="/api/v1", tags=["verify"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class VerifyBundleIn(Base):
    bundle: dict[str, Any]
    trust_anchor: dict[str, Any] | None = None
    file_b64u: str | None = None


@router.get("/public/trust-anchor")
async def get_trust_anchor(db: Database = Depends(get_db)) -> dict[str, Any]:
    row = await get_admin_key_row(db)
    return anchor_from_row(row)


@router.post("/public/verify-bundle")
async def verify_bundle_public(
    body: VerifyBundleIn,
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    anchor = body.trust_anchor
    if anchor is None:
        anchor = anchor_from_row(await get_admin_key_row(db))
    file_bytes = b64u_decode(body.file_b64u) if body.file_b64u else None
    try:
        verdict, checks, status_issued_at = verify_offline_bundle(
            reg, body.bundle, anchor, file_bytes=file_bytes
        )
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc)) from exc
    return {
        "verdict": verdict,
        "status_issued_at": status_issued_at,
        "checks": [c.to_dict() for c in checks],
    }


@router.get("/documents/{doc_id}/bundle")
async def export_document_bundle(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    doc = await db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        raise ApiError("NOT_FOUND", "Document not found.")

    # Authorization: sender institution, recipient institution, or platform_admin
    is_sender = doc["sender_institution_id"] == user["institution_id"]
    is_admin = user["role"] == "platform_admin"
    rec = await db.fetch_one(
        "SELECT 1 AS ok FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
        (doc_id, user["institution_id"]),
    )
    if not (is_sender or is_admin or rec is not None):
        raise ApiError("NOT_FOUND", "Document not found.")

    if doc["manifest_json"] is None or doc["sent_at"] is None:
        raise ApiError("CONFLICT", "Only sent documents can be exported as an evidence bundle.")

    sig_rows = await db.fetch_all(
        "SELECT component_index, algorithm, key_id, signature_b64u "
        "FROM document_signatures WHERE document_id = ? AND kind = 'origin' "
        "ORDER BY component_index ASC",
        (doc_id,),
    )
    batch_row = await db.fetch_one(
        "SELECT b.header_json, b.signatures_json, p.leaf_index, p.salt_b64u, p.path_json "
        "FROM batch_proofs p JOIN batches b ON b.id = p.batch_id WHERE p.document_id = ?",
        (doc_id,),
    )
    if not sig_rows and batch_row is None:
        raise ApiError("CONFLICT", "Document has no origin signatures yet.")
    batch = None
    if batch_row is not None:
        batch = {
            "header": json.loads(batch_row["header_json"]),
            "signatures": json.loads(batch_row["signatures_json"]),
            "leaf_index": int(batch_row["leaf_index"]),
            "salt_b64u": batch_row["salt_b64u"],
            "path_hex": json.loads(batch_row["path_json"]),
        }

    admin_row = await get_admin_key_row(db)
    manifest = json.loads(doc["manifest_json"])
    signatures = [
        {
            "component_index": int(s["component_index"]),
            "algorithm": s["algorithm"],
            "key_id": s["key_id"],
            "signature_b64u": s["signature_b64u"],
        }
        for s in sig_rows
    ]

    cosignatures = await load_cosignatures(db, doc_id, manifest)

    # The sender and the platform get every receipt, a recipient only its own
    receipt_rows = await db.fetch_all(
        "SELECT recipient_institution_id, receipt_json, signatures_json FROM receipts "
        "WHERE document_id = ? ORDER BY created_at ASC",
        (doc_id,),
    )
    receipts = [
        {"receipt": json.loads(r["receipt_json"]), "signatures": json.loads(r["signatures_json"])}
        for r in receipt_rows
        if is_sender or is_admin or r["recipient_institution_id"] == user["institution_id"]
    ]

    # Collect directory-signed entries for every key that signed this document or a receipt
    sender_kids: list[str] = list(manifest.get("sender", {}).get("key_ids", []))
    key_wrappers, status_list = await build_key_evidence(
        db,
        reg,
        vault,
        admin_row,
        [
            *sender_kids,
            *(c["key_id"] for c in cosignatures),
            *(s["key_id"] for r in receipts for s in r["signatures"]),
        ],
    )

    # Attach any sealed A9 audit proofs for this document
    audit_proofs: list[dict[str, Any]] = []
    epoch_svc = AuditEpochService(db, cfg, reg, vault, audit)
    ev_rows = await db.fetch_all(
        "SELECT a.seq FROM audit_log a "
        "WHERE a.entity_type = 'document' AND a.entity_id = ? "
        "AND EXISTS (SELECT 1 FROM audit_epochs e WHERE e.first_seq <= a.seq AND e.last_seq >= a.seq) "
        "ORDER BY a.seq ASC",
        (doc_id,),
    )
    for er in ev_rows:
        try:
            proof_bundle = await epoch_svc.get_proof_for_seq(int(er["seq"]))
            if proof_bundle["event"].get("event_type") in DOC_PROOF_EVENTS:
                audit_proofs.append(proof_bundle)
        except ApiError:
            continue

    return {
        "format": "pqdx-bundle/1",
        "created_at": utc_now_iso(),
        "platform_keys": [anchor_from_row(admin_row)],
        "status_list": status_list,
        "keys": key_wrappers,
        "document": {
            "manifest": manifest,
            "sent_at": doc["sent_at"],
            "status": doc["status"],
        },
        "signatures": signatures,
        "cosignatures": cosignatures,
        "receipts": receipts,
        "batch": batch,
        "audit_proofs": audit_proofs,
    }
