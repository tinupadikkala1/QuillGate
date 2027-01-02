"""backend/app/routers/verify.py - E3 offline evidence bundle export, trust anchor, and public verifier."""
import json
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.bundle import verify_offline_bundle
from pqdx_core.canonical import b64u_decode, canonical_json
from pqdx_core.signing import ctx_status_list, sign_single
from pydantic import BaseModel, ConfigDict

from ..config import Settings
from ..core.clock import utc_now, utc_now_iso
from ..core.errors import ApiError
from ..db.base import Database
from ..deps import get_audit, get_db, get_registry, get_settings, get_vault, require
from ..services.audit_epoch_service import DOC_PROOF_EVENTS, AuditEpochService
from ..services.audit_service import AuditService
from ..services.document_service import load_cosignatures
from ..services.key_service import PLATFORM_INST_ID, build_directory_entry
from ..services.key_vault import KeyVault

router = APIRouter(prefix="/api/v1", tags=["verify"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class VerifyBundleIn(Base):
    bundle: dict[str, Any]
    trust_anchor: dict[str, Any] | None = None
    file_b64u: str | None = None


async def _get_admin_key_row(db: Database) -> dict[str, Any]:
    row = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u, fingerprint_hex, purpose "
        "FROM keys WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if row is None:
        raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
    return row


def _anchor_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "key_id": row["id"],
        "purpose": row["purpose"],
        "algorithm": row["algorithm"],
        "public_key_b64u": row["public_key_b64u"],
        "fingerprint_hex": row["fingerprint_hex"],
    }


@router.get("/public/trust-anchor")
async def get_trust_anchor(db: Database = Depends(get_db)) -> dict[str, Any]:
    row = await _get_admin_key_row(db)
    return _anchor_from_row(row)


@router.post("/public/verify-bundle")
async def verify_bundle_public(
    body: VerifyBundleIn,
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    anchor = body.trust_anchor
    if anchor is None:
        anchor = _anchor_from_row(await _get_admin_key_row(db))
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
    if not sig_rows:
        raise ApiError("CONFLICT", "Document has no origin signatures yet.")

    admin_row = await _get_admin_key_row(db)
    admin_sk = vault.get_secret("platform", admin_row["id"])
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

    # Collect directory-signed entries for the sender and officer keys that signed this document
    sender_kids: list[str] = list(manifest.get("sender", {}).get("key_ids", []))
    key_wrappers: list[dict[str, Any]] = []
    status_keys: list[dict[str, Any]] = []
    for kid in dict.fromkeys([*sender_kids, *(c["key_id"] for c in cosignatures)]):
        krow = await db.fetch_one("SELECT * FROM keys WHERE id = ?", (kid,))
        if krow is None:
            continue
        entry = build_directory_entry(krow)
        key_wrappers.append(
            {
                "entry": entry,
                "directory_signature_b64u": krow["directory_signature_b64u"],
            }
        )
        rev_row = await db.fetch_one(
            "SELECT effective_at FROM revocations WHERE entity_type = 'key' AND entity_id = ?",
            (kid,),
        )
        status_keys.append(
            {
                "key_id": krow["id"],
                "status": krow["status"],
                "revoked_effective_at": rev_row["effective_at"] if rev_row else None,
            }
        )

    # Status list signed by platform admin_sig key
    now_dt = utc_now()
    issued_at = now_dt.isoformat().replace("+00:00", "Z")
    valid_until = (now_dt + timedelta(days=7)).isoformat().replace("+00:00", "Z")
    revoked_rows = await db.fetch_all("SELECT id FROM documents WHERE revoked_at IS NOT NULL")
    sl_body = {
        "issued_at": issued_at,
        "valid_until": valid_until,
        "keys": status_keys,
        "revoked_documents": [r["id"] for r in revoked_rows],
    }
    sl_sig = sign_single(
        reg,
        admin_row["algorithm"],
        admin_sk,
        b"status-list/v2",
        ctx_status_list(),
        canonical_json(sl_body),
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
        "platform_keys": [_anchor_from_row(admin_row)],
        "status_list": {"list": sl_body, "signature_b64u": sl_sig},
        "keys": key_wrappers,
        "document": {
            "manifest": manifest,
            "sent_at": doc["sent_at"],
            "status": doc["status"],
        },
        "signatures": signatures,
        "cosignatures": cosignatures,
        "receipts": [],
        "audit_proofs": audit_proofs,
    }
