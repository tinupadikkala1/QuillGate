"""backend/app/routers/advanced.py - endpoints for A2-A8, E4 chunk explorer, and E5 cloud status."""
import json
import logging
import os
import time
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.batch import build_batch_header, build_batch_proofs, header_bytes
from pqdx_core.canonical import b64u_decode, b64u_encode, canonical_json, hex_decode, lp, sha256, u32
from pqdx_core.combiners import DEFAULT_COMBINER, derive_kek_with_combiner, validate_combiner_for_profile
from pqdx_core.envelope_core import decrypt_chunks, encrypt_chunks, unwrap_dek, wrap_dek
from pqdx_core.evidence import evidence_hash_hex, seal_hash_hex, snapshot_hash_hex, validate_chain
from pqdx_core.package import build_package, parse_package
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
from ..deps import get_audit, get_current_user, get_db, get_registry, get_settings, get_storage, get_vault, require
from ..services.audit_service import AuditService
from ..services.evidence_service import anchor_from_row, build_key_evidence, get_admin_key_row, receipt_is_valid
from ..services.key_service import PLATFORM_INST_ID
from ..services.key_vault import KeyVault
from ..storage.base import ObjectStorage
from .tlog import check_key_against_log

logger = logging.getLogger(__name__)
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


async def _get_unlocked_profile_sig_keys(
    db: Database, vault: KeyVault, algorithms: tuple[str, ...], user: dict[str, Any]
) -> list[tuple[str, bytes]]:
    """The institution's newest active signing key for each algorithm, unlocked by this user."""
    out: list[tuple[str, bytes]] = []
    locked: list[str] = []
    for alg in algorithms:
        row = await db.fetch_one(
            "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'sig' AND algorithm = ? AND status = 'active' "
            "ORDER BY created_at DESC LIMIT 1",
            (user["institution_id"], alg),
        )
        if row is None:
            raise ApiError("NO_SIGNING_KEY", f"Missing active {alg} signing key.")
        try:
            out.append((row["id"], vault.get_secret(user["id"], row["id"])))
        except KeyLockedError:
            locked.append(row["id"])
    if locked:
        raise KeyLockedError(locked)
    return out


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
    pad_to: int | None = Field(default=None, ge=1, le=64)


class ApprovalPolicyIn(Base):
    document_type: str
    threshold_t: int = Field(ge=1, le=10)
    allowed_roles: list[str] = Field(min_length=1, max_length=10)
    institution_id: str | None = None


class ApprovalSignIn(Base):
    manifest_hash_hex: str | None = None


class ApprovalRejectIn(Base):
    reason: str = Field(min_length=3, max_length=300)
    manifest_hash_hex: str | None = None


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


@router.post("/documents/{doc_id}/seals", status_code=201)
async def create_document_seal(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    from ..services.archival_seal_service import append_archival_seal

    doc = await _assert_doc_access(db, doc_id, user)
    return await append_archival_seal(
        db,
        reg,
        vault,
        audit,
        doc,
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        trigger="manual",
    )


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
_APPROVAL_DOC_TYPES = frozenset(
    {"degree_certificate", "transcript", "medical_report", "financial_statement", "circular", "other"}
)


async def _institution_officer_roles(db: Database, institution_id: str) -> list[str]:
    row = await db.fetch_one("SELECT officer_roles_json FROM institutions WHERE id = ?", (institution_id,))
    if row is None:
        raise ApiError("NOT_FOUND", "Institution not found.")
    roles: list[str] = json.loads(row["officer_roles_json"])
    return roles


async def _count_officers(db: Database, institution_id: str, role: str) -> int:
    row = await db.fetch_one(
        "SELECT COUNT(*) AS n FROM users WHERE institution_id = ? AND role = 'officer' AND officer_role = ? AND is_active = 1",
        (institution_id, role),
    )
    return int((row or {})["n"])


def _require_policy_manager(user: dict[str, Any]) -> None:
    """An institution's own admin, or the platform admin acting for an institution."""
    if user["role"] != "platform_admin" and "approval.policy_manage" not in user["permissions"]:
        raise ApiError("FORBIDDEN", "Missing required permission: approval.policy_manage")
    if user["institution_status"] != "approved":
        raise ApiError("INSTITUTION_NOT_APPROVED", "Your institution must be approved first.")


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
    officer_roles = [
        {"role": role, "officers": await _count_officers(db, user["institution_id"], role)}
        for role in await _institution_officer_roles(db, user["institution_id"])
    ]
    return {"items": items, "total": len(items), "officer_roles": officer_roles}


@router.post("/approvals/policies", status_code=201)
async def create_approval_policy(
    body: ApprovalPolicyIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    _require_policy_manager(user)
    target_inst_id = (
        body.institution_id
        if (body.institution_id and user["role"] == "platform_admin")
        else user["institution_id"]
    )
    if body.document_type not in _APPROVAL_DOC_TYPES:
        raise ApiError("VALIDATION_ERROR", f"Unknown document type: {body.document_type}.")
    known_roles = await _institution_officer_roles(db, target_inst_id)
    unknown = sorted(set(body.allowed_roles) - set(known_roles))
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"Unknown officer role(s): {', '.join(unknown)}.")
    if body.threshold_t > len(set(body.allowed_roles)):
        raise ApiError("VALIDATION_ERROR", "A rule cannot need more signatures than it has roles.")
    prev = await db.fetch_one(
        "SELECT MAX(version) AS v FROM approval_policies WHERE institution_id = ? AND document_type = ?",
        (target_inst_id, body.document_type),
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
        "institution_id": target_inst_id,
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
        _ctx_approval_policy(target_inst_id, body.document_type, version),
        pol_doc,
    )
    await db.batch(
        [
            Stmt(
                "UPDATE approval_policies SET is_active = 0 WHERE institution_id = ? AND document_type = ?",
                (target_inst_id, body.document_type),
            ),
            Stmt(
                "INSERT INTO approval_policies (id, institution_id, document_type, threshold_t, allowed_roles_json, "
                "is_active, version, created_at, created_by_user_id, signature_b64u, signing_key_id) "
                "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
                (pid, target_inst_id, body.document_type, body.threshold_t, roles_json, version, now, user["id"], sig_b64u, admin_row["id"]),
            ),
        ]
    )
    await audit.append(
        "approval_policy.created",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="approval_policy",
        entity_id=pid,
        payload={
            "institution_id": target_inst_id,
            "document_type": body.document_type,
            "threshold_t": body.threshold_t,
            "version": version,
        },
    )
    return {
        "id": pid,
        "institution_id": target_inst_id,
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


@router.put("/approvals/policies/{policy_id}/deactivate")
async def deactivate_approval_policy(
    policy_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    """Stop requiring approval for a document type; documents already prepared keep their rule."""
    _require_policy_manager(user)
    row = await db.fetch_one(
        "SELECT institution_id, document_type, version, is_active FROM approval_policies WHERE id = ?", (policy_id,)
    )
    if row is None or (user["role"] != "platform_admin" and row["institution_id"] != user["institution_id"]):
        raise ApiError("NOT_FOUND", "Approval rule not found.")
    if not row["is_active"]:
        raise ApiError("INVALID_STATE", "This approval rule is already off.")
    # Older versions too: rules created before replacement was handled may still be marked active
    await db.execute(
        "UPDATE approval_policies SET is_active = 0 WHERE institution_id = ? AND document_type = ?",
        (row["institution_id"], row["document_type"]),
    )
    await audit.append(
        "approval_policy.deactivated",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="approval_policy",
        entity_id=policy_id,
        payload={"document_type": row["document_type"], "version": int(row["version"])},
    )
    return {"id": policy_id, "document_type": row["document_type"], "version": int(row["version"]), "is_active": False}


@router.get("/approvals/mine")
async def list_my_approvals(
    user: dict[str, Any] = Depends(require("approval.sign")),
    db: Database = Depends(get_db),
    vault: KeyVault = Depends(get_vault),
) -> dict[str, Any]:
    """Documents waiting for this officer, with exactly what they would sign, plus their past decisions."""
    rows = await db.fetch_all(
        "SELECT d.id, d.manifest_json, d.manifest_hash_hex, d.prepared_at, u.display_name AS sender_name "
        "FROM documents d JOIN users u ON u.id = d.sender_user_id "
        "WHERE d.sender_institution_id = ? AND d.status = 'AWAITING_APPROVAL' "
        "AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.document_id = d.id AND a.officer_user_id = ?) "
        "ORDER BY d.prepared_at ASC",
        (user["institution_id"], user["id"]),
    )
    inst_names = {r["id"]: r["name"] for r in await db.fetch_all("SELECT id, name FROM institutions")}
    key_rows = await db.fetch_all(
        "SELECT id, algorithm FROM keys WHERE institution_id = ? AND purpose = 'officer_sig' "
        "AND owner_user_id = ? AND status = 'active' ORDER BY created_at ASC",
        (user["institution_id"], user["id"]),
    )
    my_keys = {k["algorithm"]: k["id"] for k in key_rows}  # newest per algorithm, as used when signing
    unlocked = vault.unlocked_key_ids(user["id"])
    pending: list[dict[str, Any]] = []
    for r in rows:
        m = json.loads(r["manifest_json"])
        approval = m["approval"]
        if user["officer_role"] not in approval["allowed_roles"]:
            continue
        signed = await db.fetch_all(
            "SELECT DISTINCT officer_role FROM approvals WHERE document_id = ? AND status = 'SIGNED'", (r["id"],)
        )
        pending.append(
            {
                "document_id": r["id"],
                "title": m["title"],
                "document_type": m["document_type"],
                "filename": m["filename"],
                "size_bytes": m["size_bytes"],
                "sha256_hex": m["sha256_hex"],
                "sender_name": r["sender_name"],
                "recipients": [inst_names.get(x["institution_id"], x["institution_id"]) for x in m["recipients"]],
                "profile_name": m["profile"]["name"],
                "prepared_at": r["prepared_at"],
                "manifest_hash_hex": r["manifest_hash_hex"],
                "approval": approval,
                "signed_roles": sorted(x["officer_role"] for x in signed),
                "my_keys": [
                    {"algorithm": alg, "key_id": my_keys.get(alg), "unlocked": my_keys.get(alg) in unlocked}
                    for alg in get_profile(int(m["profile"]["id"])).sig
                ],
            }
        )
    history = await db.fetch_all(
        "SELECT a.document_id, d.title, a.status, a.reject_reason, a.decided_at, d.status AS document_status "
        "FROM approvals a JOIN documents d ON d.id = a.document_id "
        "WHERE a.officer_user_id = ? ORDER BY a.decided_at DESC LIMIT 50",
        (user["id"],),
    )
    return {"pending": pending, "history": history}


@router.get("/documents/{doc_id}/approvals")
async def get_document_approvals(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    from pqdx_core.cosign import VerifiedCosig, evaluate_threshold

    doc = await _assert_doc_access(db, doc_id, user)
    manifest = json.loads(doc["manifest_json"]) if doc["manifest_json"] else {}
    approval = manifest.get("approval")
    rows = await db.fetch_all(
        "SELECT a.id, a.approval_policy_id, a.officer_user_id, a.officer_role, a.status, a.reject_reason, "
        "a.requested_at, a.decided_at, u.display_name AS officer_name "
        "FROM approvals a JOIN users u ON u.id = a.officer_user_id WHERE a.document_id = ? ORDER BY a.requested_at ASC",
        (doc_id,),
    )
    if user["role"] != "platform_admin" and doc["sender_institution_id"] != user["institution_id"]:
        rows = [{**r, "officer_name": None, "reject_reason": None} for r in rows]
    if approval is None:
        return {"document_id": doc_id, "status": doc["status"], "approval": None, "items": rows, "threshold": None}
    verified = [
        VerifiedCosig(r["officer_user_id"], r["officer_role"], r["approval_policy_id"])
        for r in rows
        if r["status"] == "SIGNED"
    ]
    tr = evaluate_threshold(approval, verified)
    return {
        "document_id": doc_id,
        "status": doc["status"],
        "approval": approval,
        "items": rows,
        "threshold": {
            "ok": tr.ok,
            "distinct_roles": tr.distinct_roles,
            "required": tr.required,
            "reasons": list(tr.reasons),
        },
    }


def _assert_same_manifest(doc: dict[str, Any], reviewed_hash_hex: str | None) -> None:
    """An officer's decision only counts for the exact version they reviewed."""
    if reviewed_hash_hex is not None and reviewed_hash_hex != doc["manifest_hash_hex"]:
        raise ApiError("MANIFEST_STALE", "This document was prepared again after you opened it. Review it again.")


@router.post("/documents/{doc_id}/approvals/reject", status_code=201)
async def reject_document_approval(
    doc_id: str,
    body: ApprovalRejectIn,
    user: dict[str, Any] = Depends(require("approval.sign")),
    db: Database = Depends(get_db),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    """Send the document back to its sender; signatures collected so far are discarded."""
    doc = await _assert_doc_access(db, doc_id, user, sender_only=True)
    if doc["status"] != "AWAITING_APPROVAL" or not doc["manifest_json"]:
        raise ApiError("INVALID_STATE", f"Document is not awaiting approval (status={doc['status']}).")
    _assert_same_manifest(doc, body.manifest_hash_hex)
    approval = json.loads(doc["manifest_json"])["approval"]
    officer_role = user.get("officer_role")
    if officer_role not in approval["allowed_roles"]:
        raise ApiError("FORBIDDEN", f"Your officer role '{officer_role}' is not authorized to decide on this document.")
    if await db.fetch_one("SELECT 1 AS ok FROM approvals WHERE document_id = ? AND officer_user_id = ?", (doc_id, user["id"])):
        raise ApiError("CONFLICT", "You have already decided on this document.")

    now = utc_now_iso()
    aid = new_id()
    reason = body.reason.strip()
    await db.batch(
        [
            Stmt("DELETE FROM approvals WHERE document_id = ?", (doc_id,)),
            Stmt("DELETE FROM document_signatures WHERE document_id = ? AND kind = 'cosign'", (doc_id,)),
            Stmt(
                "INSERT INTO approvals (id, document_id, approval_policy_id, officer_user_id, officer_role, status, "
                "reject_reason, requested_at, requested_by_user_id, decided_at) VALUES (?, ?, ?, ?, ?, 'REJECTED', ?, ?, ?, ?)",
                (aid, doc_id, approval["policy_id"], user["id"], officer_role, reason, now, user["id"], now),
            ),
            Stmt(
                "UPDATE documents SET status = 'UPLOADED', manifest_json = NULL, manifest_hash_hex = NULL, prepared_at = NULL "
                "WHERE id = ?",
                (doc_id,),
            ),
            Stmt(
                "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
                "VALUES (?, ?, 'warning', 'APPROVAL_REJECTED', ?, ?, ?)",
                (
                    new_id(),
                    doc["sender_institution_id"],
                    f"{officer_role} rejected '{doc['title']}': {reason}",
                    json.dumps({"document_id": doc_id}),
                    now,
                ),
            ),
        ]
    )
    await audit.append(
        "approval.rejected",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"approval_id": aid, "officer_role": officer_role, "reason": reason},
    )
    return {"approval_id": aid, "document_id": doc_id, "officer_role": officer_role, "status": "UPLOADED"}


@router.post("/documents/{doc_id}/approvals/sign", status_code=201)
async def sign_document_approval(
    doc_id: str,
    body: ApprovalSignIn | None = None,
    user: dict[str, Any] = Depends(require("approval.sign")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    from pqdx_core.cosign import VerifiedCosig, evaluate_threshold
    from pqdx_core.signing import ctx_cosign

    doc = await _assert_doc_access(db, doc_id, user, sender_only=True)
    if doc["status"] != "AWAITING_APPROVAL" or not doc["manifest_json"]:
        raise ApiError("INVALID_STATE", f"Document is not awaiting approval (status={doc['status']}).")
    _assert_same_manifest(doc, body.manifest_hash_hex if body else None)
    manifest = json.loads(doc["manifest_json"])
    approval = manifest.get("approval")
    if not approval:
        raise ApiError("INVALID_STATE", "Document manifest does not require approval.")
    officer_role = user.get("officer_role")
    if not officer_role or officer_role not in approval["allowed_roles"]:
        raise ApiError("FORBIDDEN", f"Your officer role '{officer_role}' is not authorized to co-sign this document.")

    existing = await db.fetch_one(
        "SELECT id FROM approvals WHERE document_id = ? AND officer_user_id = ?",
        (doc_id, user["id"]),
    )
    if existing is not None:
        raise ApiError("CONFLICT", "You have already co-signed this document.")

    profile_id = int(doc["profile_id"])
    profile = get_profile(profile_id)
    sig_secrets: list[tuple[str, bytes]] = []
    locked: list[str] = []
    for salg in profile.sig:
        krow = await db.fetch_one(
            "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'officer_sig' "
            "AND owner_user_id = ? AND algorithm = ? AND status = 'active' "
            "ORDER BY created_at DESC LIMIT 1",
            (user["institution_id"], user["id"], salg),
        )
        if krow is None:
            raise ApiError("NO_SIGNING_KEY", f"No active personal {salg} officer_sig key found. Generate one in Keys.")
        try:
            sig_secrets.append((krow["id"], vault.get_secret(user["id"], krow["id"])))
        except KeyLockedError:
            locked.append(krow["id"])
    if locked:
        raise KeyLockedError(locked)

    m_bytes = doc["manifest_json"].encode("utf-8")
    m_hash = sha256(m_bytes).hex()
    comps = sign_components(
        reg,
        profile,
        sig_secrets,
        b"cosign/v2",
        ctx_cosign(approval["policy_id"], officer_role, user["id"], profile_id, doc_id),
        m_bytes,
    )
    now = utc_now_iso()
    aid = new_id()
    stmts: list[Stmt] = [
        Stmt(
            "INSERT INTO approvals (id, document_id, approval_policy_id, officer_user_id, officer_role, "
            "status, requested_at, requested_by_user_id, decided_at) VALUES (?, ?, ?, ?, ?, 'SIGNED', ?, ?, ?)",
            (aid, doc_id, approval["policy_id"], user["id"], officer_role, now, user["id"], now),
        )
    ]
    for c in comps:
        stmts.append(
            Stmt(
                "INSERT INTO document_signatures (id, document_id, kind, signer_institution_id, signer_user_id, "
                "signer_role_label, component_index, algorithm, key_id, signature_b64u, signed_message_hash_hex, created_at) "
                "VALUES (?, ?, 'cosign', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (new_id(), doc_id, user["institution_id"], user["id"], officer_role, c.component_index, c.algorithm, c.key_id, c.signature_b64u, m_hash, now),
            )
        )
    await db.batch(stmts)

    all_rows = await db.fetch_all(
        "SELECT officer_user_id, officer_role, approval_policy_id FROM approvals "
        "WHERE document_id = ? AND status = 'SIGNED'",
        (doc_id,),
    )
    tr = evaluate_threshold(
        approval,
        [VerifiedCosig(r["officer_user_id"], r["officer_role"], r["approval_policy_id"]) for r in all_rows],
    )
    new_status = "READY" if tr.ok else "AWAITING_APPROVAL"
    if tr.ok:
        await db.execute("UPDATE documents SET status = 'READY' WHERE id = ? AND status = 'AWAITING_APPROVAL'", (doc_id,))

    await audit.append(
        "approval.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"approval_id": aid, "officer_role": officer_role, "distinct_roles": tr.distinct_roles, "required": tr.required, "ready": tr.ok},
    )
    return {
        "approval_id": aid,
        "document_id": doc_id,
        "officer_role": officer_role,
        "status": new_status,
        "signature_algorithms": [c.algorithm for c in comps],
        "threshold": {"ok": tr.ok, "distinct_roles": tr.distinct_roles, "required": tr.required, "reasons": list(tr.reasons)},
    }


@router.get("/documents/{doc_id}/receipts")
async def list_document_receipts(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
    sees_all = user["role"] == "platform_admin" or doc["sender_institution_id"] == user["institution_id"]
    rows = await db.fetch_all("SELECT * FROM receipts WHERE document_id = ? ORDER BY created_at DESC", (doc_id,))
    items = [
        await _receipt_out(db, reg, doc, r)
        for r in rows
        if sees_all or r["recipient_institution_id"] == user["institution_id"]
    ]
    return {"document_id": doc_id, "items": items, "total": len(items)}


async def _receipt_out(
    db: Database, reg: AlgorithmRegistry, doc: dict[str, Any], row: dict[str, Any]
) -> dict[str, Any]:
    sigs = json.loads(row["signatures_json"])
    return {
        "id": row["id"],
        "document_id": row["document_id"],
        "recipient_institution_id": row["recipient_institution_id"],
        "signer_user_id": row["signer_user_id"],
        "verdict": row["verdict"],
        "payload_sha256_hex": row["payload_sha256_hex"],
        "signature_algorithm": " + ".join(s["algorithm"] for s in sigs),
        "signature_valid": await receipt_is_valid(db, reg, json.loads(doc["manifest_json"]), row),
        "created_at": row["created_at"],
    }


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
        "SELECT * FROM receipts WHERE document_id = ? AND recipient_institution_id = ?", (doc_id, user["institution_id"])
    )
    if existing is not None:
        return await _receipt_out(db, reg, doc, existing)
    # A signed receipt is evidence, so its verdict must match the recipient's recorded outcome
    required_status = {"verified": "VERIFIED", "failed": "VERIFICATION_FAILED", "rejected": "REJECTED"}[body.verdict]
    rec = await db.fetch_one(
        "SELECT status FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
        (doc_id, user["institution_id"]),
    )
    if rec is None or rec["status"] != required_status:
        current = rec["status"] if rec is not None else "none"
        raise ApiError(
            "INVALID_STATE",
            f"Cannot sign a '{body.verdict}' receipt: recipient status is {current}, expected {required_status}.",
        )
    # Signed with every signature of the document's profile, so a receipt is as strong as the document itself
    profile = get_profile(int(doc["profile_id"]))
    secrets = await _get_unlocked_profile_sig_keys(db, vault, profile.sig, user)
    last_check = await db.fetch_one(
        "SELECT id FROM verification_results WHERE document_id = ? AND recipient_institution_id = ? "
        "ORDER BY performed_at DESC LIMIT 1",
        (doc_id, user["institution_id"]),
    )
    now = utc_now_iso()
    canon = canonical_json(
        {
            "v": 2,
            "doc_id": doc_id,
            "sender_institution_id": doc["sender_institution_id"],
            "recipient_institution_id": user["institution_id"],
            "manifest_hash_hex": doc["manifest_hash_hex"],
            "payload_sha256_hex": doc["payload_sha256_hex"],
            "verdict": body.verdict,
            "verification_id": last_check["id"] if last_check else None,
            "profile_id": profile.id,
            "signed_at": now,
        }
    )
    comps = sign_components(reg, profile, secrets, b"receipt/v2", ctx_receipt(profile.id, doc_id, user["institution_id"]), canon)
    row = {
        "id": new_id(),
        "document_id": doc_id,
        "recipient_institution_id": user["institution_id"],
        "signer_user_id": user["id"],
        "verdict": body.verdict,
        "payload_sha256_hex": doc["payload_sha256_hex"],
        "receipt_json": canon.decode("utf-8"),
        "signatures_json": json.dumps(
            [
                {"component_index": c.component_index, "algorithm": c.algorithm, "key_id": c.key_id, "signature_b64u": c.signature_b64u}
                for c in comps
            ]
        ),
        "created_at": now,
    }
    await db.execute(
        "INSERT INTO receipts (id, document_id, recipient_institution_id, signer_user_id, verdict, "
        "payload_sha256_hex, receipt_json, signatures_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        tuple(row.values()),
    )
    out = await _receipt_out(db, reg, doc, row)
    await audit.append(
        "receipt.signed",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"receipt_id": row["id"], "verdict": body.verdict, "algorithm": out["signature_algorithm"]},
    )
    return out


# --- A4 & E4: Envelope Inspector + Chunk Explorer ---
@router.get("/documents/{doc_id}/inspector")
async def inspect_document_envelope(
    doc_id: str,
    user: dict[str, Any] = Depends(require("doc.view_box")),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user)
    wraps = await db.fetch_all(
        "SELECT id, recipient_institution_id, is_sender_copy, generation, profile_id, combiner, kem_algorithms_json, "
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
        "combiner": doc.get("combiner") or "PQDX2-KitchenSink",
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
                "combiner": w.get("combiner") or "PQDX2-KitchenSink",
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
    mode: str = Field(default="rewrap", pattern=r"^(rewrap|reencrypt)$")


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
@router.post("/migrations/run", status_code=201)
async def run_rewrap_migration(
    body: RewrapMigrationIn,
    user: dict[str, Any] = Depends(require("doc.recipient_actions")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
    storage: ObjectStorage = Depends(get_storage),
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
        "status, started_at, document_count) VALUES (?, ?, ?, ?, ?, 'RUNNING', ?, ?)",
        (mig_id, inst_id, user["id"], body.mode, body.target_profile_id, started_at, len(unique_doc_ids)),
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
            old_combiner = str(old_wrap.get("combiner") or DEFAULT_COMBINER)
            old_kek = derive_kek_with_combiner(
                old_combiner,
                old_sss,
                old_prof.name,
                doc_id,
                old_sender_for_kek,
                inst_id,
                old_kem_ids[0],
                old_cts,
                old_pks,
                kem_algs=old_prof.kem,
            )
            dek = unwrap_dek(
                old_kek,
                b64u_decode(old_wrap["wrapped_dek_b64u"]),
                doc_id,
                inst_id,
                b64u_decode(old_wrap["wrap_nonce_b64u"]),
            )

            # Optionally re-encrypt payload chunks under a fresh DEK into a private copy
            new_gen = old_gen + 1
            active_dek = dek
            priv_obj_key: str | None = old_wrap.get("package_object_key")
            priv_payload_sha: str | None = old_wrap.get("payload_sha256_hex")
            extra_bytes = 0
            if body.mode == "reencrypt":
                src_key = old_wrap.get("package_object_key") or doc["package_object_key"]
                old_pkg = parse_package(await storage.get(src_key))
                m_obj = old_pkg.header["manifest"]
                n_prefix = b64u_decode(m_obj["payload"]["nonce_prefix_b64u"])
                m_hash = hex_decode(doc["manifest_hash_hex"], 32)
                cc = int(m_obj["payload"]["chunk_count"])
                pt_chunks = list(decrypt_chunks(dek, n_prefix, doc_id, m_hash, old_pkg.payload, cc))
                active_dek = os.urandom(32)
                new_payload = b"".join(encrypt_chunks(active_dek, n_prefix, doc_id, m_hash, pt_chunks))
                new_pkg = build_package(
                    profile_id=int(m_obj["profile"]["id"]),
                    policy_version=int(m_obj["policy_version"]),
                    header=old_pkg.header,
                    payload=new_payload,
                )
                priv_obj_key = f"packages/{inst_id}/{doc_id}.gen{new_gen}.pqdx"
                priv_payload_sha = sha256(new_payload).hex()
                await storage.put(priv_obj_key, new_pkg)
                extra_bytes = len(new_payload)

            # Wrap active DEK under target profile KEM keys (verify.py uses recipient inst_id as sender for gen > 1)
            new_cts: list[bytes] = []
            new_sss: list[bytes] = []
            for i, kalg in enumerate(target_prof.kem):
                ct, ss = reg.get_kem(kalg).encaps(target_kem_pks[i])
                new_cts.append(ct)
                new_sss.append(ss)
            # Keep the document's combiner; QSF needs two KEM components, so other targets use the default
            new_combiner = old_combiner
            try:
                validate_combiner_for_profile(new_combiner, target_prof.kem)
            except ValueError:
                new_combiner = DEFAULT_COMBINER
            new_kek = derive_kek_with_combiner(
                new_combiner,
                new_sss,
                target_prof.name,
                doc_id,
                inst_id,
                inst_id,
                target_kem_ids[0],
                new_cts,
                target_kem_pks,
                kem_algs=target_prof.kem,
            )
            new_nonce = os.urandom(12)
            new_wdek = wrap_dek(new_kek, active_dek, doc_id, inst_id, new_nonce)
            new_wrap_id = new_id()
            new_wdek_b64u = b64u_encode(new_wdek)
            now = utc_now_iso()

            w_body = {
                "v": 2,
                "doc_id": doc_id,
                "migration_id": mig_id,
                "mode": body.mode,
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
            b_proc = len(new_wdek) + sum(len(c) for c in new_cts) + extra_bytes
            stmts: list[Stmt] = [
                Stmt("UPDATE key_wraps SET is_current = 0 WHERE id = ?", (old_wrap["id"],)),
                Stmt(
                    "INSERT INTO key_wraps (id, document_id, recipient_institution_id, is_sender_copy, generation, "
                    "profile_id, kem_key_ids_json, kem_algorithms_json, kem_ciphertexts_json, wrap_nonce_b64u, "
                    "wrapped_dek_b64u, is_current, migration_id, package_object_key, payload_sha256_hex, combiner, created_at) "
                    "VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)",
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
                        priv_obj_key,
                        priv_payload_sha,
                        new_combiner,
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
                    "mode": body.mode,
                    "old_profile_id": old_prof_id,
                    "target_profile_id": body.target_profile_id,
                    "generation": new_gen,
                    "new_wrap_id": new_wrap_id,
                    "elapsed_ms": elapsed_ms,
                    "bytes_processed": b_proc,
                    "private_copy": bool(body.mode == "reencrypt"),
                    "witness_algorithms": [c.algorithm for c in w_comps],
                }
            )
        except Exception as exc:  # one bad document must not abort the run or leave it RUNNING
            failed_n += 1
            if isinstance(exc, ApiError):
                code, detail = exc.code, exc.message
            else:
                logger.exception("Envelope migration failed for document %s", doc_id)
                code, detail = "MIGRATION_FAILED", "The document could not be migrated; its existing key wrap is unchanged."
            await db.execute(
                "INSERT INTO envelope_migration_items (id, migration_id, document_id, old_wrap_id, status, error_code) "
                "VALUES (?, ?, ?, ?, 'FAILED', ?)",
                (new_id(), mig_id, doc_id, old_wrap["id"], code),
            )
            item_results.append({"document_id": doc_id, "status": "FAILED", "error_code": code, "detail": detail})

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
            "mode": body.mode,
            "target_profile_id": body.target_profile_id,
            "status": final_status,
            "migrated_count": done_n,
            "total_bytes": total_bytes,
            "total_ms": int(round(total_ms)),
        },
    )
    return {
        "id": mig_id,
        "mode": body.mode,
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


class BatchDispatchIn(Base):
    document_ids: list[str] = Field(min_length=1, max_length=50)
    recipient_institution_ids: list[str] = Field(min_length=1, max_length=10)
    profile_id: int = Field(default=2, ge=1, le=7)


@router.post("/batches/dispatch", status_code=201)
async def dispatch_merkle_batch(
    body: BatchDispatchIn,
    user: dict[str, Any] = Depends(require("doc.send")),
    db: Database = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
    storage: ObjectStorage = Depends(get_storage),
) -> dict[str, Any]:
    from pathlib import Path

    from pqdx_core.envelope_core import split_plaintext
    from pqdx_core.manifest import build_manifest, manifest_bytes_and_hash
    from pqdx_core.policy_rules import Policy, policy_in_force, profile_allowed

    enabled, reason = is_profile_enabled(body.profile_id, reg.enabled_kem_names(), reg.enabled_sig_names())
    if not enabled:
        raise ApiError("PROFILE_NOT_AVAILABLE", reason or f"Profile {body.profile_id} is not available.")
    profile = get_profile(body.profile_id)
    now = utc_now_iso()

    pol_rows = await db.fetch_all(
        "SELECT version, effective_from, allowed_profile_ids_json, default_profile_id, min_rank, emergency_mode "
        "FROM policies ORDER BY version ASC"
    )
    policies = [
        Policy(
            version=int(r["version"]),
            effective_from=str(r["effective_from"]),
            allowed_profile_ids=tuple(int(x) for x in json.loads(r["allowed_profile_ids_json"])),
            default_profile_id=int(r["default_profile_id"]),
            min_rank=int(r["min_rank"]),
            emergency_mode=bool(r["emergency_mode"]),
        )
        for r in pol_rows
    ]
    policy = policy_in_force(policies, now)
    if not profile_allowed(policy, body.profile_id):
        raise ApiError("POLICY_PROFILE_NOT_ALLOWED", f"Profile {profile.name} is not allowed by policy v{policy.version}.")

    unique_recs = sorted(set(body.recipient_institution_ids))
    if user["institution_id"] in unique_recs:
        raise ApiError("VALIDATION_ERROR", "Cannot send a batch to your own institution.")
    rec_key_map: dict[str, tuple[list[str], list[bytes]]] = {}
    for rid in unique_recs:
        rinst = await db.fetch_one("SELECT status FROM institutions WHERE id = ?", (rid,))
        if rinst is None or rinst["status"] != "approved":
            raise ApiError("INSTITUTION_NOT_APPROVED", f"Recipient {rid} is not approved.")
        perm = await db.fetch_one(
            "SELECT allowed FROM send_permissions WHERE sender_institution_id = ? AND recipient_institution_id = ?",
            (user["institution_id"], rid),
        )
        if perm is None or not perm["allowed"]:
            raise ApiError("SEND_NOT_PERMITTED", f"Send permission not granted for {rid}.")
        rk_ids: list[str] = []
        rk_pks: list[bytes] = []
        for kalg in profile.kem:
            kr = await db.fetch_one(
                "SELECT id, public_key_b64u FROM keys WHERE institution_id = ? AND purpose = 'kem' "
                "AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1",
                (rid, kalg),
            )
            if kr is None:
                raise ApiError("NO_RECIPIENT_KEY", f"Recipient {rid} lacks active {kalg} KEM key.")
            rk_ids.append(kr["id"])
            rk_pks.append(b64u_decode(kr["public_key_b64u"]))
        rec_key_map[rid] = (rk_ids, rk_pks)

    # Resolve & verify unlocked sender sig keys for profile
    sender_sig_ids: list[str] = []
    sender_secrets: list[tuple[str, bytes]] = []
    locked: list[str] = []
    for salg in profile.sig:
        sr = await db.fetch_one(
            "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'sig' "
            "AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1",
            (user["institution_id"], salg),
        )
        if sr is None:
            raise ApiError("NO_SIGNING_KEY", f"Missing active {salg} signing key.")
        sender_sig_ids.append(sr["id"])
        try:
            sender_secrets.append((sr["id"], vault.get_secret(user["id"], sr["id"])))
        except KeyLockedError:
            locked.append(sr["id"])
    if locked:
        raise KeyLockedError(locked)

    unique_docs = list(dict.fromkeys(body.document_ids))
    docs: list[dict[str, Any]] = []
    drafts: list[bytes] = []
    for did in unique_docs:
        d = await db.fetch_one("SELECT * FROM documents WHERE id = ?", (did,))
        if d is None or d["sender_institution_id"] != user["institution_id"]:
            raise ApiError("NOT_FOUND", f"Document {did} not found.")
        if d["status"] != "UPLOADED" or not d["draft_path"]:
            raise ApiError("INVALID_STATE", f"Document {did} must be UPLOADED with an active draft.")
        # AD-08: batches carry no co-signatures, so a type that needs t-of-n approval must be sent individually
        ap_row = await db.fetch_one(
            "SELECT id FROM approval_policies WHERE institution_id = ? AND document_type = ? AND is_active = 1 LIMIT 1",
            (user["institution_id"], d["document_type"]),
        )
        if ap_row is not None:
            raise ApiError(
                "BATCH_FEATURE_CONFLICT",
                f"Document '{d['title']}' needs officer approval and cannot be sent in a batch. Send it individually.",
                {"document_id": did, "document_type": d["document_type"]},
            )
        draft_path = (Path(cfg.draft_storage_dir).resolve() / d["draft_path"]).resolve()
        pt = draft_path.read_bytes()
        if sha256(pt).hex() != d["sha256_hex"]:
            raise ApiError("INTERNAL_ERROR", f"Draft integrity check failed for {did}.")
        docs.append(d)
        drafts.append(pt)

    batch_id = new_id()
    manifests: list[dict[str, Any]] = []
    m_bytes_list: list[bytes] = []
    m_hashes: list[str] = []
    nonce_prefixes: list[bytes] = []
    for idx, d in enumerate(docs):
        np = os.urandom(4)
        nonce_prefixes.append(np)
        m = build_manifest(
            doc_id=d["id"],
            kind=d["kind"],
            document_type=d["document_type"],
            title=d["title"],
            filename=d["original_filename"],
            mime_type=d["mime_type"],
            size_bytes=int(d["size_bytes"]),
            sha256_hex=d["sha256_hex"],
            created_at=now,
            sender_institution_id=user["institution_id"],
            sender_key_ids=sender_sig_ids,
            recipients=[{"institution_id": rid, "kem_key_ids": rec_key_map[rid][0]} for rid in unique_recs],
            profile_id=body.profile_id,
            policy_version=policy.version,
            chunk_size=cfg.chunk_size_bytes,
            nonce_prefix_b64u=b64u_encode(np),
            batch={"batch_id": batch_id, "leaf_index": idx},
        )
        mb, mh = manifest_bytes_and_hash(m)
        manifests.append(m)
        m_bytes_list.append(mb)
        m_hashes.append(mh)

    root_hex, proofs = build_batch_proofs(m_bytes_list)
    bh = build_batch_header(
        batch_id=batch_id,
        issuer_institution_id=user["institution_id"],
        leaf_count=len(docs),
        merkle_root_hex=root_hex,
        policy_version=policy.version,
        profile_id=body.profile_id,
        created_at=now,
    )
    canon_bh = header_bytes(bh)
    t0 = time.perf_counter()
    b_comps = sign_components(
        reg,
        profile,
        sender_secrets,
        b"batch-header/v2",
        ctx_batch_header(body.profile_id, policy.version, batch_id),
        canon_bh,
    )
    signing_ms = round((time.perf_counter() - t0) * 1000, 3)
    naive_estimate_ms = round(signing_ms * len(docs), 3)
    b_sigs = [
        {"component_index": c.component_index, "algorithm": c.algorithm, "key_id": c.key_id, "signature_b64u": c.signature_b64u}
        for c in b_comps
    ]

    stmts: list[Stmt] = [
        Stmt(
            "INSERT INTO batches (id, issuer_institution_id, issuer_user_id, leaf_count, merkle_root_hex, "
            "profile_id, policy_version, header_json, signatures_json, created_at, signing_ms, naive_estimate_ms, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED')",
            (
                batch_id,
                user["institution_id"],
                user["id"],
                len(docs),
                root_hex,
                body.profile_id,
                policy.version,
                canon_bh.decode("utf-8"),
                json.dumps(b_sigs),
                now,
                signing_ms,
                naive_estimate_ms,
            ),
        )
    ]

    dispatched: list[str] = []
    for idx, d in enumerate(docs):
        did = d["id"]
        dek = os.urandom(32)
        np = nonce_prefixes[idx]
        m = manifests[idx]
        mh = m_hashes[idx]
        payload = b"".join(encrypt_chunks(dek, np, did, bytes.fromhex(mh), split_plaintext(drafts[idx], cfg.chunk_size_bytes)))
        payload_sha = sha256(payload).hex()
        wrap_entries: list[dict[str, Any]] = []
        for rid in unique_recs:
            rk_ids, rk_pks = rec_key_map[rid]
            cts: list[bytes] = []
            sss: list[bytes] = []
            for i, kalg in enumerate(profile.kem):
                ct, ss = reg.get_kem(kalg).encaps(rk_pks[i])
                cts.append(ct)
                sss.append(ss)
            kek = derive_kek_with_combiner(
                DEFAULT_COMBINER,
                sss,
                profile.name,
                did,
                user["institution_id"],
                rid,
                rk_ids[0],
                cts,
                rk_pks,
                kem_algs=profile.kem,
            )
            wn = os.urandom(12)
            wdek = wrap_dek(kek, dek, did, rid, wn)
            ct_b64 = [b64u_encode(c) for c in cts]
            stmts.append(
                Stmt(
                    "INSERT INTO key_wraps (id, document_id, recipient_institution_id, is_sender_copy, generation, "
                    "profile_id, kem_key_ids_json, kem_algorithms_json, kem_ciphertexts_json, wrap_nonce_b64u, "
                    "wrapped_dek_b64u, is_current, created_at) VALUES (?, ?, ?, 0, 1, ?, ?, ?, ?, ?, ?, 1, ?)",
                    (new_id(), did, rid, body.profile_id, json.dumps(rk_ids), json.dumps(list(profile.kem)), json.dumps(ct_b64), b64u_encode(wn), b64u_encode(wdek), now),
                )
            )
            stmts.append(
                Stmt(
                    "INSERT INTO document_recipients (document_id, recipient_institution_id, recipient_key_ids_json, status, delivered_at) "
                    "VALUES (?, ?, ?, 'DELIVERED', ?)",
                    (did, rid, json.dumps(rk_ids), now),
                )
            )
            wrap_entries.append(
                {
                    "recipient_institution_id": rid,
                    "kem_key_ids": rk_ids,
                    "kem_algorithms": list(profile.kem),
                    "kem_ciphertexts_b64u": ct_b64,
                    "wrap_nonce_b64u": b64u_encode(wn),
                    "wrapped_dek_b64u": b64u_encode(wdek),
                }
            )
        pr = proofs[idx]
        hdr = {
            "manifest": m,
            "signatures": [],
            "cosignatures": [],
            "key_wraps": wrap_entries,
            "batch_proof": {
                "header": bh,
                "signatures": b_sigs,
                "leaf_index": pr["leaf_index"],
                "salt_b64u": pr["salt_b64u"],
                "path_hex": pr["path_hex"],
            },
            "record_header": None,
        }
        pkg_bytes = build_package(profile_id=body.profile_id, policy_version=policy.version, header=hdr, payload=payload)
        obj_key = f"packages/{user['institution_id']}/{did}.pqdx"
        await storage.put(obj_key, pkg_bytes)
        stmts.append(
            Stmt(
                "UPDATE documents SET status = 'SENT', profile_id = ?, policy_version = ?, manifest_json = ?, manifest_hash_hex = ?, "
                "package_object_key = ?, package_size_bytes = ?, package_sha256_hex = ?, payload_sha256_hex = ?, "
                "chunk_size = ?, chunk_count = ?, nonce_prefix_b64u = ?, batch_id = ?, prepared_at = ?, sent_at = ?, draft_path = NULL "
                "WHERE id = ?",
                (
                    body.profile_id,
                    policy.version,
                    m_bytes_list[idx].decode("utf-8"),
                    mh,
                    obj_key,
                    len(pkg_bytes),
                    sha256(pkg_bytes).hex(),
                    payload_sha,
                    cfg.chunk_size_bytes,
                    int(m["payload"]["chunk_count"]),
                    b64u_encode(np),
                    batch_id,
                    now,
                    now,
                    did,
                ),
            )
        )
        stmts.append(
            Stmt(
                "INSERT INTO batch_proofs (document_id, batch_id, leaf_index, salt_b64u, path_json) VALUES (?, ?, ?, ?, ?)",
                (did, batch_id, pr["leaf_index"], pr["salt_b64u"], json.dumps(pr["path_hex"])),
            )
        )
        dispatched.append(did)

    await db.batch(stmts)
    for d in docs:
        (Path(cfg.draft_storage_dir).resolve() / d["draft_path"]).resolve().unlink(missing_ok=True)
    await audit.append(
        "batch.dispatched",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="batch",
        entity_id=batch_id,
        payload={"leaf_count": len(docs), "profile_id": body.profile_id, "signing_ms": int(round(signing_ms))},
    )
    return {
        "batch_id": batch_id,
        "header": bh,
        "dispatched_document_ids": dispatched,
        "signatures": b_sigs,
        "signing_ms": signing_ms,
        "naive_estimate_ms": naive_estimate_ms,
        "status": "COMPLETED",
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
            pad_to=body.pad_to,
        )
        dummy_padding_count = int(header["field_count"]) - len(body.fields)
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
    admin_row = await get_admin_key_row(db)
    issuer_keys, status_list = await build_key_evidence(db, reg, vault, admin_row, [krow["id"]])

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
        "dummy_padding_count": dummy_padding_count,
        "proofs_verified": ok,
        "reason": reason,
        "signature_algorithm": krow["algorithm"],
        "signing_key_id": krow["id"],
        "signature_b64u": sig_b64u,
        "signature_valid": True,
        "bundle_sha256_hex": bundle_hash,
        "created_at": now,
        "bundle": {
            "format": "pqdx-disclosure/1",
            "export_id": export_id,
            "profile_id": rec_profile_id,
            "header": header,
            "revealed": revealed,
            "hidden_count": hidden_count,
            "signature": sigs[0],
            "bundle_sha256_hex": bundle_hash,
            "created_at": now,
            # Everything below lets `pqdx-verify disclosure` check the file without this server
            "header_signatures": sigs,
            "issuer_keys": issuer_keys,
            "platform_keys": [anchor_from_row(admin_row)],
            "status_list": status_list,
            "presentation": None,
        },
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
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    """Key-swap attack: would the log check notice an attacker's key served in place of the real one?

    The attacker's key is really generated and checked, but never written to the directory.
    """
    krow = await db.fetch_one("SELECT algorithm, public_key_b64u FROM keys WHERE id = ?", (body.key_id,))
    if krow is None:
        raise ApiError("NOT_FOUND", "Target key not found.")
    orig, alg = krow["public_key_b64u"], krow["algorithm"]
    try:
        adapter = reg.get_kem(alg) if alg in reg.enabled_kem_names() else reg.get_sig(alg)
    except Exception as exc:
        raise ApiError("PROFILE_NOT_AVAILABLE", f"{alg} is not available in this runtime.") from exc
    swapped = b64u_encode(adapter.keygen()[0])
    control = await check_key_against_log(db, reg, body.key_id, orig)
    attack = await check_key_against_log(db, reg, body.key_id, swapped)
    detected = control["ok"] and attack["kind"] == "key_mismatch"
    if detected:
        detail = "The real key matches the signed log; the swapped key does not, so the swap is detected."
    elif not control["ok"]:
        detail = f"The real key already fails the log check ({control['kind']}), so this run proves nothing about the swap."
    else:
        detail = "The swapped key was NOT detected."

    sim_id = new_id()
    now = utc_now_iso()
    await db.execute(
        "INSERT INTO attack_simulations (id, started_at, started_by_user_id, target_key_id, original_public_key_b64u, "
        "tampered_public_key_b64u, restored_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (sim_id, now, user["id"], body.key_id, orig, swapped, now),
    )
    return {
        "id": sim_id,
        "target_key_id": body.key_id,
        "detected": detected,
        "control": control,
        "attack": attack,
        "detail": detail,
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


class AddRecipientsIn(Base):
    recipient_institution_ids: list[str] = Field(min_length=1, max_length=10)
    note: str = Field(default="Added recipient post-send.", min_length=1, max_length=500)


@router.post("/documents/{doc_id}/recipients/add", status_code=201)
async def add_recipients_post_send(
    doc_id: str,
    body: AddRecipientsIn,
    user: dict[str, Any] = Depends(require("doc.send")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
    audit: AuditService = Depends(get_audit),
) -> dict[str, Any]:
    doc = await _assert_doc_access(db, doc_id, user, sender_only=True)
    if doc["status"] != "SENT" or not doc["manifest_json"]:
        raise ApiError("INVALID_STATE", "Only SENT documents can add recipients post-send.")
    if doc["batch_id"] is not None:  # AD-08
        raise ApiError(
            "BATCH_FEATURE_CONFLICT",
            "Documents sent in a batch cannot get more recipients. Send the document to them individually.",
            {"document_id": doc_id, "batch_id": doc["batch_id"]},
        )

    sender_wrap = await db.fetch_one(
        "SELECT * FROM key_wraps WHERE document_id = ? AND recipient_institution_id = ? "
        "AND is_sender_copy = 1 AND is_current = 1",
        (doc_id, user["institution_id"]),
    )
    if sender_wrap is None:
        raise ApiError("CONFLICT", "No sender-copy wrap stored for this document; cannot add recipients post-send.")

    profile_id = int(doc["profile_id"])
    profile = get_profile(profile_id)
    manifest = json.loads(doc["manifest_json"])
    sender_sig_ids: list[str] = list(manifest["sender"]["key_ids"])

    # Require unlocked sender KEM keys (to unwrap sender copy) and sender sig keys (to sign addendum/v2)
    s_kem_ids: list[str] = json.loads(sender_wrap["kem_key_ids_json"])
    s_kem_cts = [b64u_decode(c) for c in json.loads(sender_wrap["kem_ciphertexts_json"])]
    s_kem_sks: list[bytes] = []
    s_kem_pks: list[bytes] = []
    locked: list[str] = []
    for kid in s_kem_ids:
        kr = await db.fetch_one("SELECT public_key_b64u FROM keys WHERE id = ?", (kid,))
        s_kem_pks.append(b64u_decode(kr["public_key_b64u"]) if kr else b"")
        try:
            s_kem_sks.append(vault.get_secret(user["id"], kid))
        except KeyLockedError:
            locked.append(kid)
    s_sig_secrets: list[tuple[str, bytes]] = []
    for kid in sender_sig_ids:
        try:
            s_sig_secrets.append((kid, vault.get_secret(user["id"], kid)))
        except KeyLockedError:
            locked.append(kid)
    if locked:
        raise KeyLockedError(locked)

    # Unwrap DEK from sender copy
    sss = [reg.get_kem(profile.kem[i]).decaps(s_kem_sks[i], s_kem_cts[i]) for i in range(len(profile.kem))]
    combiner = str(sender_wrap.get("combiner") or DEFAULT_COMBINER)
    kek = derive_kek_with_combiner(
        combiner,
        sss,
        profile.name,
        doc_id,
        user["institution_id"],
        user["institution_id"],
        s_kem_ids[0],
        s_kem_cts,
        s_kem_pks,
        kem_algs=profile.kem,
    )
    dek = unwrap_dek(kek, b64u_decode(sender_wrap["wrapped_dek_b64u"]), doc_id, user["institution_id"], b64u_decode(sender_wrap["wrap_nonce_b64u"]))

    now = utc_now_iso()
    added_entries: list[dict[str, Any]] = []
    stmts: list[Stmt] = []
    for rid in dict.fromkeys(body.recipient_institution_ids):
        if rid == user["institution_id"]:
            raise ApiError("VALIDATION_ERROR", "Cannot add your own institution as a recipient.")
        rinst = await db.fetch_one("SELECT status FROM institutions WHERE id = ?", (rid,))
        if rinst is None or rinst["status"] != "approved":
            raise ApiError("INSTITUTION_NOT_APPROVED", f"Recipient institution {rid} is not approved.")
        perm = await db.fetch_one(
            "SELECT allowed FROM send_permissions WHERE sender_institution_id = ? AND recipient_institution_id = ?",
            (user["institution_id"], rid),
        )
        if perm is None or not perm["allowed"]:
            raise ApiError("SEND_NOT_PERMITTED", f"Send permission not granted for {rid}.")
        existing_rec = await db.fetch_one(
            "SELECT 1 AS ok FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
            (doc_id, rid),
        )
        if existing_rec is not None:
            continue

        r_kem_ids: list[str] = []
        r_cts: list[bytes] = []
        r_sss: list[bytes] = []
        r_pks: list[bytes] = []
        for kalg in profile.kem:
            kr = await db.fetch_one(
                "SELECT id, public_key_b64u FROM keys WHERE institution_id = ? AND purpose = 'kem' "
                "AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1",
                (rid, kalg),
            )
            if kr is None:
                raise ApiError("NO_RECIPIENT_KEY", f"Recipient {rid} lacks active {kalg} KEM key.")
            pk = b64u_decode(kr["public_key_b64u"])
            ct, ss = reg.get_kem(kalg).encaps(pk)
            r_kem_ids.append(kr["id"])
            r_pks.append(pk)
            r_cts.append(ct)
            r_sss.append(ss)

        r_kek = derive_kek_with_combiner(
            combiner,
            r_sss,
            profile.name,
            doc_id,
            user["institution_id"],
            rid,
            r_kem_ids[0],
            r_cts,
            r_pks,
            kem_algs=profile.kem,
        )
        r_nonce = os.urandom(12)
        r_wdek = wrap_dek(r_kek, dek, doc_id, rid, r_nonce)
        stmts.append(
            Stmt(
                "INSERT INTO key_wraps (id, document_id, recipient_institution_id, is_sender_copy, generation, "
                "profile_id, kem_key_ids_json, kem_algorithms_json, kem_ciphertexts_json, wrap_nonce_b64u, "
                "wrapped_dek_b64u, is_current, combiner, created_at) VALUES (?, ?, ?, 0, 1, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (
                    new_id(),
                    doc_id,
                    rid,
                    profile_id,
                    json.dumps(r_kem_ids),
                    json.dumps(list(profile.kem)),
                    json.dumps([b64u_encode(c) for c in r_cts]),
                    b64u_encode(r_nonce),
                    b64u_encode(r_wdek),
                    combiner,
                    now,
                ),
            )
        )
        stmts.append(
            Stmt(
                "INSERT INTO document_recipients (document_id, recipient_institution_id, recipient_key_ids_json, "
                "status, delivered_at) VALUES (?, ?, ?, 'DELIVERED', ?)",
                (doc_id, rid, json.dumps(r_kem_ids), now),
            )
        )
        stmts.append(
            Stmt(
                "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
                "VALUES (?, ?, 'info', 'NEW_DOCUMENT', ?, ?, ?)",
                (
                    new_id(),
                    rid,
                    f"Added as recipient to document: {doc['title']}",
                    json.dumps({"document_id": doc_id}),
                    now,
                ),
            )
        )
        added_entries.append({"institution_id": rid, "kem_key_ids": r_kem_ids})

    if not added_entries:
        raise ApiError("CONFLICT", "All specified institutions are already recipients of this document.")

    add_body = {
        "doc_id": doc_id,
        "manifest_hash_hex": doc["manifest_hash_hex"],
        "action": "add",
        "added": added_entries,
        "note": body.note,
        "at": now,
    }
    canon = canonical_json(add_body)
    comps = sign_components(reg, profile, s_sig_secrets, b"addendum/v2", ctx_addendum(profile_id, doc_id), canon)
    sigs_list = [
        {"component_index": c.component_index, "algorithm": c.algorithm, "key_id": c.key_id, "signature_b64u": c.signature_b64u}
        for c in comps
    ]
    aid = new_id()
    stmts.append(
        Stmt(
            "INSERT INTO recipient_addenda (id, document_id, addendum_json, signatures_json, created_by_user_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (aid, doc_id, canon.decode("utf-8"), json.dumps(sigs_list), user["id"], now),
        )
    )
    await db.batch(stmts)
    await audit.append(
        "document.recipients_added",
        actor_user_id=user["id"],
        actor_institution_id=user["institution_id"],
        entity_type="document",
        entity_id=doc_id,
        payload={"addendum_id": aid, "added": [a["institution_id"] for a in added_entries]},
    )
    return {
        "id": aid,
        "document_id": doc_id,
        "added": added_entries,
        "signature_algorithms": [c.algorithm for c in comps],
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
