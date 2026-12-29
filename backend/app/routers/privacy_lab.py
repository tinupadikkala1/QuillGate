"""backend/app/routers/privacy_lab.py - Padmé Length-Hiding Preview & Metadata Leakage Evaluator endpoints (R3)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, canonical_json
from pqdx_core.padme import evaluate_padding_leakage, preview_padme
from pqdx_core.predicate_disclosure import (
    build_predicate_record,
    export_predicate_disclosure,
    record_header_bytes,
    verify_predicate_bundle_merkle,
)
from pqdx_core.signing import sign_single, verify_single

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_current_user, get_db, get_registry, get_vault
from ..services.key_vault import KeyVault
from .advanced import _get_unlocked_inst_sig_key

router = APIRouter(prefix="/api/v1/privacy", tags=["privacy"])


class PadmePreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_bytes: int = Field(ge=0, le=10_485_760)


class PadmeEvalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    samples_per_type: int = Field(default=60, ge=10, le=500)
    seed: int = Field(default=42, ge=0, le=1_000_000)


class PredicateIssueIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_id: str = Field(default="pqdx.academic.v1", min_length=3, max_length=60)
    fields: list[dict[str, Any]] = Field(min_length=1, max_length=32)
    predicates: list[dict[str, Any]] = Field(min_length=1, max_length=32)
    pad_to: int | None = Field(default=None, ge=1, le=64)


class PredicateDiscloseIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    record_header: dict[str, Any]
    record_content: dict[str, Any]
    issuer_signature: dict[str, Any]
    reveal_predicate_names: list[str] = Field(min_length=1, max_length=32)


class PredicateVerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bundle: dict[str, Any]


@router.post("/padme/preview")
async def padme_preview_endpoint(
    body: PadmePreviewIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, int]:
    return preview_padme(body.raw_bytes)


@router.post("/padme/evaluate")
async def padme_evaluate_endpoint(
    body: PadmeEvalIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return evaluate_padding_leakage(samples_per_type=body.samples_per_type, seed=body.seed)


@router.post("/predicates/issue", status_code=201)
async def issue_predicate_record(
    body: PredicateIssueIn,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
    vault: KeyVault = Depends(get_vault),
) -> dict[str, Any]:
    krow, sk = await _get_unlocked_inst_sig_key(db, vault, user["institution_id"], user["id"])
    doc_id = new_id()
    now = utc_now_iso()
    try:
        header, content = build_predicate_record(
            doc_id=doc_id,
            issuer_institution_id=user["institution_id"],
            schema_id=body.schema_id,
            fields=body.fields,
            predicates=body.predicates,
            created_at=now,
            pad_to=body.pad_to,
        )
    except ValueError as exc:
        raise ApiError("RECORD_INVALID", str(exc))
    ctx = canonical_json({"doc_id": doc_id, "issuer_institution_id": user["institution_id"], "kind": "predicate-record"})
    sig_b64u = sign_single(reg, krow["algorithm"], sk, b"predicate-record/v2", ctx, record_header_bytes(header))
    return {
        "record_header": header,
        "record_content": content,
        "issuer_signature": {
            "key_id": krow["id"],
            "algorithm": krow["algorithm"],
            "signature_b64u": sig_b64u,
        },
        "available_predicates": [
            {"name": lf["name"], "value": lf["value"]}
            for lf in content["leaves"]
            if lf.get("kind") == "predicate"
        ],
    }


@router.post("/predicates/disclose")
async def disclose_predicates(
    body: PredicateDiscloseIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        return export_predicate_disclosure(
            header=body.record_header,
            content=body.record_content,
            signature_b64u=str(body.issuer_signature["signature_b64u"]),
            signing_key_id=str(body.issuer_signature["key_id"]),
            signing_algorithm=str(body.issuer_signature["algorithm"]),
            reveal_predicate_names=body.reveal_predicate_names,
        )
    except (ValueError, KeyError) as exc:
        raise ApiError("RECORD_INVALID", str(exc))


@router.post("/predicates/verify")
async def verify_predicate_disclosure_public(
    body: PredicateVerifyIn,
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    ok_merkle, reason = verify_predicate_bundle_merkle(body.bundle)
    if not ok_merkle:
        return {"valid": False, "merkle_valid": False, "signature_valid": False, "reason": reason}
    header = body.bundle["record_header"]
    isig = body.bundle["issuer_signature"]
    krow = await db.fetch_one(
        "SELECT public_key_b64u, algorithm, institution_id FROM keys WHERE id = ?",
        (str(isig["key_id"]),),
    )
    if krow is None or krow["institution_id"] != header["issuer_institution_id"]:
        return {"valid": False, "merkle_valid": True, "signature_valid": False, "reason": "unknown_issuer_key"}
    ctx = canonical_json({
        "doc_id": header["doc_id"],
        "issuer_institution_id": header["issuer_institution_id"],
        "kind": "predicate-record",
    })
    sig_ok = verify_single(
        reg,
        krow["algorithm"],
        b64u_decode(krow["public_key_b64u"]),
        str(isig["signature_b64u"]),
        b"predicate-record/v2",
        ctx,
        record_header_bytes(header),
    )
    return {
        "valid": bool(ok_merkle and sig_ok),
        "merkle_valid": True,
        "signature_valid": bool(sig_ok),
        "reason": "ok" if sig_ok else "invalid_issuer_signature",
        "revealed_predicates": [
            {"name": item["name"], "value": item["value"]}
            for item in body.bundle["revealed_predicates"]
        ],
    }
