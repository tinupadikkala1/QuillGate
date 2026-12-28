"""backend/app/routers/risk_ext.py - Stochastic Mosca, Knapsack Migration Optimizer & CycloneDX 1.6 CBOM endpoints (R2)."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, File, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from pqdx_core.risk import DEFAULT_MODEL
from pqdx_core.scoring import has_pq_on_both_sides
from pqdx_core.stochastic_risk import (
    ARRIVAL_PRESETS,
    build_cyclonedx_16_cbom,
    cbom_digest_hex,
    optimize_migration_plan,
    pareto_frontier,
    stochastic_exposure,
)

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_current_user, get_db

router = APIRouter(prefix="/api/v1/risk", tags=["risk"])


class StochasticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preset: Literal["optimistic", "baseline", "pessimistic"] = "baseline"
    custom_cdf: dict[str, int] | None = None


class OptimizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    preset: Literal["optimistic", "baseline", "pessimistic"] = "baseline"
    budget_mode: Literal["docs", "bytes", "cpu_ms"] = "docs"
    budget_value: int = Field(default=5, ge=0, le=100000)
    target_profile_id: int = Field(default=3, ge=1, le=7)


async def _load_portfolio_docs(db: Database, user: dict[str, Any]) -> list[dict[str, Any]]:
    if user["role"] == "platform_admin":
        rows = await db.fetch_all(
            "SELECT d.id, d.document_type, d.profile_id, d.status, d.size_bytes, d.sent_at, d.created_at, "
            "COALESCE((SELECT kw.profile_id FROM key_wraps kw WHERE kw.document_id = d.id AND kw.is_current = 1 "
            "ORDER BY kw.is_sender_copy ASC, kw.generation DESC LIMIT 1), d.profile_id) AS current_profile_id "
            "FROM documents d WHERE d.profile_id IS NOT NULL ORDER BY d.created_at DESC LIMIT 500"
        )
    else:
        inst_id = user["institution_id"]
        rows = await db.fetch_all(
            "SELECT d.id, d.document_type, d.profile_id, d.status, d.size_bytes, d.sent_at, d.created_at, "
            "COALESCE((SELECT kw.profile_id FROM key_wraps kw WHERE kw.document_id = d.id AND kw.recipient_institution_id = ? "
            "AND kw.is_current = 1 LIMIT 1), d.profile_id) AS current_profile_id "
            "FROM documents d WHERE d.profile_id IS NOT NULL AND ("
            "d.sender_institution_id = ? OR EXISTS ("
            "SELECT 1 FROM document_recipients dr WHERE dr.document_id = d.id AND dr.recipient_institution_id = ?"
            ")) ORDER BY d.created_at DESC LIMIT 500",
            (inst_id, inst_id, inst_id),
        )
    now = utc_now_iso()
    docs: list[dict[str, Any]] = []
    for r in rows:
        orig_pid = int(r["profile_id"])
        cur_pid = int(r["current_profile_id"] or orig_pid)
        docs.append({
            "id": str(r["id"]),
            "document_type": str(r["document_type"]),
            "profile_id": orig_pid,
            "current_profile_id": cur_pid,
            "status": str(r["status"]),
            "size_bytes": int(r["size_bytes"] or 1024),
            "sent_at": r["sent_at"] or r["created_at"] or now,
            "origin_pq_kem": has_pq_on_both_sides(orig_pid),
            "current_pq_kem": has_pq_on_both_sides(cur_pid),
        })
    return docs


def _resolve_cdf(preset: str, custom_cdf: dict[str, int] | None = None) -> dict[int, int]:
    if custom_cdf:
        return {int(k): int(v) for k, v in custom_cdf.items()}
    return dict(ARRIVAL_PRESETS[preset]["cdf_permille"])


@router.get("/presets")
async def get_arrival_presets(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"items": list(ARRIVAL_PRESETS.values())}


@router.post("/stochastic")
async def run_stochastic_risk(
    body: StochasticRequest,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    docs = await _load_portfolio_docs(db, user)
    try:
        cdf = _resolve_cdf(body.preset, body.custom_cdf)
        res = stochastic_exposure(DEFAULT_MODEL, docs, utc_now_iso(), cdf)
    except ValueError as exc:
        raise ApiError("RISK_MODEL_INVALID", str(exc))
    return {"preset": body.preset, **res}


@router.post("/optimize-migration")
async def run_migration_optimizer(
    body: OptimizeRequest,
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    docs = await _load_portfolio_docs(db, user)
    cdf = _resolve_cdf(body.preset)
    exp = stochastic_exposure(DEFAULT_MODEL, docs, utc_now_iso(), cdf)
    try:
        plan = optimize_migration_plan(
            exp["per_document"],
            budget_mode=body.budget_mode,
            budget_value=body.budget_value,
            target_profile_id=body.target_profile_id,
        )
        frontier = pareto_frontier(
            exp["per_document"],
            budget_mode=body.budget_mode,
            target_profile_id=body.target_profile_id,
            steps=6,
        )
    except ValueError as exc:
        raise ApiError("RISK_MODEL_INVALID", str(exc))
    return {"preset": body.preset, "plan": plan, "pareto_frontier": frontier}


@router.get("/cbom/cyclonedx")
async def export_cyclonedx_cbom(
    preset: Literal["optimistic", "baseline", "pessimistic"] = "baseline",
    user: dict[str, Any] = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    now = utc_now_iso()
    docs = await _load_portfolio_docs(db, user)
    exp = stochastic_exposure(DEFAULT_MODEL, docs, now, _resolve_cdf(preset))
    if user["role"] == "platform_admin":
        keys = await db.fetch_all(
            "SELECT id, purpose, algorithm, status, valid_from, valid_until, fingerprint_hex FROM keys ORDER BY created_at DESC LIMIT 500"
        )
        scope = "platform"
    else:
        keys = await db.fetch_all(
            "SELECT id, purpose, algorithm, status, valid_from, valid_until, fingerprint_hex FROM keys WHERE institution_id = ? ORDER BY created_at DESC LIMIT 500",
            (user["institution_id"],),
        )
        scope = f"institution:{user['institution_id']}"
    pol_row = await db.fetch_one("SELECT MAX(version) AS v FROM policies")
    pol_ver = int((pol_row or {}).get("v") or 1)
    cbom = build_cyclonedx_16_cbom(
        serial=new_id(),
        generated_at=now,
        scope=scope,
        policy_version=pol_ver,
        keys=keys,
        documents=docs,
        stochastic_summary=exp,
    )
    return {"sha256_hex": cbom_digest_hex(cbom), "cbom": cbom}


@router.post("/scan-snippet")
async def scan_code_snippet(
    file: UploadFile = File(...),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    from scripts.cbom_scan import scan_source_text

    data = await file.read()
    if not data:
        raise ApiError("FILE_EMPTY", "Uploaded file is empty.")
    if len(data) > 1_048_576:
        raise ApiError("FILE_TOO_LARGE", "Maximum scan file size is 1 MB.")
    text = data.decode("utf-8", errors="ignore")
    return scan_source_text(file.filename or "snippet.py", text)
