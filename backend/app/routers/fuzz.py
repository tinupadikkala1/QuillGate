"""backend/app/routers/fuzz.py - A11 adversarial package fuzzer API endpoints."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pydantic import BaseModel, ConfigDict, Field

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_db, get_registry, require
from ..services.fuzz_service import run_fuzz_suite

router = APIRouter(prefix="/api/v1/assurance/fuzz", tags=["assurance"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunFuzzIn(Base):
    seed: int = Field(default=20261228, ge=0)
    scope: str = Field(default="quick", pattern=r"^(quick|full)$")
    profile_ids: list[int] | None = None


@router.get("/runs")
async def list_fuzz_runs(
    limit: int = Query(default=20, ge=1, le=100),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, started_at, finished_at, status, scope, seed, total_cells, done_cells, "
        "mutants_total, failures, nonconforming, compliance_permille, report_sha256_hex "
        "FROM fuzz_runs ORDER BY started_at DESC LIMIT ?",
        (limit,),
    )
    return {"items": rows, "total": len(rows)}


@router.get("/runs/{run_id}")
async def get_fuzz_run(
    run_id: str,
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    row = await db.fetch_one("SELECT * FROM fuzz_runs WHERE id = ?", (run_id,))
    if row is None:
        raise ApiError("NOT_FOUND", "Fuzz run not found.")
    return {
        "id": row["id"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "status": row["status"],
        "scope": row["scope"],
        "seed": row["seed"],
        "total_cells": row["total_cells"],
        "mutants_total": row["mutants_total"],
        "failures": row["failures"],
        "nonconforming": row["nonconforming"],
        "compliance_permille": row["compliance_permille"],
        "report_sha256_hex": row["report_sha256_hex"],
        "report": json.loads(row["report_json"]) if row["report_json"] else None,
    }


@router.post("/run", status_code=201)
async def execute_fuzz_run(
    body: RunFuzzIn,
    user: dict[str, Any] = Depends(require("audit.view_all")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    run_id = new_id()
    started = utc_now_iso()
    random_mutants = 6 if body.scope == "quick" else 16
    await db.execute(
        "INSERT INTO fuzz_runs (id, started_at, started_by_user_id, status, scope, seed, settings_json) "
        "VALUES (?, ?, ?, 'RUNNING', ?, ?, ?)",
        (run_id, started, user["id"], body.scope, body.seed, json.dumps({"profile_ids": body.profile_ids, "random_mutants": random_mutants})),
    )
    try:
        report = run_fuzz_suite(reg, seed=body.seed, profile_ids=body.profile_ids, random_mutants=random_mutants)
        summary = report["matrix"]["summary"]
        finished = utc_now_iso()
        await db.execute(
            "UPDATE fuzz_runs SET status = 'COMPLETED', finished_at = ?, total_cells = ?, done_cells = ?, "
            "mutants_total = ?, failures = ?, nonconforming = ?, compliance_permille = ?, report_json = ?, report_sha256_hex = ? "
            "WHERE id = ?",
            (
                finished,
                summary["total_cells"],
                summary["total_cells"],
                summary["mutants_total"],
                summary["fail_cells"],
                summary["nonconforming_cells"],
                summary["compliance_permille"],
                json.dumps(report),
                report["report_sha256_hex"],
                run_id,
            ),
        )
    except Exception as exc:
        await db.execute(
            "UPDATE fuzz_runs SET status = 'FAILED', finished_at = ?, error_message = ? WHERE id = ?",
            (utc_now_iso(), str(exc), run_id),
        )
        raise ApiError("INTERNAL_ERROR", f"Fuzz run failed: {exc}") from exc

    return {
        "id": run_id,
        "started_at": started,
        "finished_at": finished,
        "status": "COMPLETED",
        "scope": body.scope,
        "seed": body.seed,
        **summary,
        "report_sha256_hex": report["report_sha256_hex"],
        "report": report,
    }
