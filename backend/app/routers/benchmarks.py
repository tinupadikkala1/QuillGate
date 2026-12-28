"""backend/app/routers/benchmarks.py - C11 crypto benchmark runner and stored results."""
import json
import os
import platform
import statistics
import time
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.profiles import PROFILES, is_profile_enabled
from pydantic import BaseModel, ConfigDict, Field

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_db, get_registry, require

router = APIRouter(prefix="/api/v1/benchmarks", tags=["benchmarks"])


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunBenchmarkIn(Base):
    iterations: int = Field(default=5, ge=2, le=50)
    warmup: int = Field(default=1, ge=0, le=5)
    profile_ids: list[int] | None = None


def _stats(samples: list[float]) -> dict[str, float]:
    s = sorted(samples)
    n = len(s)
    p95_idx = min(n - 1, int(round(0.95 * (n - 1))))
    return {
        "n": n,
        "min_v": round(s[0], 4),
        "median_v": round(statistics.median(s), 4),
        "mean_v": round(statistics.fmean(s), 4),
        "p95_v": round(s[p95_idx], 4),
        "max_v": round(s[-1], 4),
        "stdev_v": round(statistics.pstdev(s), 4) if n > 1 else 0.0,
    }


@router.get("/runs")
async def list_benchmark_runs(
    limit: int = Query(default=20, ge=1, le=100),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, started_at, finished_at, status, storage_mode, system_json, settings_json, error_message "
        "FROM benchmark_runs ORDER BY started_at DESC LIMIT ?",
        (limit,),
    )
    items = [
        {
            "id": r["id"],
            "started_at": r["started_at"],
            "finished_at": r["finished_at"],
            "status": r["status"],
            "storage_mode": r["storage_mode"],
            "system": json.loads(r["system_json"]),
            "settings": json.loads(r["settings_json"]),
            "error_message": r["error_message"],
        }
        for r in rows
    ]
    return {"items": items, "total": len(items)}


@router.get("/runs/{run_id}")
async def get_benchmark_run(
    run_id: str,
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    run = await db.fetch_one("SELECT * FROM benchmark_runs WHERE id = ?", (run_id,))
    if run is None:
        raise ApiError("NOT_FOUND", "Benchmark run not found.")
    results = await db.fetch_all(
        "SELECT id, profile_id, category, metric, size_bytes, unit, n, min_v, median_v, mean_v, p95_v, max_v, stdev_v "
        "FROM benchmark_results WHERE run_id = ? ORDER BY profile_id ASC, category ASC, metric ASC",
        (run_id,),
    )
    return {
        "id": run["id"],
        "started_at": run["started_at"],
        "finished_at": run["finished_at"],
        "status": run["status"],
        "storage_mode": run["storage_mode"],
        "system": json.loads(run["system_json"]),
        "settings": json.loads(run["settings_json"]),
        "results": [
            {
                **r,
                "profile_name": PROFILES[int(r["profile_id"])].name
                if int(r["profile_id"]) in PROFILES
                else "platform",
            }
            for r in results
        ],
    }


@router.post("/run", status_code=201)
async def run_benchmarks(
    body: RunBenchmarkIn,
    user: dict[str, Any] = Depends(require("audit.view_all")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    run_id = new_id()
    started_at = utc_now_iso()
    ek = reg.enabled_kem_names()
    es = reg.enabled_sig_names()
    target_ids = body.profile_ids or sorted(PROFILES.keys())
    enabled_profiles = [
        PROFILES[pid]
        for pid in target_ids
        if pid in PROFILES and is_profile_enabled(pid, ek, es)[0]
    ]
    if not enabled_profiles:
        raise ApiError("VALIDATION_ERROR", "No enabled profiles selected for benchmarking.")

    sys_info = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count() or 1,
        "liboqs_version": reg.liboqs_version or "classical-only",
    }
    settings_info = {
        "iterations": body.iterations,
        "warmup": body.warmup,
        "profile_ids": [p.id for p in enabled_profiles],
    }
    await db.execute(
        "INSERT INTO benchmark_runs (id, started_at, started_by_user_id, status, storage_mode, system_json, settings_json) "
        "VALUES (?, ?, ?, 'RUNNING', 'local', ?, ?)",
        (run_id, started_at, user["id"], json.dumps(sys_info), json.dumps(settings_info)),
    )

    msg = b"QuillGate benchmark message payload v1.1.0"
    results_out: list[dict[str, Any]] = []

    try:
        for prof in enabled_profiles:
            kem_enc_ms: list[float] = []
            kem_dec_ms: list[float] = []
            sig_sign_ms: list[float] = []
            sig_ver_ms: list[float] = []
            total_overhead = 0

            # Measure KEM operations across profile KEM components
            kem_pairs = []
            for kname in prof.kem:
                ad = reg.get_kem(kname)
                pk, sk = ad.keygen()
                kem_pairs.append((ad, pk, sk))
                ct, _ss = ad.encaps(pk)
                total_overhead += len(ct)

            for i in range(body.warmup + body.iterations):
                t0 = time.perf_counter()
                cts = []
                for ad, pk, _sk in kem_pairs:
                    ct, _ss = ad.encaps(pk)
                    cts.append((ad, ct))
                t1 = time.perf_counter()
                for (ad, _pk, sk), (_ad2, ct) in zip(kem_pairs, cts):
                    _ = ad.decaps(sk, ct)
                t2 = time.perf_counter()
                if i >= body.warmup:
                    kem_enc_ms.append((t1 - t0) * 1000.0)
                    kem_dec_ms.append((t2 - t1) * 1000.0)

            # Measure Signature operations across profile signature components
            sig_pairs = []
            for sname in prof.sig:
                ad = reg.get_sig(sname)
                pk, sk = ad.keygen()
                sig_pairs.append((ad, pk, sk))
                s = ad.sign(sk, msg)
                total_overhead += len(s)

            for i in range(body.warmup + body.iterations):
                t0 = time.perf_counter()
                sigs = [ad.sign(sk, msg) for ad, _pk, sk in sig_pairs]
                t1 = time.perf_counter()
                for (ad, pk, _sk), s in zip(sig_pairs, sigs):
                    assert ad.verify(pk, msg, s)
                t2 = time.perf_counter()
                if i >= body.warmup:
                    sig_sign_ms.append((t1 - t0) * 1000.0)
                    sig_ver_ms.append((t2 - t1) * 1000.0)

            metrics = [
                ("primitive", "kem_encaps", "ms", _stats(kem_enc_ms)),
                ("primitive", "kem_decaps", "ms", _stats(kem_dec_ms)),
                ("primitive", "sign", "ms", _stats(sig_sign_ms)),
                ("primitive", "verify", "ms", _stats(sig_ver_ms)),
                ("size", "crypto_overhead_bytes", "bytes", _stats([float(total_overhead)])),
            ]
            for cat, metric, unit, st in metrics:
                rid = new_id()
                await db.execute(
                    "INSERT INTO benchmark_results "
                    "(id, run_id, profile_id, category, metric, size_bytes, unit, n, min_v, median_v, mean_v, p95_v, max_v, stdev_v) "
                    "VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        rid,
                        run_id,
                        prof.id,
                        cat,
                        metric,
                        unit,
                        int(st["n"]),
                        st["min_v"],
                        st["median_v"],
                        st["mean_v"],
                        st["p95_v"],
                        st["max_v"],
                        st["stdev_v"],
                    ),
                )
                results_out.append(
                    {
                        "id": rid,
                        "profile_id": prof.id,
                        "profile_name": prof.name,
                        "category": cat,
                        "metric": metric,
                        "unit": unit,
                        **st,
                    }
                )

        finished_at = utc_now_iso()
        await db.execute(
            "UPDATE benchmark_runs SET status = 'COMPLETED', finished_at = ? WHERE id = ?",
            (finished_at, run_id),
        )
    except Exception as exc:
        await db.execute(
            "UPDATE benchmark_runs SET status = 'FAILED', finished_at = ?, error_message = ? WHERE id = ?",
            (utc_now_iso(), str(exc), run_id),
        )
        raise ApiError("INTERNAL_ERROR", f"Benchmark run failed: {exc}") from exc

    return {
        "id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "status": "COMPLETED",
        "system": sys_info,
        "settings": settings_info,
        "results": results_out,
    }
