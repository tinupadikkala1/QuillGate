"""Integration & unit tests for R2: Stochastic Mosca, Knapsack Optimizer, CycloneDX 1.6 CBOM & Code Scanner."""
from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from pqdx_core.risk import DEFAULT_MODEL
from pqdx_core.stochastic_risk import (
    degenerate_step_cdf,
    optimize_migration_plan,
    stochastic_exposure,
    validate_cdf,
)
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_PASS, seed


def _liboqs_present() -> bool:
    return Path("/home/user/_oqs/lib/liboqs.so").exists() or bool(os.environ.get("OQS_INSTALL_PATH"))


def test_r2_degenerate_cdf_matches_classic_mosca() -> None:
    cdf = degenerate_step_cdf(10)
    docs = [
        {"id": "d1", "document_type": "circular", "shelf_life_years": 2, "sent_at": "2026-01-01T00:00:00.000000Z", "origin_pq_kem": False, "current_pq_kem": False, "size_bytes": 1024, "current_profile_id": 1},
        {"id": "d2", "document_type": "medical_report", "shelf_life_years": 30, "sent_at": "2026-01-01T00:00:00.000000Z", "origin_pq_kem": False, "current_pq_kem": False, "size_bytes": 4096, "current_profile_id": 1},
    ]
    res = stochastic_exposure(DEFAULT_MODEL, docs, "2026-01-01T00:00:00.000000Z", cdf)
    by_id = {d["id"]: d for d in res["per_document"]}
    # d1: H = 2 + 3 = 5 < 10 -> 0; d2: H = 30 + 3 = 33 >= 10 -> 1000
    assert by_id["d1"]["prob_low_permille"] == 0
    assert by_id["d2"]["prob_low_permille"] == 1000


def test_r2_cdf_monotonicity_validation() -> None:
    with pytest.raises(ValueError):
        validate_cdf({5: 500, 10: 200})


def test_r2_dp_knapsack_respects_budget_and_optimizes() -> None:
    docs = [
        {"id": "a", "document_type": "medical_report", "weight": 100, "size_bytes": 6144, "current_profile_id": 1, "current_pq_kem": False, "prob_low_permille": 900, "weighted_risk_low": 90000},
        {"id": "b", "document_type": "degree_certificate", "weight": 80, "size_bytes": 4096, "current_profile_id": 1, "current_pq_kem": False, "prob_low_permille": 800, "weighted_risk_low": 64000},
        {"id": "c", "document_type": "financial_statement", "weight": 60, "size_bytes": 4096, "current_profile_id": 1, "current_pq_kem": False, "prob_low_permille": 700, "weighted_risk_low": 42000},
    ]
    # Budget 8 KB -> optimal picks b+c (4+4=8 KB, value=106000) instead of greedy-by-value a (6 KB, value=90000)
    plan = optimize_migration_plan(docs, budget_mode="bytes", budget_value=8, target_profile_id=3)
    assert plan["solver"] == "dp_exact"
    assert plan["budget_used"] <= 8
    assert set(plan["selected_ids"]) == {"b", "c"}
    assert plan["risk_reduction"] == 106000


@pytest.mark.asyncio
async def test_r2_endpoints_cbom_and_scanner(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="f" * 64,
        sqlite_path=tmp_path / "r2.sqlite3",
        local_storage_dir=tmp_path / "pkg",
        draft_storage_dir=tmp_path / "draft",
        bundle_storage_dir=tmp_path / "bundle",
        keystore_dir=tmp_path / "ks",
        platform_admin_email="admin@pqdx.local",
        platform_admin_password="ChangeMe-Admin-2026!",
        platform_key_passphrase="test-platform-key-passphrase",
        argon2_time_cost=1,
        argon2_memory_kib=8192,
        argon2_parallelism=1,
        risk_enforcement="off",
    )
    await bootstrap(cfg, require_liboqs=req_oqs)
    await seed(cfg, require_liboqs=req_oqs)
    app = create_app(cfg, require_liboqs=req_oqs)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_adm = await client.post("/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"})
            hadm = {"Authorization": f"Bearer {r_adm.json()['access_token']}"}

            pr = await client.get("/api/v1/risk/presets", headers=hadm)
            assert pr.status_code == 200 and len(pr.json()["items"]) == 3

            st = await client.post("/api/v1/risk/stochastic", headers=hadm, json={"preset": "baseline"})
            assert st.status_code == 200 and "ewe_low_permille" in st.json() and "cvar95_permille" in st.json()

            opt = await client.post(
                "/api/v1/risk/optimize-migration",
                headers=hadm,
                json={"preset": "pessimistic", "budget_mode": "docs", "budget_value": 5, "target_profile_id": 3},
            )
            assert opt.status_code == 200 and "plan" in opt.json() and "pareto_frontier" in opt.json()

            cb = await client.get("/api/v1/risk/cbom/cyclonedx?preset=baseline", headers=hadm)
            assert cb.status_code == 200
            doc = cb.json()["cbom"]
            assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
            assert len(doc["components"]) > 0 and len(cb.json()["sha256_hex"]) == 64
            from pqdx_core.stochastic_risk import validate_cyclonedx_16_cbom
            ok_cbom, errs_cbom = validate_cyclonedx_16_cbom(doc)
            assert ok_cbom, f"Portfolio CBOM failed CycloneDX 1.6 schema: {errs_cbom}"

            # AST/regex scanner flags RSA & MD5, ignores clean snippet
            vuln = b"import hashlib\nkey = rsa.generate_private_key()\nh = hashlib.md5(b'x')\n"
            sc = await client.post(
                "/api/v1/risk/scan-snippet",
                headers=hadm,
                files={"file": ("legacy.py", io.BytesIO(vuln), "text/plain")},
            )
            assert sc.status_code == 200, sc.text
            found_algs = {f["algorithm"] for f in sc.json()["findings"]}
            assert {"RSA", "MD5"} <= found_algs
            assert sc.json()["cyclonedx_cbom"]["specVersion"] == "1.6"
            ok_scan, errs_scan = validate_cyclonedx_16_cbom(sc.json()["cyclonedx_cbom"])
            assert ok_scan, f"Scanner CBOM failed CycloneDX 1.6 schema: {errs_scan}"

            clean = b"import hashlib\nh = hashlib.sha256(b'ok')\n"
            sc_clean = await client.post(
                "/api/v1/risk/scan-snippet",
                headers=hadm,
                files={"file": ("clean.py", io.BytesIO(clean), "text/plain")},
            )
            assert sc_clean.status_code == 200 and sc_clean.json()["finding_count"] == 0
