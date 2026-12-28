"""Integration tests for Phase 9: C11 benchmarks runner and C12 security self-test runner."""
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap


@pytest.mark.asyncio
async def test_phase9_benchmarks_and_security_suite(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="s" * 64,
        sqlite_path=tmp_path / "p9.sqlite3",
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
    )
    await bootstrap(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_admin = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"},
            )
            assert r_admin.status_code == 200
            ph = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

            # C11: Run benchmarks across enabled profiles
            br = await client.post(
                "/api/v1/benchmarks/run",
                headers=ph,
                json={"iterations": 3, "warmup": 1},
            )
            assert br.status_code == 201, br.text
            bdata = br.json()
            assert bdata["status"] == "COMPLETED"
            assert len(bdata["results"]) >= 5
            run_id = bdata["id"]

            runs = await client.get("/api/v1/benchmarks/runs")
            assert runs.status_code == 200
            assert runs.json()["total"] == 1

            detail = await client.get(f"/api/v1/benchmarks/runs/{run_id}")
            assert detail.status_code == 200
            assert len(detail.json()["results"]) == len(bdata["results"])

            # C12: Run security self-test suite
            sr = await client.post("/api/v1/security/run", headers=ph)
            assert sr.status_code == 201, sr.text
            sdata = sr.json()
            assert sdata["total"] == 12
            assert sdata["passed"] == 12
            assert sdata["failed"] == 0

            sruns = await client.get("/api/v1/security/runs")
            assert sruns.status_code == 200
            assert sruns.json()["total"] == 1
