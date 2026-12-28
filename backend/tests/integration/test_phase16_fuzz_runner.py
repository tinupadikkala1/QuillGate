"""Integration test for A11 22-operator adversarial package and bundle fuzzer."""
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap


@pytest.mark.asyncio
async def test_a11_fuzz_runner_22_operators(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="f" * 64,
        sqlite_path=tmp_path / "fuzz.sqlite3",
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
            r_admin = await client.post("/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"})
            assert r_admin.status_code == 200
            ph = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

            # Unauth run blocked
            assert (await client.post("/api/v1/assurance/fuzz/run", json={"scope": "quick"})).status_code == 401

            # Execute all 22 operators on enabled classical profile
            fr = await client.post("/api/v1/assurance/fuzz/run", headers=ph, json={"scope": "quick", "seed": 42})
            assert fr.status_code == 201, fr.text
            data = fr.json()
            assert data["status"] == "COMPLETED"
            assert data["total_cells"] == 22, data
            assert data["fail_cells"] == 0, data["report"]["findings"]
            assert data["compliance_permille"] == 1000, data["report"]["findings"]
            assert len(data["report_sha256_hex"]) == 64

            runs = (await client.get("/api/v1/assurance/fuzz/runs")).json()
            assert runs["total"] == 1
            detail = (await client.get(f"/api/v1/assurance/fuzz/runs/{data['id']}")).json()
            assert detail["compliance_permille"] == 1000
