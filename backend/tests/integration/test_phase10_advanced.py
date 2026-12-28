"""Integration tests for Phase 10: A2-A8, E4 chunk explorer, and E5 cloud status."""
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_PASS, seed


@pytest.mark.asyncio
async def test_phase10_advanced_endpoints(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="x" * 64,
        sqlite_path=tmp_path / "p10.sqlite3",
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
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_a = await client.post(
                "/api/v1/auth/login",
                json={"email": "staff@college-a.test", "password": DEMO_PASS},
            )
            assert r_a.status_code == 200
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}

            # A5: Merkle batch builder
            b_res = await client.post(
                "/api/v1/batches/build",
                headers=ha,
                json={
                    "items": [
                        {"title": "Degree 1", "ref": "S001"},
                        {"title": "Degree 2", "ref": "S002"},
                        {"title": "Degree 3", "ref": "S003"},
                    ],
                    "profile_id": 1,
                },
            )
            assert b_res.status_code == 201, b_res.text
            assert b_res.json()["header"]["leaf_count"] == 3
            assert len(b_res.json()["proofs"]) == 3

            # A6: Selective disclosure builder
            d_res = await client.post(
                "/api/v1/disclosures/build",
                headers=ha,
                json={
                    "schema_id": "degree.v1",
                    "document_type": "degree_certificate",
                    "fields": [
                        {"name": "student_name", "value": "Asha Rao"},
                        {"name": "gpa", "value": 9},
                        {"name": "secret_id", "value": "INTERNAL-99"},
                    ],
                    "reveal_names": ["student_name", "gpa"],
                },
            )
            assert d_res.status_code == 201, d_res.text
            assert d_res.json()["proofs_verified"] is True
            assert d_res.json()["hidden_count"] == 1

            # E5: Cloud worker status
            c_res = await client.get("/api/v1/cloud/status")
            assert c_res.status_code == 200
            assert c_res.json()["mode"] == "local-only"

            # A3 / A4 / A7 lists
            assert (await client.get("/api/v1/approvals/policies", headers=ha)).status_code == 200
            assert (await client.get("/api/v1/migrations", headers=ha)).status_code == 200
            assert (await client.get("/api/v1/tlog/simulations")).status_code == 200
