"""Integration tests for Phase 8: A1 Policy Center and A7 Key Transparency Log."""
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import seed


@pytest.mark.asyncio
async def test_phase8_policy_center_and_tlog(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="p" * 64,
        sqlite_path=tmp_path / "p8.sqlite3",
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
            r_admin = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"},
            )
            assert r_admin.status_code == 200
            ph = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

            # --- A1: Policy Center ---
            cur = await client.get("/api/v1/policy/current")
            assert cur.status_code == 200, cur.text
            cur_data = cur.json()
            assert cur_data["version"] == 1
            assert cur_data["signature_valid"] is True

            # Create v2 referencing the currently enabled profile (1 in offline test mode)
            p2 = await client.post(
                "/api/v1/policy",
                headers=ph,
                json={
                    "allowed_profile_ids": [1],
                    "default_profile_id": 1,
                    "min_rank": 0,
                    "emergency_mode": False,
                    "allow_lowering": True,
                    "confirm_text": "LOWER MINIMUM PROFILE",
                    "reason": "Routine policy review v2.",
                },
            )
            assert p2.status_code == 201, p2.text
            assert p2.json()["version"] == 2
            assert p2.json()["signature_valid"] is True

            hist = await client.get("/api/v1/policy/history")
            assert hist.status_code == 200
            assert hist.json()["total"] == 2
            assert all(item["signature_valid"] for item in hist.json()["items"])

            # Emergency mode without profile 4 enabled must fail closed
            em = await client.post(
                "/api/v1/policy/emergency/activate",
                headers=ph,
                json={"confirm_text": "ACTIVATE LATTICE EMERGENCY MODE"},
            )
            assert em.status_code == 409

            # --- A7: Key Transparency Log ---
            sth = await client.get("/api/v1/tlog/sth")
            assert sth.status_code == 200, sth.text
            sth_data = sth.json()
            assert sth_data["tree_size"] >= 1
            assert sth_data["signature_valid"] is True

            entries = await client.get("/api/v1/tlog/entries")
            assert entries.status_code == 200
            assert entries.json()["total"] >= sth_data["tree_size"]

            inc = await client.get("/api/v1/tlog/inclusion?seq=0")
            assert inc.status_code == 200, inc.text
            assert inc.json()["inclusion_valid"] is True
            assert inc.json()["sth_signature_valid"] is True

            if sth_data["tree_size"] >= 2:
                cons = await client.get(
                    f"/api/v1/tlog/consistency?first=1&second={sth_data['tree_size']}"
                )
                assert cons.status_code == 200, cons.text
                assert cons.json()["consistency_valid"] is True

            ver = await client.get("/api/v1/tlog/verify")
            assert ver.status_code == 200, ver.text
            assert ver.json()["ok"] is True
            assert ver.json()["signature_valid"] is True
