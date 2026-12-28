"""Integration test for Phase 12: A7 split-view gossip auth guards, strict hex check, fork detection, and restore."""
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
async def test_phase12_tlog_gossip_fork_detection(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="g" * 64,
        sqlite_path=tmp_path / "p12.sqlite3",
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
            sth = (await client.get("/api/v1/tlog/sth")).json()
            assert sth["tree_size"] >= 1

            # Unauthenticated POST must be rejected
            unauth = await client.post(
                "/api/v1/tlog/head-exchange",
                json={"tree_size": sth["tree_size"], "root_hash_hex": sth["root_hash_hex"]},
            )
            assert unauth.status_code == 401

            # Sign in as staff A
            ra = await client.post(
                "/api/v1/auth/login",
                json={"email": "staff@college-a.test", "password": DEMO_PASS},
            )
            assert ra.status_code == 200
            ha = {"Authorization": f"Bearer {ra.json()['access_token']}"}

            # Cannot spoof another institution
            spoof = await client.post(
                "/api/v1/tlog/head-exchange",
                headers=ha,
                json={"institution_id": "00000000-0000-4000-8000-000000000001", "tree_size": sth["tree_size"], "root_hash_hex": sth["root_hash_hex"]},
            )
            assert spoof.status_code == 403

            # Reject uppercase/malformed hex
            bad_hex = await client.post(
                "/api/v1/tlog/head-exchange",
                headers=ha,
                json={"tree_size": sth["tree_size"], "root_hash_hex": "FF" * 32},
            )
            assert bad_hex.status_code == 422

            # Matching root -> CONSISTENT
            ok_g = await client.post(
                "/api/v1/tlog/head-exchange",
                headers=ha,
                json={"tree_size": sth["tree_size"], "root_hash_hex": sth["root_hash_hex"]},
            )
            assert ok_g.status_code == 201, ok_g.text
            assert ok_g.json()["fork_detected"] is False
            assert ok_g.json()["verdict"] == "CONSISTENT"

            # Different root at same tree_size -> FORK_DETECTED
            bad_g = await client.post(
                "/api/v1/tlog/head-exchange",
                headers=ha,
                json={"tree_size": sth["tree_size"], "root_hash_hex": "ff" * 32},
            )
            assert bad_g.status_code == 201, bad_g.text
            assert bad_g.json()["fork_detected"] is True
            assert bad_g.json()["verdict"] == "FORK_DETECTED"

            # Restore simulation requires key.admin (401 unauth, 403 staff)
            assert (await client.post("/api/v1/tlog/simulations/missing/restore")).status_code == 401
            assert (await client.post("/api/v1/tlog/simulations/missing/restore", headers=ha)).status_code == 403

            listed = await client.get("/api/v1/tlog/head-exchange")
            assert listed.status_code == 200 and listed.json()["total"] >= 1
