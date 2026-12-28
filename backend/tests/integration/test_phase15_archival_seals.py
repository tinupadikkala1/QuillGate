"""Integration test for A2 SLH-DSA-SHA2-128s archival seal creation, renewal, chain verification, and tamper detection."""
import io
import json
import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    candidates = [Path.home() / "_oqs" / "lib" / "liboqs.so", Path("/usr/local/lib/liboqs.so"), Path("/usr/lib/liboqs.so")]
    env_dir = os.environ.get("OQS_INSTALL_PATH")
    if env_dir:
        candidates.insert(0, Path(env_dir) / "lib" / "liboqs.so")
    return any(p.exists() for p in candidates)


pytestmark = pytest.mark.skipif(not _liboqs_present(), reason="liboqs shared library not accessible in this environment")


@pytest.mark.asyncio
async def test_a2_slh_dsa_archival_seal_chain_and_tamper(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="a" * 64,
        sqlite_path=tmp_path / "a2.sqlite3",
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
    await bootstrap(cfg, require_liboqs=True)
    await seed(cfg, require_liboqs=True)
    app = create_app(cfg, require_liboqs=True)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b = r_b.json()["user"]["institution"]["id"]

            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            sig_a = [k["id"] for k in keys_a if k["status"] == "active" and k["purpose"] == "sig"]
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": sig_a, "passphrase": DEMO_KEY_PASS})).status_code == 200

            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("archive.txt", io.BytesIO(b"long-term record"), "text/plain")},
                data={"title": "Permanent Archive", "document_type": "medical_report"},
            )
            assert up.status_code == 201
            doc_id = up.json()["id"]
            assert (
                await client.post(
                    f"/api/v1/documents/{doc_id}/prepare",
                    headers=ha,
                    json={"recipient_institution_ids": [inst_b], "profile_id": 3, "shelf_life_years": 30},
                )
            ).status_code == 200
            assert (await client.post(f"/api/v1/documents/{doc_id}/send", headers=ha)).status_code == 200

            # Seal #1 (SLH-DSA-SHA2-128s) + evidence record (ML-DSA-65)
            s1 = await client.post(f"/api/v1/documents/{doc_id}/seals", headers=ha)
            assert s1.status_code == 201, s1.text
            assert s1.json()["seq"] == 1
            assert s1.json()["algorithm"] == "SLH-DSA-SHA2-128s"

            # Seal #2 renewal chained to seal #1
            s2 = await client.post(f"/api/v1/documents/{doc_id}/seals", headers=hb)
            assert s2.status_code == 201, s2.text
            assert s2.json()["seq"] == 2

            # Verify full chain
            vr = await client.get(f"/api/v1/documents/{doc_id}/seals/verify", headers=hb)
            assert vr.status_code == 200, vr.text
            assert vr.json()["status"] in ("valid", "renewal_due"), vr.json()
            assert vr.json()["seal_count"] == 2
            assert all(c["status"] == "pass" for c in vr.json()["checks"])

            # Automated renewal via maintenance worker when seal #2 is older than renewal window
            db = app.state.db
            await db.execute(
                "UPDATE archival_seals SET sealed_at = '2020-01-01T00:00:00.000000Z' WHERE document_id = ? AND seq = 2",
                (doc_id,),
            )
            r_adm = await client.post("/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"})
            hadm = {"Authorization": f"Bearer {r_adm.json()['access_token']}"}
            mw = await client.post("/api/v1/admin/maintenance/run", headers=hadm)
            assert mw.status_code == 200, mw.text
            assert mw.json()["seals_renewed"] == 1
            vr3 = await client.get(f"/api/v1/documents/{doc_id}/seals/verify", headers=hb)
            assert vr3.status_code == 200 and vr3.json()["seal_count"] == 3 and vr3.json()["status"] in ("valid", "renewal_due")

            # Tamper with seal #1 body in SQLite -> chain_broken
            row = await db.fetch_one("SELECT id, seal_json FROM archival_seals WHERE document_id = ? AND seq = 1", (doc_id,))
            assert row is not None
            wrap = json.loads(row["seal_json"])
            wrap["seal"]["timestamp"] = "2020-01-01T00:00:00.000000Z"
            await db.execute("UPDATE archival_seals SET seal_json = ? WHERE id = ?", (json.dumps(wrap), row["id"]))

            vr_bad = await client.get(f"/api/v1/documents/{doc_id}/seals/verify", headers=hb)
            assert vr_bad.status_code == 200
            assert vr_bad.json()["status"] == "chain_broken"
