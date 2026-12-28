"""Integration tests for A4 live envelope re-wrap migration and fixed inspector query."""
import io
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
    candidates = [
        Path.home() / "_oqs" / "lib" / "liboqs.so",
        Path("/usr/local/lib/liboqs.so"),
        Path("/usr/lib/liboqs.so"),
    ]
    env_dir = os.environ.get("OQS_INSTALL_PATH")
    if env_dir:
        candidates.insert(0, Path(env_dir) / "lib" / "liboqs.so")
    return any(p.exists() for p in candidates)


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        app_env="test",
        demo_mode=True,
        secret_key="m" * 64,
        sqlite_path=tmp_path / "mig.sqlite3",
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


@pytest.mark.asyncio
async def test_a4_inspector_and_fail_closed_fallback(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b = r_b.json()["user"]["institution"]["id"]

            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": [k["id"] for k in keys_a if k["purpose"] == "sig" and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200
            keys_b = (await client.get("/api/v1/keys/mine", headers=hb)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=hb, json={"key_ids": [k["id"] for k in keys_b if k["purpose"] in ("kem", "sig") and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200

            payload = b"A4 inspector check document payload\n" * 4
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("a4.txt", io.BytesIO(payload), "text/plain")},
                data={"title": "A4 Inspector Doc", "document_type": "circular"},
            )
            did = up.json()["id"]
            assert (await client.post(f"/api/v1/documents/{did}/prepare", headers=ha, json={"recipient_institution_ids": [inst_b], "profile_id": 1, "shelf_life_years": 2})).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200

            # Inspector now returns valid key_wraps using kem_algorithms_json (recipient + A8 sender copy)
            insp = await client.get(f"/api/v1/documents/{did}/inspector", headers=hb)
            assert insp.status_code == 200, insp.text
            recip_wraps = [w for w in insp.json()["key_wraps"] if not w.get("is_sender_copy")]
            assert len(recip_wraps) == 1
            assert recip_wraps[0]["generation"] == 1
            assert recip_wraps[0]["algorithms"] == ["X25519"]

            # Target profile 2 fails closed without liboqs
            unavail = await client.post("/api/v1/migrations/rewrap", headers=hb, json={"document_ids": [did], "target_profile_id": 2})
            assert unavail.status_code == 409 and unavail.json()["error"]["code"] == "PROFILE_NOT_AVAILABLE"

            # Same profile skips cleanly
            same = await client.post("/api/v1/migrations/rewrap", headers=hb, json={"document_ids": [did], "target_profile_id": 1})
            assert same.status_code == 201 and same.json()["items"][0]["error_code"] == "ALREADY_AT_TARGET_PROFILE"


@pytest.mark.asyncio
@pytest.mark.skipif(not _liboqs_present(), reason="liboqs shared library not accessible in this environment")
async def test_a4_live_rewrap_classical_to_hybrid_and_tamper(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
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
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": [k["id"] for k in keys_a if k["purpose"] == "sig" and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200
            keys_b = (await client.get("/api/v1/keys/mine", headers=hb)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=hb, json={"key_ids": [k["id"] for k in keys_b if k["purpose"] in ("kem", "sig") and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200

            payload = b"Migrating classical wrap to HYBRID PQ envelope!\n" * 16
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("legacy.txt", io.BytesIO(payload), "text/plain")},
                data={"title": "Legacy Classical Doc", "document_type": "circular"},
            )
            did = up.json()["id"]
            assert (await client.post(f"/api/v1/documents/{did}/prepare", headers=ha, json={"recipient_institution_ids": [inst_b], "profile_id": 1, "shelf_life_years": 2})).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/verify", headers=hb)).json()["overall"] == "verified"

            # Re-wrap gen 1 (CLASSICAL X25519) -> gen 2 (HYBRID X25519 + ML-KEM-768)
            mig = await client.post("/api/v1/migrations/rewrap", headers=hb, json={"document_ids": [did], "target_profile_id": 3})
            assert mig.status_code == 201, mig.text
            mj = mig.json()
            assert mj["status"] == "COMPLETED" and mj["migrated_count"] == 1
            assert mj["items"][0]["generation"] == 2
            assert mj["items"][0]["witness_algorithms"] == ["ECDSA-P256", "ML-DSA-65"]

            # Inspector displays both recipient generations + witness signatures (plus A8 sender copy)
            insp = (await client.get(f"/api/v1/documents/{did}/inspector", headers=hb)).json()
            recip_wraps = [w for w in insp["key_wraps"] if not w.get("is_sender_copy")]
            assert len(recip_wraps) == 2
            assert recip_wraps[0]["generation"] == 1 and recip_wraps[0]["is_current"] is False
            assert recip_wraps[1]["generation"] == 2 and recip_wraps[1]["is_current"] is True
            assert recip_wraps[1]["algorithms"] == ["X25519", "ML-KEM-768"]
            assert any(s["kind"] == "witness" and s["algorithm"] == "ML-DSA-65" for s in insp["signatures"])

            # Verify & decrypt still succeed with gen 2 wrap and verified witness chain
            vr2 = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
            assert vr2.status_code == 200 and vr2.json()["overall"] == "verified", vr2.text
            dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
            assert dl.status_code == 200 and dl.content == payload

            # Now migrate gen 2 -> gen 3 with mode='reencrypt' (fresh DEK + private chunk copy)
            mig_re = await client.post(
                "/api/v1/migrations/run",
                headers=hb,
                json={"document_ids": [did], "target_profile_id": 7, "mode": "reencrypt"},
            )
            assert mig_re.status_code == 201, mig_re.text
            mr = mig_re.json()
            assert mr["mode"] == "reencrypt" and mr["status"] == "COMPLETED"
            assert mr["items"][0]["generation"] == 3 and mr["items"][0]["private_copy"] is True
            assert mr["total_bytes"] > mj["total_bytes"]

            vr3 = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
            assert vr3.status_code == 200 and vr3.json()["overall"] == "verified", vr3.text
            dl3 = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
            assert dl3.status_code == 200 and dl3.content == payload

            # Migrations list persisted both rewrap and reencrypt
            m_list = (await client.get("/api/v1/migrations", headers=hb)).json()
            assert m_list["total"] == 2 and {m["mode"] for m in m_list["items"]} == {"rewrap", "reencrypt"}

            # Tampering with latest witness signature fails CHK-07 verification closed
            await app.state.db.execute(
                "UPDATE document_signatures SET signature_b64u = 'AAAA' WHERE document_id = ? AND kind = 'witness' AND migration_id = ?",
                (did, mr["id"]),
            )
            vr_bad = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
            assert vr_bad.status_code == 200 and vr_bad.json()["overall"] == "failed"
            chk7 = {c["id"]: c for c in vr_bad.json()["checks"]}["CHK-07"]
            assert chk7["status"] == "fail" and "witness" in chk7["detail"].lower()
