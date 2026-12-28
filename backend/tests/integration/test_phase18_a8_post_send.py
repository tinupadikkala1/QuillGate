"""Integration tests for A8 sender-copy DEK wrap and adding recipients post-send."""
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


@pytest.mark.asyncio
async def test_a8_post_send_recipient_classical_and_tamper(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    prof_id = 3 if req_oqs else 1
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="b" * 64,
        sqlite_path=tmp_path / "a8.sqlite3",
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
            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            inst_b = r_b.json()["user"]["institution"]["id"]
            r_c = await client.post("/api/v1/auth/login", json={"email": "staff@university-c.test", "password": DEMO_PASS})
            hc = {"Authorization": f"Bearer {r_c.json()['access_token']}"}
            inst_c = r_c.json()["user"]["institution"]["id"]

            # Unlock A (kem+sig so sender-copy can be unwrapped) and C (kem)
            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": [k["id"] for k in keys_a if k["purpose"] in ("kem", "sig") and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200
            keys_c = (await client.get("/api/v1/keys/mine", headers=hc)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=hc, json={"key_ids": [k["id"] for k in keys_c if k["purpose"] in ("kem", "sig") and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200

            payload = b"Broadcast payload shared later with University C!\n" * 6
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("bcast.txt", io.BytesIO(payload), "text/plain")},
                data={"title": "Broadcast Doc", "document_type": "circular"},
            )
            did = up.json()["id"]
            assert (await client.post(f"/api/v1/documents/{did}/prepare", headers=ha, json={"recipient_institution_ids": [inst_b], "profile_id": prof_id, "shelf_life_years": 2})).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200

            # Confirm sender-copy wrap was stored
            sc = await app.state.db.fetch_one(
                "SELECT id FROM key_wraps WHERE document_id = ? AND is_sender_copy = 1 AND is_current = 1",
                (did,),
            )
            assert sc is not None

            # Add University C post-send via sender-copy wrap + signed addendum
            add = await client.post(
                f"/api/v1/documents/{did}/recipients/add",
                headers=ha,
                json={"recipient_institution_ids": [inst_c], "note": "CC University C"},
            )
            assert add.status_code == 201, add.text
            assert add.json()["added"][0]["institution_id"] == inst_c

            # University C accepts, verifies (CHK-02 via addendum!), and decrypts plaintext
            assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hc)).status_code == 200
            vr = await client.post(f"/api/v1/documents/{did}/verify", headers=hc)
            assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
            chk2 = {c["id"]: c for c in vr.json()["checks"]}["CHK-02"]
            assert chk2["status"] == "pass" and "addendum" in chk2["detail"].lower()
            dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hc)
            assert dl.status_code == 200 and dl.content == payload

            # Tampering addendum signature breaks CHK-02
            await app.state.db.execute(
                "UPDATE recipient_addenda SET signatures_json = '[{\"component_index\":0,\"algorithm\":\"ECDSA-P256\",\"key_id\":\"bad\",\"signature_b64u\":\"AAAA\"}]' WHERE document_id = ?",
                (did,),
            )
            vr_bad = await client.post(f"/api/v1/documents/{did}/verify", headers=hc)
            assert vr_bad.status_code == 200 and vr_bad.json()["overall"] == "failed"
            assert {c["id"]: c for c in vr_bad.json()["checks"]}["CHK-02"]["status"] == "fail"
