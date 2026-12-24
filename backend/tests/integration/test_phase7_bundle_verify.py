"""Integration tests for Phase 7: E3 trust anchor, evidence bundle export, and public verifier."""
import copy
import io
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from pqdx_core.canonical import b64u_encode

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


@pytest.mark.asyncio
async def test_phase7_bundle_export_and_offline_verify(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="b" * 64,
        sqlite_path=tmp_path / "p7.sqlite3",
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

            r_a = await client.post(
                "/api/v1/auth/login",
                json={"email": "staff@college-a.test", "password": DEMO_PASS},
            )
            assert r_a.status_code == 200
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}

            r_b = await client.post(
                "/api/v1/auth/login",
                json={"email": "staff@hospital-b.test", "password": DEMO_PASS},
            )
            assert r_b.status_code == 200
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b_id = r_b.json()["user"]["institution"]["id"]

            # Unlock sender signing key before sending
            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            sig_ids = [k["id"] for k in keys_a if k["status"] == "active" and k["purpose"] == "sig"]
            ur = await client.post(
                "/api/v1/keys/unlock",
                headers=ha,
                json={"key_ids": sig_ids, "passphrase": DEMO_KEY_PASS},
            )
            assert ur.status_code == 200, ur.text

            # Upload, prepare, send document from A -> B
            file_bytes = b"QuillGate offline evidence bundle test.\n" * 10
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("circular.txt", io.BytesIO(file_bytes), "text/plain")},
                data={"title": "Official Circular", "document_type": "circular"},
            )
            assert up.status_code == 201, up.text
            doc_id = up.json()["id"]

            prep = await client.post(
                f"/api/v1/documents/{doc_id}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b_id], "profile_id": 1},
            )
            assert prep.status_code == 200, prep.text

            sent = await client.post(f"/api/v1/documents/{doc_id}/send", headers=ha)
            assert sent.status_code == 200, sent.text

            # Seal audit epoch so OFF-12 includes a valid A9 proof
            seal = await client.post("/api/v1/audit/epochs/seal", headers=ph)
            assert seal.status_code == 201, seal.text

            # Export evidence bundle (recipient B can access)
            b_res = await client.get(f"/api/v1/documents/{doc_id}/bundle", headers=hb)
            assert b_res.status_code == 200, b_res.text
            bundle = b_res.json()
            assert bundle["format"] == "pqdx-bundle/1"
            assert len(bundle["audit_proofs"]) >= 1

            # Fetch public trust anchor
            ta_res = await client.get("/api/v1/public/trust-anchor")
            assert ta_res.status_code == 200, ta_res.text
            anchor = ta_res.json()

            # Verify bundle publicly with matching original file bytes
            v_res = await client.post(
                "/api/v1/public/verify-bundle",
                json={
                    "bundle": bundle,
                    "trust_anchor": anchor,
                    "file_b64u": b64u_encode(file_bytes),
                },
            )
            assert v_res.status_code == 200, v_res.text
            v_data = v_res.json()
            assert v_data["verdict"] == "VERIFIED", v_data
            by_id = {c["id"]: c for c in v_data["checks"]}
            assert by_id["OFF-01"]["status"] == "pass"
            assert by_id["OFF-05"]["status"] == "pass"
            assert by_id["OFF-09"]["status"] == "pass"
            assert by_id["OFF-12"]["status"] == "pass"

            # Tamper with manifest and confirm NOT_VERIFIED
            bad = copy.deepcopy(bundle)
            bad["document"]["manifest"]["doc_id"] = "tampered-doc-id"
            bad_res = await client.post(
                "/api/v1/public/verify-bundle",
                json={"bundle": bad, "trust_anchor": anchor},
            )
            assert bad_res.status_code == 200, bad_res.text
            assert bad_res.json()["verdict"] == "NOT_VERIFIED"
