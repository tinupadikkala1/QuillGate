"""Integration test for Phase 14: real asymmetric signatures and auth checks on A3 policies, receipts, and A8 addenda."""
import io
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


@pytest.mark.asyncio
async def test_phase14_approval_policies_and_receipts(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="r" * 64,
        sqlite_path=tmp_path / "p14.sqlite3",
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

            # 1. Approval policy signed with real platform admin_sig key
            ap = await client.post(
                "/api/v1/approvals/policies",
                headers=ph,
                json={
                    "document_type": "degree_certificate",
                    "threshold_t": 2,
                    "allowed_roles": ["dean", "registrar", "controller"],
                },
            )
            assert ap.status_code == 201, ap.text
            assert ap.json()["signature_valid"] is True
            assert ap.json()["signature_algorithm"] == "ECDSA-P256"

            pol_list = await client.get("/api/v1/approvals/policies", headers=ph)
            assert pol_list.status_code == 200
            assert pol_list.json()["items"][0]["signature_valid"] is True

            # 2. Upload, prepare, send document A -> B
            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b_id = r_b.json()["user"]["institution"]["id"]

            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("cert.txt", io.BytesIO(b"circular content"), "text/plain")},
                data={"title": "Notice Circular", "document_type": "circular"},
            )
            assert up.status_code == 201
            doc_id = up.json()["id"]

            prep = await client.post(
                f"/api/v1/documents/{doc_id}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b_id], "profile_id": 1},
            )
            assert prep.status_code == 200, prep.text

            # Before send, recipient B cannot access document (404)
            assert (await client.post(f"/api/v1/documents/{doc_id}/receipts", headers=hb, json={"verdict": "verified"})).status_code == 404

            # Addendum before A unlocks key -> 409 KEY_LOCKED
            add_locked = await client.post(
                f"/api/v1/documents/{doc_id}/addenda",
                headers=ha,
                json={"action": "add", "note": "Notify archive office"},
            )
            assert add_locked.status_code == 409

            # Unlock A's sig key and send document
            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            sig_a_ids = [k["id"] for k in keys_a if k["status"] == "active" and k["purpose"] == "sig"]
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": sig_a_ids, "passphrase": DEMO_KEY_PASS})).status_code == 200
            sent = await client.post(f"/api/v1/documents/{doc_id}/send", headers=ha)
            assert sent.status_code == 200, sent.text

            # 3. A receipt must match what the recipient actually did: nothing can be signed on delivery or accept alone
            async def sign_receipt(verdict: str):
                return await client.post(f"/api/v1/documents/{doc_id}/receipts", headers=hb, json={"verdict": verdict})

            for verdict in ("verified", "failed", "rejected"):
                early = await sign_receipt(verdict)
                assert early.status_code == 409 and early.json()["error"]["code"] == "INVALID_STATE", early.text
            assert (await client.post(f"/api/v1/documents/{doc_id}/accept", headers=hb)).status_code == 200
            accepted_only = await sign_receipt("verified")
            assert accepted_only.status_code == 409 and accepted_only.json()["error"]["code"] == "INVALID_STATE"

            # Unlock only B's KEM key and verify the document
            kem_b_ids = [
                k["id"]
                for k in (await client.get("/api/v1/keys/mine", headers=hb)).json()
                if k["status"] == "active" and k["purpose"] == "kem"
            ]
            assert (await client.post("/api/v1/keys/unlock", headers=hb, json={"key_ids": kem_b_ids, "passphrase": DEMO_KEY_PASS})).status_code == 200
            ver = await client.post(f"/api/v1/documents/{doc_id}/verify", headers=hb)
            assert ver.status_code == 200 and ver.json()["overall"] == "verified", ver.text

            # The verdict must agree with the verification outcome
            for verdict in ("failed", "rejected"):
                wrong = await sign_receipt(verdict)
                assert wrong.status_code == 409 and wrong.json()["error"]["code"] == "INVALID_STATE"
            assert (await client.get(f"/api/v1/documents/{doc_id}/receipts", headers=hb)).json()["total"] == 0

            # Receipt before B unlocks the signing key -> 409 KEY_LOCKED
            rec_locked = await client.post(
                f"/api/v1/documents/{doc_id}/receipts",
                headers=hb,
                json={"verdict": "verified"},
            )
            assert rec_locked.status_code == 409
            assert rec_locked.json()["error"]["code"] == "KEY_LOCKED"

            # Unlock B's sig key and sign real receipt
            keys_b = (await client.get("/api/v1/keys/mine", headers=hb)).json()
            sig_b_ids = [k["id"] for k in keys_b if k["status"] == "active" and k["purpose"] == "sig"]
            assert (await client.post("/api/v1/keys/unlock", headers=hb, json={"key_ids": sig_b_ids, "passphrase": DEMO_KEY_PASS})).status_code == 200

            rec = await client.post(f"/api/v1/documents/{doc_id}/receipts", headers=hb, json={"verdict": "verified"})
            assert rec.status_code == 201, rec.text
            assert rec.json()["signature_valid"] is True
            assert rec.json()["signature_algorithm"] == "ECDSA-P256"

            listed = await client.get(f"/api/v1/documents/{doc_id}/receipts", headers=hb)
            assert listed.status_code == 200 and listed.json()["items"][0]["signature_valid"] is True

            # 4. Signed addendum as A -> verified by B
            add_ok = await client.post(
                f"/api/v1/documents/{doc_id}/addenda",
                headers=ha,
                json={"action": "add", "note": "Notify archive office"},
            )
            assert add_ok.status_code == 201, add_ok.text
            assert add_ok.json()["signature_valid"] is True

            add_list = await client.get(f"/api/v1/documents/{doc_id}/addenda", headers=hb)
            assert add_list.status_code == 200 and add_list.json()["items"][0]["signature_valid"] is True
