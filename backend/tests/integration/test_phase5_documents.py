"""backend/tests/integration/test_phase5_documents.py - full document exchange cycle (C4-C8, E4, A8)."""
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
async def test_full_document_exchange_verify_and_revoke(tmp_path: Path):
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="q" * 64,
        sqlite_path=tmp_path / "docs.sqlite3",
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
        risk_enforcement="enforce",
    )
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)

    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Login sender (college-a) and recipient (hospital-b)
            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            assert r_a.status_code == 200
            hdr_a = {"Authorization": f"Bearer {r_a.json()['access_token']}"}

            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            assert r_b.status_code == 200
            hdr_b = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b_id = r_b.json()["user"]["institution"]["id"]

            # 1. Bad magic bytes rejected (C4)
            r_bad = await client.post(
                "/api/v1/documents",
                headers=hdr_a,
                files={"file": ("fake.pdf", io.BytesIO(b"not a pdf"), "application/pdf")},
                data={"title": "Fake PDF", "document_type": "circular"},
            )
            assert r_bad.status_code == 415

            # 2. Valid upload (C4)
            sample = b"QuillGate test circular content.\n" * 20
            r_up = await client.post(
                "/api/v1/documents",
                headers=hdr_a,
                files={"file": ("circular.txt", io.BytesIO(sample), "text/plain")},
                data={"title": "Exam Circular 2026", "document_type": "circular"},
            )
            assert r_up.status_code == 201
            doc_id = r_up.json()["id"]

            # 3. Mosca enforcement: 30-yr medical report blocks CLASSICAL (A10)
            r_med = await client.post(
                "/api/v1/documents",
                headers=hdr_a,
                files={"file": ("med.txt", io.BytesIO(b"medical record"), "text/plain")},
                data={"title": "Patient Summary", "document_type": "medical_report"},
            )
            assert r_med.status_code == 201
            r_block = await client.post(
                f"/api/v1/documents/{r_med.json()['id']}/prepare",
                headers=hdr_a,
                json={"recipient_institution_ids": [inst_b_id], "profile_id": 1, "shelf_life_years": 30},
            )
            assert r_block.status_code == 409
            assert r_block.json()["error"]["code"] in ("RISK_POLICY_VIOLATION", "RISK_NO_COMPLIANT_PROFILE")

            # 4. Prepare circular under CLASSICAL (tier 0)
            r_prep = await client.post(
                f"/api/v1/documents/{doc_id}/prepare",
                headers=hdr_a,
                json={"recipient_institution_ids": [inst_b_id], "profile_id": 1},
            )
            assert r_prep.status_code == 200
            assert r_prep.json()["document"]["status"] == "READY"

            # 5. Send before unlock -> 409 KEY_LOCKED
            r_locked = await client.post(f"/api/v1/documents/{doc_id}/send", headers=hdr_a)
            assert r_locked.status_code == 409 and r_locked.json()["error"]["code"] == "KEY_LOCKED"
            sender_key_ids = r_locked.json()["error"]["details"]["key_ids"]

            # Unlock sender keys & send
            r_un_a = await client.post(
                "/api/v1/keys/unlock",
                headers=hdr_a,
                json={"key_ids": sender_key_ids, "passphrase": DEMO_KEY_PASS},
            )
            assert r_un_a.status_code == 200

            r_send = await client.post(f"/api/v1/documents/{doc_id}/send", headers=hdr_a)
            assert r_send.status_code == 200
            assert r_send.json()["document_id"] == doc_id
            assert "sign" in r_send.json()["timings_ms"]

            # 6. Recipient sees in inbox, accepts
            r_in = await client.get("/api/v1/documents?box=inbox", headers=hdr_b)
            assert r_in.status_code == 200 and r_in.json()["total"] == 1
            assert r_in.json()["items"][0]["recipient_status"] == "DELIVERED"

            r_acc = await client.post(f"/api/v1/documents/{doc_id}/accept", headers=hdr_b)
            assert r_acc.status_code == 200

            # 7. Unlock recipient KEM key & verify
            r_b_keys = await client.get("/api/v1/keys/mine", headers=hdr_b)
            b_kem_ids = [k["id"] for k in r_b_keys.json() if k["purpose"] == "kem" and k["algorithm"] == "X25519"]
            assert b_kem_ids
            r_un_b = await client.post(
                "/api/v1/keys/unlock",
                headers=hdr_b,
                json={"key_ids": b_kem_ids, "passphrase": DEMO_KEY_PASS},
            )
            assert r_un_b.status_code == 200

            r_ver = await client.post(f"/api/v1/documents/{doc_id}/verify", headers=hdr_b)
            assert r_ver.status_code == 200
            ver_data = r_ver.json()
            assert ver_data["overall"] == "verified", ver_data["checks"]
            assert len(ver_data["checks"]) == 12
            assert ver_data["summary"].startswith("Verified.")

            # 8. Download plaintext matches original
            r_pt = await client.get(f"/api/v1/documents/{doc_id}/plaintext", headers=hdr_b)
            assert r_pt.status_code == 200 and r_pt.content == sample

            # 9. Timeline has events
            r_tl = await client.get(f"/api/v1/documents/{doc_id}/timeline", headers=hdr_b)
            assert r_tl.status_code == 200 and len(r_tl.json()) >= 4

            # 10. Revoke document -> plaintext blocked & verify reports CHK-03 fail
            r_rev = await client.post(
                f"/api/v1/documents/{doc_id}/revoke",
                headers=hdr_a,
                json={"reason": "sender_withdrawn", "confirm_text": "REVOKE"},
            )
            assert r_rev.status_code == 200 and r_rev.json()["status"] == "REVOKED"

            r_pt_rev = await client.get(f"/api/v1/documents/{doc_id}/plaintext", headers=hdr_b)
            assert r_pt_rev.status_code == 409 and r_pt_rev.json()["error"]["code"] == "DOCUMENT_REVOKED"

            r_ver_rev = await client.post(f"/api/v1/documents/{doc_id}/verify", headers=hdr_b)
            assert r_ver_rev.status_code == 200 and r_ver_rev.json()["overall"] == "failed"
            chk03 = next(c for c in r_ver_rev.json()["checks"] if c["id"] == "CHK-03")
            assert chk03["status"] == "fail"
