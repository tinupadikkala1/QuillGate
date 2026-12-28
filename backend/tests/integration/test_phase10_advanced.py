"""Integration tests for Phase 10: A2-A8, E4 chunk explorer, and E5 cloud status."""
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

            # Locked key fails closed for signed A5 batch build
            locked_r = await client.post(
                "/api/v1/batches/build",
                headers=ha,
                json={"items": [{"title": "Locked", "ref": "L1"}], "profile_id": 1},
            )
            assert locked_r.status_code == 423 or locked_r.json()["error"]["code"] == "KEY_LOCKED"

            # Unlock College A signing keys
            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            sig_a = [k["id"] for k in keys_a if k["status"] == "active" and k["purpose"] == "sig"]
            assert (
                await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": sig_a, "passphrase": DEMO_KEY_PASS})
            ).status_code == 200

            # A5: Persisted & signed Merkle batch builder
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
            bj = b_res.json()
            assert bj["header"]["leaf_count"] == 3
            assert len(bj["proofs"]) == 3
            assert bj["signature_valid"] is True and bj["status"] == "COMPLETED"
            bid = bj["header"]["batch_id"]

            b_list = (await client.get("/api/v1/batches", headers=ha)).json()
            assert b_list["total"] == 1 and b_list["items"][0]["id"] == bid and b_list["items"][0]["signature_valid"] is True
            b_one = await client.get(f"/api/v1/batches/{bid}", headers=ha)
            assert b_one.status_code == 200 and b_one.json()["signature_valid"] is True

            # A6: Persisted & signed selective disclosure builder with pad_to + verify endpoint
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
                    "pad_to": 8,
                },
            )
            assert d_res.status_code == 201, d_res.text
            dj = d_res.json()
            assert dj["proofs_verified"] is True and dj["signature_valid"] is True
            assert dj["header"]["field_count"] == 8
            assert dj["hidden_count"] == 6
            assert dj["dummy_padding_count"] == 5
            assert dj["bundle"]["format"] == "pqdx-disclosure/1"

            d_list = (await client.get("/api/v1/disclosures", headers=ha)).json()
            assert d_list["total"] == 1 and d_list["items"][0]["signature_valid"] is True

            v_ok = await client.post(
                "/api/v1/disclosures/verify",
                json={
                    "header": dj["header"],
                    "revealed": dj["revealed"],
                    "profile_id": dj["profile_id"],
                    "signature_b64u": dj["signature_b64u"],
                    "signing_key_id": dj["signing_key_id"],
                },
            )
            assert v_ok.status_code == 200 and v_ok.json()["verdict"] == "VERIFIED"

            tampered_revealed = [dict(x) for x in dj["revealed"]]
            tampered_revealed[0]["value"] = "Eve Mallory"
            v_bad = await client.post(
                "/api/v1/disclosures/verify",
                json={
                    "header": dj["header"],
                    "revealed": tampered_revealed,
                    "profile_id": dj["profile_id"],
                    "signature_b64u": dj["signature_b64u"],
                    "signing_key_id": dj["signing_key_id"],
                },
            )
            assert v_bad.status_code == 200 and v_bad.json()["verdict"] == "NOT_VERIFIED"

            # E5: Cloud worker status
            c_res = await client.get("/api/v1/cloud/status")
            assert c_res.status_code == 200
            assert c_res.json()["mode"] == "local-only"

            # A3 / A4 / A7 lists
            assert (await client.get("/api/v1/approvals/policies", headers=ha)).status_code == 200
            assert (await client.get("/api/v1/migrations", headers=ha)).status_code == 200
            assert (await client.get("/api/v1/tlog/simulations")).status_code == 200
