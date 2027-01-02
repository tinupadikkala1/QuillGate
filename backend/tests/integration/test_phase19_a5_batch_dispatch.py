"""Integration test for A5 bulk encrypted-document Merkle batch dispatch."""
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
async def test_a5_bulk_batch_dispatch_and_verify(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    prof_id = 3 if req_oqs else 1
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="c" * 64,
        sqlite_path=tmp_path / "a5b.sqlite3",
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
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b = r_b.json()["user"]["institution"]["id"]

            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": [k["id"] for k in keys_a if k["purpose"] == "sig" and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200
            keys_b = (await client.get("/api/v1/keys/mine", headers=hb)).json()
            assert (await client.post("/api/v1/keys/unlock", headers=hb, json={"key_ids": [k["id"] for k in keys_b if k["purpose"] in ("kem", "sig") and k["status"] == "active"], "passphrase": DEMO_KEY_PASS})).status_code == 200

            payloads: dict[str, bytes] = {}
            doc_ids: list[str] = []
            for i in range(3):
                pt = f"Batch Degree Certificate #{i+1}\n".encode() * 10
                up = await client.post(
                    "/api/v1/documents",
                    headers=ha,
                    files={"file": (f"deg{i+1}.txt", io.BytesIO(pt), "text/plain")},
                    data={"title": f"Degree {i+1}", "document_type": "circular"},
                )
                assert up.status_code == 201
                did = up.json()["id"]
                doc_ids.append(did)
                payloads[did] = pt

            disp = await client.post(
                "/api/v1/batches/dispatch",
                headers=ha,
                json={"document_ids": doc_ids, "recipient_institution_ids": [inst_b], "profile_id": prof_id},
            )
            assert disp.status_code == 201, disp.text
            dj = disp.json()
            assert dj["status"] == "COMPLETED"
            assert len(dj["dispatched_document_ids"]) == 3
            assert dj["header"]["leaf_count"] == 3

            # All 3 documents verify via embedded Merkle batch_proof (CHK-08) and decrypt cleanly
            for did in doc_ids:
                assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
                vr = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
                assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
                chk8 = {c["id"]: c for c in vr.json()["checks"]}["CHK-08"]
                assert chk8["status"] == "pass" and "batch" in chk8["detail"].lower()
                dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
                assert dl.status_code == 200 and dl.content == payloads[did]

            # AD-08 / SEC-A5-06: a batch cannot bypass t-of-n approval, and nothing in the mixed batch is sent
            r_adm = await client.post("/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"})
            hadm = {"Authorization": f"Bearer {r_adm.json()['access_token']}"}
            ap = await client.post(
                "/api/v1/approvals/policies",
                headers=hadm,
                json={
                    "institution_id": r_a.json()["user"]["institution"]["id"],
                    "document_type": "degree_certificate",
                    "threshold_t": 2,
                    "allowed_roles": ["Controller", "Dean", "Registrar"],
                },
            )
            assert ap.status_code == 201, ap.text
            mixed: list[str] = []
            for doc_type in ("circular", "degree_certificate"):
                up = await client.post(
                    "/api/v1/documents",
                    headers=ha,
                    files={"file": (f"{doc_type}.txt", io.BytesIO(b"mixed batch payload\n"), "text/plain")},
                    data={"title": doc_type, "document_type": doc_type},
                )
                assert up.status_code == 201, up.text
                mixed.append(up.json()["id"])
            blocked = await client.post(
                "/api/v1/batches/dispatch",
                headers=ha,
                json={"document_ids": mixed, "recipient_institution_ids": [inst_b], "profile_id": prof_id},
            )
            assert blocked.status_code == 422, blocked.text
            assert blocked.json()["error"]["code"] == "BATCH_FEATURE_CONFLICT"
            for did in mixed:
                row = await app.state.db.fetch_one("SELECT status FROM documents WHERE id = ?", (did,))
                assert row is not None and row["status"] == "UPLOADED"
            assert (await client.get("/api/v1/batches", headers=ha)).json()["total"] == 1

            # The document type without an approval policy can still be batched
            ok = await client.post(
                "/api/v1/batches/dispatch",
                headers=ha,
                json={"document_ids": mixed[:1], "recipient_institution_ids": [inst_b], "profile_id": prof_id},
            )
            assert ok.status_code == 201, ok.text
