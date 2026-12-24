"""backend/tests/integration/test_phase6_audit_dashboard.py - C9, C10, C13, and A9 epoch seals."""
import copy
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap


@pytest.mark.asyncio
async def test_audit_epochs_proofs_dashboard_and_system_info(tmp_path: Path):
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="m" * 64,
        sqlite_path=tmp_path / "p6.sqlite3",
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
    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_admin = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"},
            )
            assert r_admin.status_code == 200
            hdr = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

            # 1. Dashboard summary & system info
            r_dash = await client.get("/api/v1/dashboard/summary", headers=hdr)
            assert r_dash.status_code == 200
            assert "sealed_epochs" in r_dash.json()["cards"]

            r_sys = await client.get("/api/v1/admin/system/info", headers=hdr)
            assert r_sys.status_code == 200
            assert r_sys.json()["db_backend"] == "sqlite"

            # 2. Audit log list & chain verify
            r_audit = await client.get("/api/v1/audit", headers=hdr)
            assert r_audit.status_code == 200 and r_audit.json()["total"] >= 1

            r_ver = await client.get("/api/v1/audit/verify", headers=hdr)
            assert r_ver.status_code == 200 and r_ver.json()["ok"] is True

            # 3. Export JSONL
            r_exp = await client.get("/api/v1/audit/export", headers=hdr)
            assert r_exp.status_code == 200 and "entry_hash_hex" in r_exp.text

            # 4. A9: Seal pending audit entries into an epoch
            r_seal = await client.post("/api/v1/audit/epochs/seal", headers=hdr)
            assert r_seal.status_code == 201
            sealed_ep = r_seal.json()["sealed"][0]
            assert sealed_ep["epoch_no"] == 1
            assert sealed_ep["signature_valid"] is True

            r_ev_ver = await client.get("/api/v1/audit/epochs/verify", headers=hdr)
            assert r_ev_ver.status_code == 200 and r_ev_ver.json()["ok"] is True

            # 5. Fetch offline inclusion proof for seq 1 and verify via public endpoint
            r_proof = await client.get("/api/v1/audit/epochs/proof?seq=1", headers=hdr)
            assert r_proof.status_code == 200
            proof_obj = r_proof.json()

            r_pub = await client.post("/api/v1/public/verify-audit-proof", json={"proof": proof_obj})
            assert r_pub.status_code == 200 and r_pub.json()["verdict"] == "VERIFIED"

            # 6. Tamper event payload -> AP-01 fails
            tampered = copy.deepcopy(proof_obj)
            tampered["event"]["event_type"] = "tampered.event"
            r_bad = await client.post("/api/v1/public/verify-audit-proof", json={"proof": tampered})
            assert r_bad.status_code == 200 and r_bad.json()["verdict"] == "NOT_VERIFIED"
            ap01 = next(c for c in r_bad.json()["checks"] if c["id"] == "AP-01")
            assert ap01["status"] == "fail"
