"""Integration test for Phase 14: A3 approval policy creation and recipient receipt signing."""
import io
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

            # Create approval policy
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
            assert ap.json()["threshold_t"] == 2
            assert ap.json()["version"] == 1

            # Upload doc as staff A and sign a recipient receipt as staff B
            r_a = await client.post(
                "/api/v1/auth/login",
                json={"email": "staff@college-a.test", "password": DEMO_PASS},
            )
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("cert.txt", io.BytesIO(b"degree content"), "text/plain")},
                data={"title": "Degree Cert", "document_type": "degree_certificate"},
            )
            assert up.status_code == 201
            doc_id = up.json()["id"]

            r_b = await client.post(
                "/api/v1/auth/login",
                json={"email": "staff@hospital-b.test", "password": DEMO_PASS},
            )
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            rec = await client.post(
                f"/api/v1/documents/{doc_id}/receipts",
                headers=hb,
                json={"verdict": "verified"},
            )
            assert rec.status_code == 201, rec.text
            assert rec.json()["verdict"] == "verified"

            listed = await client.get(f"/api/v1/documents/{doc_id}/receipts", headers=hb)
            assert listed.status_code == 200 and listed.json()["total"] == 1
