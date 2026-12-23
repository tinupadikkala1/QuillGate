"""backend/tests/integration/test_phase3_4.py - end-to-end tests for C1, C2, and C3."""
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap


@pytest.mark.asyncio
async def test_identity_institutions_keys_lifecycle(tmp_path: Path):
    cfg = Settings(
        app_env="test",
        secret_key="z" * 64,
        sqlite_path=tmp_path / "int.sqlite3",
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

    # Bootstrap twice to verify idempotency
    await bootstrap(cfg, require_liboqs=False)
    await bootstrap(cfg, require_liboqs=False)

    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Register institution
            r_reg = await client.post(
                "/api/v1/auth/register-institution",
                json={
                    "name": "College Alpha",
                    "institution_type": "college",
                    "contact_email": "info@alpha.test",
                    "admin_display_name": "Alpha Admin",
                    "admin_email": "admin@alpha.test",
                    "admin_password": "Alpha-Password-2026!",
                },
            )
            assert r_reg.status_code == 201
            inst_id = r_reg.json()["institution_id"]
            assert r_reg.json()["status"] == "pending"

            # 2. Pending admin can log in, but cannot generate keys yet
            r_login_pending = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@alpha.test", "password": "Alpha-Password-2026!"},
            )
            assert r_login_pending.status_code == 200
            alpha_tok = r_login_pending.json()["access_token"]
            alpha_hdr = {"Authorization": f"Bearer {alpha_tok}"}

            r_blocked = await client.post(
                "/api/v1/keys/generate",
                headers=alpha_hdr,
                json={
                    "purpose": "sig",
                    "algorithm": "ECDSA-P256",
                    "passphrase": "key-passphrase-1234",
                },
            )
            assert r_blocked.status_code == 403
            assert r_blocked.json()["error"]["code"] == "INSTITUTION_NOT_APPROVED"

            # 3. Platform admin approves institution
            r_admin = await client.post(
                "/api/v1/auth/login",
                json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"},
            )
            assert r_admin.status_code == 200
            admin_hdr = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

            r_app = await client.post(
                f"/api/v1/institutions/{inst_id}/approve",
                headers=admin_hdr,
                json={"note": "Verified college"},
            )
            assert r_app.status_code == 200 and r_app.json()["status"] == "approved"

            # 4. Generate keys (X25519 + ECDSA-P256)
            r_sig = await client.post(
                "/api/v1/keys/generate",
                headers=alpha_hdr,
                json={
                    "purpose": "sig",
                    "algorithm": "ECDSA-P256",
                    "passphrase": "key-passphrase-1234",
                },
            )
            assert r_sig.status_code == 201
            sig_key = r_sig.json()
            assert sig_key["directory_signature_valid"] is True
            assert sig_key["tlog_leaf_index"] is not None

            r_kem = await client.post(
                "/api/v1/keys/generate",
                headers=alpha_hdr,
                json={
                    "purpose": "kem",
                    "algorithm": "X25519",
                    "passphrase": "key-passphrase-1234",
                },
            )
            assert r_kem.status_code == 201

            # 5. Coverage check shows CLASSICAL ready
            r_cov = await client.get("/api/v1/keys/coverage", headers=alpha_hdr)
            assert r_cov.status_code == 200
            classical_cov = next(c for c in r_cov.json() if c["profile"]["id"] == 1)
            assert classical_cov["ready"] is True

            # 6. Unlock, verify-entry, rotate, revoke
            r_unlock = await client.post(
                "/api/v1/keys/unlock",
                headers=alpha_hdr,
                json={"key_ids": [sig_key["id"]], "passphrase": "key-passphrase-1234"},
            )
            assert r_unlock.status_code == 200

            r_ver = await client.get(f"/api/v1/keys/{sig_key['id']}/verify-entry", headers=alpha_hdr)
            assert r_ver.status_code == 200
            assert r_ver.json()["directory_signature_valid"] is True
            assert r_ver.json()["not_revoked"] is True

            r_rot = await client.post(
                f"/api/v1/keys/{sig_key['id']}/rotate",
                headers=alpha_hdr,
                json={"passphrase": "key-passphrase-5678"},
            )
            assert r_rot.status_code == 201
            new_sig_id = r_rot.json()["id"]
            assert r_rot.json()["supersedes_key_id"] == sig_key["id"]

            r_rev = await client.post(
                f"/api/v1/keys/{new_sig_id}/revoke",
                headers=alpha_hdr,
                json={"reason": "cessation_of_operation"},
            )
            assert r_rev.status_code == 200 and r_rev.json()["status"] == "revoked"

            # 7. Public trust anchor & status list
            r_ta = await client.get("/api/v1/public/trust-anchor")
            assert r_ta.status_code == 200 and r_ta.json()["format"] == "pqdx-trust-anchor/1"

            r_sl = await client.get("/api/v1/public/key-status-list")
            assert r_sl.status_code == 200

            # 8. Create officer user & check last-admin deactivation guard
            r_off = await client.post(
                "/api/v1/users",
                headers=alpha_hdr,
                json={
                    "email": "registrar@alpha.test",
                    "display_name": "Alpha Registrar",
                    "password": "Officer-Password-2026!",
                    "role": "officer",
                    "officer_role": "Registrar",
                },
            )
            assert r_off.status_code == 201

            alpha_uid = r_login_pending.json()["user"]["id"]
            r_last = await client.post(f"/api/v1/users/{alpha_uid}/deactivate", headers=alpha_hdr)
            assert r_last.status_code == 409
