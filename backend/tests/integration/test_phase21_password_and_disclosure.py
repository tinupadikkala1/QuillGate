"""Forced first password change (C2) and offline verification of exported disclosures (A6)."""
import copy
import sys
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from pqdx_core.bundle import verify_disclosure_bundle
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed

CSRF = {"X-Requested-With": "pqdx"}


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        app_env="test",
        secret_key="p" * 64,
        sqlite_path=tmp_path / "p21.sqlite3",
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


async def _login(client: AsyncClient, email: str, password: str) -> dict[str, Any]:
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


def _hdr(tok: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok['access_token']}"}


@pytest.mark.asyncio
async def test_first_password_change_is_enforced_until_done(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        # https: the refresh cookie may be marked Secure
        async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
            admin = await _login(client, "admin@college-a.test", DEMO_PASS)
            assert admin["pwd_change_required"] is False  # demo users are exempt
            made = await client.post(
                "/api/v1/users",
                headers=_hdr(admin),
                json={"email": "new@college-a.test", "display_name": "New Staff", "password": "Initial-Pass-2026", "role": "staff"},
            )
            assert made.status_code == 201, made.text

            # Neither a refresh nor a second sign-in clears the requirement
            first = await _login(client, "new@college-a.test", "Initial-Pass-2026")
            refreshed = await client.post("/api/v1/auth/refresh", headers=CSRF)
            assert refreshed.status_code == 200, refreshed.text
            second = await _login(client, "new@college-a.test", "Initial-Pass-2026")
            assert [t["pwd_change_required"] for t in (first, refreshed.json(), second)] == [True, True, True]

            h = _hdr(second)
            blocked = await client.get("/api/v1/keys/mine", headers=h)
            assert blocked.status_code == 403
            assert blocked.json()["error"]["details"]["reason"] == "password_change_required"
            assert (await client.get("/api/v1/auth/me", headers=h)).status_code == 200

            done = await client.post(
                "/api/v1/auth/change-password",
                headers=h,
                json={"current_password": "Initial-Pass-2026", "new_password": "My-Own-Pass-2026"},
            )
            assert done.status_code == 204, done.text
            assert (await client.get("/api/v1/keys/mine", headers=h)).status_code == 200
            after = await client.post("/api/v1/auth/refresh", headers=CSRF)
            assert after.status_code == 200 and after.json()["pwd_change_required"] is False
            again = await _login(client, "new@college-a.test", "My-Own-Pass-2026")
            assert again["pwd_change_required"] is False


@pytest.mark.asyncio
async def test_exported_disclosure_verifies_offline(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            h = _hdr(await _login(client, "staff@college-a.test", DEMO_PASS))
            keys = (await client.get("/api/v1/keys/mine", headers=h)).json()
            sig_ids = [k["id"] for k in keys if k["status"] == "active" and k["purpose"] == "sig"]
            un = await client.post("/api/v1/keys/unlock", headers=h, json={"key_ids": sig_ids, "passphrase": DEMO_KEY_PASS})
            assert un.status_code == 200, un.text

            async def build() -> dict[str, Any]:
                r = await client.post(
                    "/api/v1/disclosures/build",
                    headers=h,
                    json={
                        "schema_id": "degree.v1",
                        "document_type": "degree_certificate",
                        "fields": [{"name": "student_name", "value": "Asha Rao"}, {"name": "gpa", "value": 9}],
                        "reveal_names": ["student_name"],
                        "pad_to": 4,
                    },
                )
                assert r.status_code == 201, r.text
                b: dict[str, Any] = r.json()["bundle"]
                return b

            bundle = await build()
            anchor = (await client.get("/api/v1/public/trust-anchor")).json()

            def failed(b: dict[str, Any]) -> tuple[str, set[str]]:
                verdict, checks, _ = verify_disclosure_bundle(app.state.registry, b, anchor)
                return verdict, {c.id for c in checks if c.status == "fail"}

            assert failed(bundle) == ("VERIFIED", set())
            assert "Asha Rao" in str(bundle) and "gpa" not in str(bundle)  # hidden fields stay hidden

            changed = copy.deepcopy(bundle)
            changed["revealed"][0]["value"] = "Eve Mallory"
            assert failed(changed) == ("NOT_VERIFIED", {"D-04"})

            # Claiming another institution issued the record
            relabelled = copy.deepcopy(bundle)
            relabelled["header"]["issuer_institution_id"] = "00000000-0000-4000-8000-000000000001"
            assert failed(relabelled) == ("NOT_VERIFIED", {"D-02", "D-03"})

            # A key revoked before the record was created is not trusted
            kid = bundle["header_signatures"][0]["key_id"]
            await app.state.db.execute(
                "INSERT INTO revocations (id, entity_type, entity_id, reason, effective_at, revoked_at, revoked_by_user_id) "
                "SELECT 'rev-1', 'key', ?, 'key_compromise', '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:00.000Z', id FROM users LIMIT 1",
                (kid,),
            )
            assert failed(await build()) == ("NOT_VERIFIED", {"D-02"})
