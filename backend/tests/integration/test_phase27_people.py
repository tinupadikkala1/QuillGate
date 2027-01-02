"""C2: an institution's administrator manages its own people, and nobody else's."""
import sys
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_PASS, seed


@pytest.mark.asyncio
async def test_managing_people(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        secret_key="u" * 64,
        sqlite_path=tmp_path / "p27.sqlite3",
        local_storage_dir=tmp_path / "pkg",
        draft_storage_dir=tmp_path / "draft",
        bundle_storage_dir=tmp_path / "bundle",
        keystore_dir=tmp_path / "ks",
        platform_key_passphrase="test-platform-key-passphrase",
        platform_admin_password="ChangeMe-Admin-2026!",
        argon2_time_cost=1,
        argon2_memory_kib=8192,
        rate_limit_login_per_min=100,
    )
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:

            async def call(who: dict[str, str], method: str, path: str, status: int, body: Any = None) -> Any:
                r = await client.request(method, f"/api/v1{path}", headers=who, json=body)
                assert r.status_code == status, (method, path, r.text)
                return r.json()

            async def login(email: str, pw: str) -> dict[str, str]:
                r = await call({}, "POST", "/auth/login", 200, {"email": email, "password": pw})
                return {"Authorization": f"Bearer {r['access_token']}"}

            admin = await login("admin@college-a.test", DEMO_PASS)
            other = await login("admin@hospital-b.test", DEMO_PASS)
            platform = await login("admin@pqdx.local", "ChangeMe-Admin-2026!")
            staff = await login("staff@college-a.test", DEMO_PASS)

            new = {"email": "new@college-a.test", "display_name": "New Person", "password": "First-Pass-2026", "role": "staff"}
            uid = (await call(admin, "POST", "/users", 201, new))["id"]
            me = f"/users/{uid}"
            listing = await call(admin, "GET", "/users?limit=100", 200)
            assert listing["officer_roles"] == ["Registrar", "Dean", "Controller"]
            assert uid in [u["id"] for u in listing["items"]]
            assert {u["institution"]["slug"] for u in listing["items"]} == {"college-a"}

            # Role changes keep the officer position consistent
            await call(admin, "PATCH", me, 422, {"role": "officer"})
            r = await call(admin, "PATCH", me, 200, {"role": "officer", "officer_role": "Dean", "display_name": "N. Person"})
            assert (r["role"], r["officer_role"], r["display_name"]) == ("officer", "Dean", "N. Person")
            r = await call(admin, "PATCH", me, 200, {"role": "staff"})
            assert (r["role"], r["officer_role"]) == ("staff", None)

            # Deactivating works at once, also for someone signed in, and can be undone
            session = await login("new@college-a.test", "First-Pass-2026")
            await call(admin, "PATCH", me, 200, {"is_active": False})
            await call(session, "GET", "/auth/me", 401)
            await call({}, "POST", "/auth/login", 401, {"email": "new@college-a.test", "password": "First-Pass-2026"})
            await call(admin, "PATCH", me, 200, {"is_active": True})
            await login("new@college-a.test", "First-Pass-2026")

            # Nobody reaches outside their own institution or above their role
            await call(other, "PATCH", me, 404, {"display_name": "Hacked"})
            await call(other, "POST", f"{me}/deactivate", 404)
            await call(staff, "PATCH", me, 403, {"role": "inst_admin"})
            await call(staff, "GET", "/users", 403)
            await call(admin, "PATCH", me, 422, {"role": "platform_admin"})
            boss = (await call(platform, "GET", "/auth/me", 200))["id"]
            await call(admin, "PATCH", f"/users/{boss}", 404, {"is_active": False})
            await call(platform, "PATCH", f"/users/{boss}", 409, {"is_active": False})
            await call(platform, "POST", f"/users/{boss}/deactivate", 409)
            own = (await call(admin, "GET", "/auth/me", 200))["id"]
            await call(admin, "PATCH", f"/users/{own}", 409, {"role": "staff"})
            await call(admin, "PATCH", f"/users/{own}", 409, {"is_active": False})

            # A newly registered institution can do nothing here until it is approved
            reg = {
                "name": "New Clinic",
                "institution_type": "hospital",
                "contact_email": "c@clinic.test",
                "admin_display_name": "Clinic Admin",
                "admin_email": "a@clinic.test",
                "admin_password": "Clinic-Pass-2026",
            }
            inst = (await call({}, "POST", "/auth/register-institution", 201, reg))["institution_id"]
            clinic = await login("a@clinic.test", "Clinic-Pass-2026")
            person = {**new, "email": "p@clinic.test"}
            await call(clinic, "POST", "/users", 403, person)
            await call(platform, "POST", f"/institutions/{inst}/approve", 200, {"note": "ok"})
            await call(clinic, "POST", "/users", 201, person)
