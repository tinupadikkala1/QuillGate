"""backend/tests/unit/test_phase2_foundation.py - UT-01..UT-04, UT-18, UT-19, UT-21."""
import hashlib
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.core.errors import ERROR_STATUS, ApiError
from app.core.permissions import ALL_PERMISSIONS, ROLE_PERMISSIONS, has_permission
from app.core.ratelimit import SlidingWindowLimiter
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_refresh_token,
    make_password_hasher,
    verify_password,
)
from app.db.migrator import run_migrations
from app.db.sqlite import SqliteDatabase
from app.main import create_app
from app.services.audit_service import AuditService


def test_permissions_matrix_ut01():
    assert "institution.review" in ROLE_PERMISSIONS["platform_admin"]
    assert "doc.upload" not in ROLE_PERMISSIONS["platform_admin"]
    assert "doc.upload" in ROLE_PERMISSIONS["staff"]
    assert "audit.seal" in ROLE_PERMISSIONS["platform_admin"]
    assert "risk.view" in ROLE_PERMISSIONS["auditor"]
    assert has_permission("inst_admin", "migration.run")
    assert not has_permission("staff", "migration.run")
    with pytest.raises(ValueError):
        has_permission("staff", "nonexistent.perm")
    for role, perms in ROLE_PERMISSIONS.items():
        assert perms.issubset(ALL_PERMISSIONS), f"{role} has unknown permission"


def test_security_helpers_ut02():
    ph = make_password_hasher(time_cost=1, memory_cost=8192, parallelism=1)
    h = ph.hash("Secure-Pass-123!")
    assert verify_password(ph, h, "Secure-Pass-123!")[0]
    assert not verify_password(ph, h, "Wrong-Pass-123!")[0]

    secret = "a" * 64
    tok, ttl = create_access_token(
        secret_key=secret,
        user_id="u1",
        institution_id="i1",
        role="staff",
        session_id="s1",
        ttl_minutes=15,
    )
    assert ttl == 900
    claims = decode_access_token(secret, tok)
    assert claims["sub"] == "u1" and claims["role"] == "staff"

    raw, digest = generate_refresh_token()
    assert hash_refresh_token(raw) == digest


def test_ratelimit_ut03():
    lim = SlidingWindowLimiter()
    for _ in range(3):
        assert lim.check("login", "1.2.3.4", 3).allowed
    res = lim.check("login", "1.2.3.4", 3)
    assert not res.allowed and res.retry_after >= 1
    assert lim.check("login", "5.6.7.8", 3).allowed


def test_errors_registry_ut04():
    assert ERROR_STATUS["KEY_LOCKED"] == 409
    assert ERROR_STATUS["RISK_POLICY_VIOLATION"] == 409
    assert ERROR_STATUS["DEMO_MODE_DISABLED"] == 404
    err = ApiError("KEY_LOCKED", "Unlock", {"key_ids": ["k1"]})
    assert err.status_code == 409


def test_schema_files_identical_ut19():
    root = Path(__file__).resolve().parents[3]
    b = (root / "backend/app/db/migrations/0001_init.sql").read_bytes()
    c = (root / "cloud/worker/schema/0001_init.sql").read_bytes()
    assert hashlib.sha256(b).hexdigest() == hashlib.sha256(c).hexdigest()


@pytest.mark.asyncio
async def test_sqlite_migrations_and_audit_chain_ut18_ut21(tmp_path: Path):
    db = SqliteDatabase(tmp_path / "test.sqlite3")
    await db.connect()
    try:
        applied = await run_migrations(db)
        assert "0001_init" in applied
        assert await run_migrations(db) == []  # idempotent

        audit = AuditService(db)
        for i in range(15):
            await audit.append("platform.bootstrapped", payload={"n": i})
        ok = await audit.verify_chain()
        assert ok == {"ok": True, "checked": 15, "first_bad_seq": None, "reason": None}

        # Tamper row 7 and ensure detection names seq 7
        await db.execute("UPDATE audit_log SET payload_json = ? WHERE seq = 7", ('{"n":999}',))
        bad = await audit.verify_chain()
        assert bad["ok"] is False and bad["first_bad_seq"] == 7
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_fastapi_public_endpoints(tmp_path: Path):
    cfg = Settings(
        app_env="test",
        secret_key="x" * 64,
        sqlite_path=tmp_path / "api.sqlite3",
        local_storage_dir=tmp_path / "pkg",
        draft_storage_dir=tmp_path / "draft",
        bundle_storage_dir=tmp_path / "bundle",
        keystore_dir=tmp_path / "ks",
    )
    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.get("/api/v1/public/health")
            assert r.status_code == 200 and r.json()["status"] == "ok"
            assert r.headers["X-Content-Type-Options"] == "nosniff"
            assert "X-Request-Id" in r.headers

            rc = await client.get("/api/v1/public/config")
            assert rc.status_code == 200 and rc.json()["demo_mode"] is True

            rp = await client.get("/api/v1/policy/profiles")
            assert rp.status_code == 200 and len(rp.json()) == 7

            rr = await client.post(
                "/api/v1/risk/assess",
                json={"document_type": "medical_report", "shelf_life_years": 30},
            )
            assert rr.status_code == 200 and rr.json()["mosca"]["tier"] == 2
