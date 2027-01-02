"""`make share`: the website and the API on one public address."""
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app


def _cfg(tmp_path: Path, **extra: object) -> Settings:
    return Settings(
        app_env="test",
        secret_key="s" * 64,
        sqlite_path=tmp_path / "p26.sqlite3",
        local_storage_dir=tmp_path / "pkg",
        draft_storage_dir=tmp_path / "draft",
        bundle_storage_dir=tmp_path / "bundle",
        keystore_dir=tmp_path / "ks",
        **extra,  # type: ignore[arg-type]
    )


@pytest.mark.asyncio
async def test_site_serves_only_its_own_files(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<title>QuillGate</title>")
    (dist / "assets" / "app-1a2b.js").write_text("1")
    (tmp_path / "secret_key").write_text("do-not-serve")
    (dist / "link").symlink_to(tmp_path / "secret_key")
    app = create_app(_cfg(tmp_path, frontend_dist_dir=dist), require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            for page in ("/", "/inbox", "/admin/cloud"):
                r = await c.get(page)
                assert r.status_code == 200 and "QuillGate" in r.text
                assert "default-src 'self'" in r.headers["content-security-policy"]
                assert r.headers["cache-control"] == "no-cache"
            r = await c.get("/assets/app-1a2b.js")
            assert r.text == "1" and "immutable" in r.headers["cache-control"]
            assert (await c.get("/assets/missing.js")).status_code == 404
            for sneaky in ("/%2e%2e/secret_key", "/..%2fsecret_key", "/assets/%2e%2e/%2e%2e/secret_key", "/link"):
                assert "do-not-serve" not in (await c.get(sneaky)).text
            # The API keeps its own answers and headers
            r = await c.get("/api/v1/public/health")
            assert r.json()["status"] == "ok" and r.headers["cache-control"] == "no-store"
            assert "default-src 'none'" in r.headers["content-security-policy"]
            assert (await c.get("/api/v1/nothing")).status_code == 404
    with pytest.raises(ValueError, match="index.html"):
        create_app(_cfg(tmp_path, frontend_dist_dir=tmp_path / "none"), require_liboqs=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("header", ["", "CF-Connecting-IP"])
async def test_sign_in_limit_counts_each_visitor(tmp_path: Path, header: str) -> None:
    app = create_app(_cfg(tmp_path, client_ip_header=header, rate_limit_login_per_min=2), require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:

            async def attempt(ip: str) -> int:
                body = {"email": "nobody@example.com", "password": "wrong-password-1"}
                return (await c.post("/api/v1/auth/login", json=body, headers={"CF-Connecting-IP": ip})).status_code

            assert [await attempt("198.51.100.1") for _ in range(3)] == [401, 401, 429]
            # Without the setting the header is ignored, so nobody can fake a new address
            assert await attempt("198.51.100.2") == (401 if header else 429)
