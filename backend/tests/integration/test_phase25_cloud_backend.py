"""E5: the D1 and R2 backends, against a fake Worker or the real one in Cloudflare's simulator."""
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.cloud import client as cloud_client
from app.cloud.client import CloudClient, CloudUnavailable
from app.cloud.factory import open_backends
from app.config import Settings
from app.core.errors import ApiError
from app.db.base import Stmt
from app.db.d1 import D1Database, D1Error
from app.main import create_app
from app.services.key_service import KeyService
from app.storage.r2 import R2Storage
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed
from tests.fakes.fake_worker import TOKEN, FakeWorker, serve

REAL_URL = os.environ.get("QUILLGATE_TEST_WORKER_URL", "")
REAL_TOKEN = os.environ.get("QUILLGATE_TEST_WORKER_TOKEN", "")
fake_only = pytest.mark.skipif(bool(REAL_URL), reason="needs the fake worker's failure switches")


@pytest.fixture(autouse=True)
def _fast_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cloud_client, "RETRY_DELAYS", (0.01,))


@pytest.fixture
def worker(tmp_path: Path) -> Iterator[tuple[str, str, FakeWorker | None]]:
    if REAL_URL:
        yield REAL_URL, REAL_TOKEN, None
        return
    root = tmp_path / "cloud"
    root.mkdir()
    fake = FakeWorker(root)
    with serve(fake) as url:
        yield url, TOKEN, fake


def _key() -> str:
    return f"packages/{uuid.uuid4()}/{uuid.uuid4()}.pqdx"


def _settings(tmp_path: Path, url: str, token: str, **extra: Any) -> Settings:
    return Settings(
        **{
            "app_env": "test",
            "secret_key": "h" * 64,
            "sqlite_path": tmp_path / "unused.sqlite3",
            "local_storage_dir": tmp_path / "pkg",
            "draft_storage_dir": tmp_path / "draft",
            "bundle_storage_dir": tmp_path / "bundle",
            "keystore_dir": tmp_path / "ks",
            "platform_admin_email": "admin@pqdx.local",
            "platform_admin_password": "ChangeMe-Admin-2026!",
            "platform_key_passphrase": "test-platform-key-passphrase",
            "argon2_time_cost": 1,
            "argon2_memory_kib": 8192,
            "db_backend": "d1",
            "storage_backend": "r2",
            "cloud_worker_url": url,
            "cloud_worker_token": token,
            **extra,
        }
    )


@pytest.mark.asyncio
async def test_d1_reads_writes_and_atomic_batches(worker: tuple[str, str, FakeWorker | None]) -> None:
    db = D1Database(CloudClient(worker[0], worker[1]))
    await db.connect()
    t = f"t_{uuid.uuid4().hex}"
    await db.execute(f"CREATE TABLE {t} (id TEXT PRIMARY KEY, n INTEGER, flag INTEGER, r REAL)")
    await db.execute(f"ALTER TABLE {t} ADD COLUMN extra TEXT NOT NULL DEFAULT 'x'")
    ins = f"INSERT INTO {t} (id, n, flag, r) VALUES (?, ?, ?, ?)"
    assert await db.execute(ins, ("a", 1, True, 1.5)) == 1
    row = await db.fetch_one(f"SELECT * FROM {t} WHERE n = ?", (1,))
    assert row == {"id": "a", "n": 1, "flag": 1, "r": 1.5, "extra": "x"}
    assert type(row["n"]) is int
    assert await db.fetch_one(f"SELECT * FROM {t} WHERE id = 'zz'") is None

    # A large send is one transaction: nothing stays if its last statement fails
    many = [Stmt(ins, (f"k{i}", i, 0, None)) for i in range(300)]
    with pytest.raises(D1Error, match="UNIQUE"):
        await db.batch([*many, Stmt(ins, ("a", 2, 0, None))])
    assert len(await db.fetch_all(f"SELECT id FROM {t}")) == 1
    await db.batch(many)
    assert len(await db.fetch_all(f"SELECT id FROM {t} LIMIT ?", (500,))) == 301
    assert await db.execute(f"UPDATE {t} SET n = 0 WHERE id LIKE 'k%'") == 300

    await db.batch([])
    with pytest.raises(ValueError, match="1000 statements"):
        await db.batch([Stmt("SELECT 1")] * 1001)
    for bad in (b"bytes", 2**60):
        with pytest.raises((TypeError, ValueError)):
            await db.execute(ins, ("b", bad, 0, None))
    await db.close()


@pytest.mark.asyncio
async def test_r2_matches_local_storage(worker: tuple[str, str, FakeWorker | None]) -> None:
    client = CloudClient(worker[0], worker[1])
    st = R2Storage(client)
    key, data = _key(), os.urandom(200_000)
    assert not await st.exists(key)
    await st.put(key, data)
    assert await st.exists(key) and await st.size(key) == len(data)
    assert await st.get(key) == data
    assert await st.get_range(key, 100, 50) == data[100:150]
    assert b"".join([b async for b in st.get_stream(key)]) == data

    async def parts() -> Any:
        yield data[:1000]
        yield data[1000:5000]

    assert await st.put_stream(key, parts()) == 5000
    assert await st.get(key) == data[:5000]
    await st.delete(key)
    for call in (st.get(key), st.size(key), st.get_range(key, 0, 5)):
        with pytest.raises(FileNotFoundError):
            await call
    # Names used by re-encrypted copies are allowed; nothing else can be stored
    await st.put(key.replace(".pqdx", ".gen2.pqdx"), b"x")
    with pytest.raises(ValueError):
        await st.put("foo.txt", b"x")
    await client.close()


@pytest.mark.asyncio
async def test_worker_refuses_strangers_and_dangerous_requests(worker: tuple[str, str, FakeWorker | None]) -> None:
    url, token, _ = worker
    async with AsyncClient(base_url=url) as c:
        assert (await c.get("/health")).json() == {"ok": True}
        for headers in ({}, {"Authorization": "Bearer " + "x" * len(token)}, {"Authorization": "Bearer x"}):
            r = await c.post("/d1/query", json={"sql": "SELECT 1"}, headers=headers)
            assert (r.status_code, r.json()["error"]) == (401, "unauthorized")
        auth = {"Authorization": f"Bearer {token}"}
        r = await c.put("/r2/foo.txt", content=b"x", headers=auth)
        assert (r.status_code, r.json()["error"]) == (400, "bad_key")
        for sql in (
            "DROP TABLE users",
            "SELECT 1; DROP TABLE users",
            "ALTER TABLE users RENAME TO x",
            "ALTER TABLE users ADD COLUMN a TEXT; DELETE FROM users",
            "PRAGMA foreign_keys = OFF",
            "ATTACH DATABASE 'x' AS y",
        ):
            for path, body in (("query", {"sql": sql}), ("batch", {"statements": [{"sql": sql}]})):
                r = await c.post(f"/d1/{path}", json=body, headers=auth)
                assert (r.status_code, r.json()["error"]) == (400, "bad_sql"), sql
        r = await c.post("/d1/batch", json={"statements": []}, headers=auth)
        assert r.json()["error"] == "bad_batch"
        assert (await c.get("/nope", headers=auth)).status_code == 404


@fake_only
@pytest.mark.asyncio
async def test_lost_answer_does_not_write_twice(worker: tuple[str, str, FakeWorker | None]) -> None:
    fake = worker[2]
    assert fake is not None
    db = D1Database(CloudClient(worker[0], worker[1]))
    await db.connect()
    await db.execute("CREATE TABLE t (n INTEGER)")
    fake.drop_next = 1
    await db.batch([Stmt("INSERT INTO t VALUES (1)")])
    fake.drop_next = 2
    await db.execute("INSERT INTO t VALUES (2)")
    assert [r["n"] for r in await db.fetch_all("SELECT n FROM t ORDER BY n")] == [1, 2]
    await db.close()


@pytest.mark.asyncio
async def test_retry_rules() -> None:
    answers: list[Any] = []
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return httpx.Response(a, json={"ok": True})

    def client() -> CloudClient:
        seen.clear()
        return CloudClient("https://w.test", "t" * 40, transport=httpx.MockTransport(handler))

    answers[:] = [503, httpx.ReadTimeout("x"), httpx.ConnectError("x"), 200]
    assert (await client().request("GET", "/x")).status_code == 200
    assert len(seen) == 4

    answers[:] = [500]
    assert (await client().request("POST", "/x")).status_code == 500
    assert len(seen) == 1

    c = client()
    answers[:] = [503] * 4
    with pytest.raises(CloudUnavailable) as down:
        await c.request("GET", "/x")
    assert down.value.status_code == 503 and len(seen) == 4
    # Reported once, then at most once a minute
    assert c.take_outage_report() is True
    c.outage_pending = True
    assert c.take_outage_report() is False

    answers[:] = [401]
    with pytest.raises(ApiError) as denied:
        await client().request("GET", "/x")
    assert denied.value.code == "INTERNAL_ERROR" and len(seen) == 1

    answers[:] = [429]
    with pytest.raises(CloudUnavailable, match="daily"):
        await client().request("GET", "/x")
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_startup_stops_with_a_clear_reason(tmp_path: Path, worker: tuple[str, str, FakeWorker | None]) -> None:
    with pytest.raises(RuntimeError, match="Cannot reach the Cloudflare Worker at CLOUD_WORKER_URL"):
        await open_backends(_settings(tmp_path, "http://127.0.0.1:9", "t" * 40))
    with pytest.raises(RuntimeError, match="rejected CLOUD_WORKER_TOKEN"):
        await open_backends(_settings(tmp_path, worker[0], "t" * 40))
    for url, token, why in (("http://example.com", "t" * 40, "https"), ("https://x.dev", "short", "32")):
        with pytest.raises(ValueError, match=why):
            _settings(tmp_path, url, token).validate_startup()


@pytest.mark.asyncio
async def test_whole_exchange_on_d1_and_r2(
    tmp_path: Path, worker: tuple[str, str, FakeWorker | None], monkeypatch: pytest.MonkeyPatch
) -> None:
    url, token, fake = worker
    cfg = _settings(tmp_path, url, token)
    await bootstrap(cfg, require_liboqs=False)
    await bootstrap(cfg, require_liboqs=False)  # safe to run again
    await seed(cfg, require_liboqs=False)
    assert not cfg.sqlite_path.exists()

    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:

            async def ok(method: str, path: str, who: dict[str, str], status: int = 200, **kw: Any) -> Any:
                r = await client.request(method, f"/api/v1{path}", headers=who, **kw)
                assert r.status_code == status, (path, r.text)
                return r.json() if "json" in r.headers.get("content-type", "") else r.content

            async def login(email: str, pw: str) -> dict[str, str]:
                r = await ok("POST", "/auth/login", {}, json={"email": email, "password": pw})
                return {"Authorization": f"Bearer {r['access_token']}"}

            admin = await login("admin@pqdx.local", "ChangeMe-Admin-2026!")
            staff = await login("staff@college-a.test", DEMO_PASS)
            reader = await login("staff@hospital-b.test", DEMO_PASS)
            for who in (staff, reader):
                ids = [k["id"] for k in await ok("GET", "/keys/mine", who) if k["purpose"] in ("kem", "sig")]
                await ok("POST", "/keys/unlock", who, json={"key_ids": ids, "passphrase": DEMO_KEY_PASS})
            hospital = next(i["id"] for i in (await ok("GET", "/institutions", admin))["items"] if i["slug"] == "hospital-b")

            secret = f"marker-{uuid.uuid4()}".encode()

            async def draft(body: bytes) -> str:
                up = await ok(
                    "POST",
                    "/documents",
                    staff,
                    201,
                    files={"file": ("note.txt", body, "text/plain")},
                    data={"title": "Cloud note", "document_type": "circular", "recipient_institution_ids": hospital},
                )
                return str(up.get("id") or up["document_id"])

            async def send(body: bytes) -> str:
                did = await draft(body)
                await ok(
                    "POST",
                    f"/documents/{did}/prepare",
                    staff,
                    json={"recipient_institution_ids": [hospital], "profile_id": 1, "shelf_life_years": 2},
                )
                await ok("POST", f"/documents/{did}/send", staff)
                return did

            doc = await send(secret)
            await ok("POST", f"/documents/{doc}/accept", reader)
            report = await ok("POST", f"/documents/{doc}/verify", reader)
            assert report["overall"] == "verified", report["checks"]
            assert await ok("GET", f"/documents/{doc}/plaintext", reader) == secret

            # Cloud Status page
            assert (await ok("GET", "/cloud/status", {}))["mode"] == "cloud"
            usage = await ok("GET", "/admin/cloud/usage", admin)
            assert usage["object_count"] >= 1 and usage["package_bytes"] > 0
            assert len((await ok("POST", "/admin/cloud/ping", admin))["latencies_ms"]) == 10
            checks = await ok("POST", "/admin/cloud/integrity-check", admin)
            assert {c["status"] for c in checks.values()} == {"pass"}, checks

            # Only ciphertext and public records left this computer
            obj = (await app.state.db.fetch_one("SELECT package_object_key AS k FROM documents WHERE id = ?", (doc,)))["k"]
            assert secret not in await app.state.storage.get(obj)
            assert not list((tmp_path / "pkg").rglob("*.pqdx"))

            # A lost package fails the check and raises an alert
            await app.state.storage.delete(obj)
            report = await ok("POST", f"/documents/{doc}/verify", reader)
            assert report["overall"] == "failed"
            assert report["checks"][0]["id"] == "CHK-01" and "missing" in report["checks"][0]["detail"]
            assert await app.state.db.fetch_one("SELECT id FROM alerts WHERE kind = 'PACKAGE_MISSING'")

            # Editing the cloud database is caught, field by field
            db = app.state.db
            old = await db.fetch_one("SELECT id, valid_until FROM keys WHERE purpose = 'kem' LIMIT 1")
            await db.execute("UPDATE keys SET valid_until = '2099-01-01T00:00:00Z' WHERE id = ?", (old["id"],))
            log = await db.fetch_one("SELECT event_json FROM tlog_entries WHERE seq = 2")
            forged = json.dumps({**json.loads(log["event_json"]), "algorithm": "none"})
            await db.execute("UPDATE tlog_entries SET event_json = ? WHERE seq = 2", (forged,))
            checks = await ok("POST", "/admin/cloud/integrity-check", admin)
            assert checks["directory_signatures"]["status"] == checks["transparency_root"]["status"] == "fail"
            assert checks["audit_chain"]["status"] == "pass"
            await db.execute("UPDATE keys SET valid_until = ? WHERE id = ?", (old["valid_until"], old["id"]))
            await db.execute("UPDATE tlog_entries SET event_json = ? WHERE seq = 2", (log["event_json"],))

            # The connection drops for good right after the save: nothing the saved record needs may be removed
            real_batch = db.batch

            async def saved_but_no_answer(stmts: Any) -> None:
                await real_batch(stmts)
                raise CloudUnavailable()

            did = await draft(b"second note")
            await ok(
                "POST",
                f"/documents/{did}/prepare",
                staff,
                json={"recipient_institution_ids": [hospital], "profile_id": 1, "shelf_life_years": 2},
            )
            monkeypatch.setattr(db, "batch", saved_but_no_answer)
            await ok("POST", f"/documents/{did}/send", staff, 503)
            monkeypatch.setattr(db, "batch", real_batch)
            await ok("POST", f"/documents/{did}/accept", reader)
            assert (await ok("POST", f"/documents/{did}/verify", reader))["overall"] == "verified"

            await db.execute(
                "UPDATE keys SET status = 'retired' WHERE institution_id = ? AND algorithm = 'X25519'", (hospital,)
            )
            monkeypatch.setattr(db, "batch", saved_but_no_answer)
            with pytest.raises(CloudUnavailable):
                await KeyService(db, cfg, app.state.registry, app.state.vault, app.state.audit).generate_key(
                    institution_id=hospital,
                    institution_slug="hospital-b",
                    owner_user_id=None,
                    created_by_user_id=None,
                    purpose="kem",
                    algorithm="X25519",
                    passphrase=DEMO_KEY_PASS,
                )
            monkeypatch.setattr(db, "batch", real_batch)
            for k in await db.fetch_all("SELECT key_file_path FROM keys"):
                assert (cfg.keystore_dir / k["key_file_path"]).is_file()

            if fake is None:
                return
            # An outage answers 503, keeps the draft, and is recorded once the cloud is back
            fake.fail_next = 4
            r = await client.get("/api/v1/institutions", headers=admin)
            assert r.status_code == 503 and r.json()["error"]["code"] == "CLOUD_UNAVAILABLE"
            for _ in range(100):
                if await db.fetch_one("SELECT id FROM audit_log WHERE event_type = 'cloud.unavailable'"):
                    break
                await asyncio.sleep(0.02)
            assert await db.fetch_one("SELECT id FROM alerts WHERE kind = 'CLOUD_UNAVAILABLE'")
            assert await db.fetch_one("SELECT id FROM audit_log WHERE event_type = 'cloud.unavailable'")


@pytest.mark.asyncio
async def test_cloud_page_when_running_locally(tmp_path: Path) -> None:
    cfg = _settings(tmp_path, "", "", db_backend="sqlite", storage_backend="local")
    await bootstrap(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"}
            )
            admin = {"Authorization": f"Bearer {r.json()['access_token']}"}
            r = await client.post("/api/v1/admin/cloud/ping", headers=admin)
            assert r.status_code == 409
            assert (await client.post("/api/v1/admin/cloud/integrity-check")).status_code == 401
            r = await client.post("/api/v1/admin/cloud/integrity-check", headers=admin)
            assert {c["status"] for c in r.json().values()} == {"pass"}


@pytest.mark.asyncio
async def test_public_demo_passwords_are_replaced(tmp_path: Path) -> None:
    from scripts.secure_demo import _load, secure

    cfg = _settings(tmp_path, "", "", db_backend="sqlite", storage_backend="local")
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    out = tmp_path / "passwords.txt"
    accounts, keys = await secure(out, cfg)
    assert accounts == 14 and keys > 0
    assert out.stat().st_mode & 0o077 == 0
    new = _load(out)
    assert len(set(new.values())) == len(new) == 14 + 3
    before = out.read_bytes()
    assert await secure(out, cfg) == (0, 0) and out.read_bytes() == before

    app = create_app(cfg, require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:

            async def login(email: str, pw: str) -> httpx.Response:
                return await client.post("/api/v1/auth/login", json={"email": email, "password": pw})

            assert (await login("admin@pqdx.local", "ChangeMe-Admin-2026!")).status_code == 401
            assert (await login("staff@college-a.test", DEMO_PASS)).status_code == 401
            assert (await login("admin@pqdx.local", new["admin@pqdx.local"])).status_code == 200
            r = await login("staff@college-a.test", new["staff@college-a.test"])
            h = {"Authorization": f"Bearer {r.json()['access_token']}"}
            mine = (await client.get("/api/v1/keys/mine", headers=h)).json()
            ids = [k["id"] for k in mine if k["purpose"] in ("kem", "sig")]

            async def unlock(passphrase: str) -> httpx.Response:
                return await client.post(
                    "/api/v1/keys/unlock", headers=h, json={"key_ids": ids, "passphrase": passphrase}
                )

            assert ids and (await unlock(DEMO_KEY_PASS)).status_code == 403
            assert (await unlock(new["college-a"])).status_code == 200
