"""Security demos must really test something: each one has to be able to fail."""
import sys
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from app.services import fuzz_service
from app.services.proverif_service import parse_proverif_output, results_match
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_PASS, seed


def test_vacuous_proof_is_not_reported_as_success() -> None:
    holds = "RESULT event(Accepted(x)) ==> event(Sent(x)) is true.\n"
    reachable = "RESULT not event(Accepted(x)) is false.\n"
    unreachable = "RESULT not event(Accepted(x)) is true.\n"
    broken = "RESULT event(Accepted(x)) ==> event(Sent(x)) is false.\n"
    assert results_match(True, parse_proverif_output(holds + reachable))
    assert not results_match(True, parse_proverif_output(holds + unreachable))
    assert not results_match(True, parse_proverif_output(holds))
    assert not results_match(True, parse_proverif_output(broken + reachable))
    assert results_match(False, parse_proverif_output(broken))
    assert not results_match(False, parse_proverif_output(holds + reachable))


def test_fz16_fails_if_the_replay_guard_is_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert fuzz_service._replay_obs(b"package")["error_code"] == "PACKAGE_REPLAY"
    # Same schema without the UNIQUE guard: the replay must now be reported as accepted
    for src in fuzz_service.MIGRATIONS_DIR.glob("*.sql"):
        lines = src.read_text(encoding="utf-8").splitlines()
        lines = [ln.replace("UNIQUE", "") if ln.strip().startswith("package_sha256_hex") else ln for ln in lines]
        (tmp_path / src.name).write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(fuzz_service, "MIGRATIONS_DIR", tmp_path)
    assert fuzz_service._replay_obs(b"package")["outcome"] == "accepted"


@pytest.mark.asyncio
async def test_key_swap_demo_runs_the_real_log_check(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        secret_key="h" * 64,
        sqlite_path=tmp_path / "p23.sqlite3",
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

            async def login(email: str, pw: str) -> dict[str, str]:
                r = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
                return {"Authorization": f"Bearer {r.json()['access_token']}"}

            admin = await login("admin@pqdx.local", "ChangeMe-Admin-2026!")
            staff = await login("staff@college-a.test", DEMO_PASS)
            keys = (await client.get("/api/v1/keys/mine", headers=staff)).json()

            async def simulate(kid: str) -> dict[str, Any]:
                r = await client.post("/api/v1/tlog/simulations/simulate", headers=admin, json={"key_id": kid})
                assert r.status_code == 201, r.text
                b: dict[str, Any] = r.json()
                return b

            for purpose in ("sig", "kem"):
                kid = next(k["id"] for k in keys if k["purpose"] == purpose)
                sim = await simulate(kid)
                assert sim["detected"] is True
                assert sim["control"]["ok"] is True and sim["attack"]["kind"] == "key_mismatch"
                # The demo never touches the real directory entry
                assert (await client.get(f"/api/v1/tlog/keys/{kid}/check")).json()["ok"] is True

            # A real swap in the database is caught by the same check
            a, b = [k["id"] for k in keys if k["algorithm"] in ("X25519", "ECDSA-P256")][:2]
            await app.state.db.execute(
                "UPDATE keys SET public_key_b64u = (SELECT public_key_b64u FROM keys WHERE id = ?) WHERE id = ?", (a, b)
            )
            assert (await client.get(f"/api/v1/tlog/keys/{b}/check")).json()["kind"] == "key_mismatch"
            assert (await simulate(b))["detected"] is False  # no working baseline, so nothing is claimed

            # A rewritten log entry no longer matches the signed tree head
            seq = (await client.get(f"/api/v1/tlog/keys/{a}/check")).json()["seq"]
            await app.state.db.execute(
                "UPDATE tlog_entries SET event_json = REPLACE(event_json, 'key_registered', 'key_rotated') WHERE seq = ?", (seq,)
            )
            assert (await client.get(f"/api/v1/tlog/keys/{a}/check")).json()["kind"] == "inclusion"
