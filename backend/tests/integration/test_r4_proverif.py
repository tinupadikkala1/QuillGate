"""Unit & integration tests for R4: Formal Protocol Verification (ProVerif) service & API."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from app.services.proverif_service import parse_proverif_output, proverif_binary
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_PASS, seed


def test_r4_parse_proverif_output() -> None:
    sample = (
        "Verification summary:\n"
        "RESULT not attacker(secret_dek[]) is true.\n"
        "RESULT inj-event(RecipientUnwrapped(d,s,r,k)) ==> inj-event(SenderWrapped(d,s,r,k)) is false.\n"
    )
    parsed = parse_proverif_output(sample)
    assert len(parsed) == 2
    assert parsed[0]["outcome"] == "true"
    assert parsed[1]["outcome"] == "false"


@pytest.mark.asyncio
async def test_r4_formal_endpoints_and_fail_closed(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="b" * 64,
        sqlite_path=tmp_path / "r4.sqlite3",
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
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            h = {"Authorization": f"Bearer {r.json()['access_token']}"}

            ml = await client.get("/api/v1/assurance/formal/models", headers=h)
            assert ml.status_code == 200, ml.text
            models = ml.json()["models"]
            assert len(models) == 8  # 4 base + 4 mutant models

            # Source viewer returns real .pv content
            src = await client.get("/api/v1/assurance/formal/source/01_envelope_kek", headers=h)
            assert src.status_code == 200 and "query attacker(secret_dek)." in src.json()["source"]

            # Allowlist blocks path traversal / unknown IDs
            bad = await client.get("/api/v1/assurance/formal/source/..%2F..%2Fetc%2Fpasswd", headers=h)
            assert bad.status_code == 404

            # Run endpoint either runs all 8 models live if proverif installed, or fails closed with 503
            if proverif_binary() is None:
                rn = await client.post("/api/v1/assurance/formal/run", headers=h, json={"model_id": "01_envelope_kek"})
                assert rn.status_code == 503
                assert rn.json()["error"]["code"] == "PROVERIF_NOT_INSTALLED"
            else:
                for model in models:
                    rn = await client.post("/api/v1/assurance/formal/run", headers=h, json={"model_id": model["id"]})
                    assert rn.status_code == 200, f"{model['id']}: {rn.text}"
                    body = rn.json()
                    assert body["matched_expected"] is True, f"{model['id']}: {body}"
                    assert len(body["results"]) >= 1
