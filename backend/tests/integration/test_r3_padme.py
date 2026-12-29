"""Unit & live integration tests for R3: Padmé length-hiding envelopes & leakage evaluator."""
from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from pqdx_core.padme import evaluate_padding_leakage, padme_frame, padme_target_len, padme_unframe
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    return Path("/home/user/_oqs/lib/liboqs.so").exists() or bool(os.environ.get("OQS_INSTALL_PATH"))


def test_r3_padme_overhead_bound_and_framing() -> None:
    # Check overhead <= 12% across wide sizes up to 1 MB cap
    for sz in (16, 64, 100, 1024, 4096, 12345, 65535, 65537, 150000, 524288, 1_048_576):
        p = padme_target_len(sz)
        assert p >= sz
        assert (p - sz) / sz <= 0.12, f"Padme overhead exceeded 12% at {sz}: {p}"

    raw = b"Sensitive academic transcript content\n" * 47
    frame = padme_frame(raw)
    assert padme_unframe(frame) == raw

    # Non-zero padding byte tampering must fail closed
    if len(frame) > 8 + len(raw):
        bad = bytearray(frame)
        bad[-1] = 0x42
        with pytest.raises(ValueError, match="non-zero"):
            padme_unframe(bytes(bad))

    # Bad magic must fail closed
    with pytest.raises(ValueError, match="magic"):
        padme_unframe(b"NOPE" + frame[4:])


def test_r3_leakage_evaluator_reduces_mutual_information() -> None:
    ev = evaluate_padding_leakage(samples_per_type=60, seed=42)
    by_id = {s["id"]: s for s in ev["schemes"]}
    assert by_id["padme"]["mi_millibits"] < by_id["unpadded"]["mi_millibits"]
    assert by_id["padme"]["unique_sizes"] < by_id["unpadded"]["unique_sizes"]
    assert by_id["padme"]["max_overhead_permille"] <= 130  # <= 12% + tiny 8B PDM1 header on smallest circular


@pytest.mark.asyncio
async def test_r3_live_padme_end_to_end(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    prof_id = 3 if req_oqs else 1
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="a" * 64,
        sqlite_path=tmp_path / "r3.sqlite3",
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
    await bootstrap(cfg, require_liboqs=req_oqs)
    await seed(cfg, require_liboqs=req_oqs)
    app = create_app(cfg, require_liboqs=req_oqs)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b = r_b.json()["user"]["institution"]["id"]

            for hdr in (ha, hb):
                ks = (await client.get("/api/v1/keys/mine", headers=hdr)).json()
                kids = [k["id"] for k in ks if k["status"] == "active" and k["purpose"] in ("sig", "kem")]
                assert (await client.post("/api/v1/keys/unlock", headers=hdr, json={"key_ids": kids, "passphrase": DEMO_KEY_PASS})).status_code == 200

            # Preview & evaluate endpoints
            pv = await client.post("/api/v1/privacy/padme/preview", headers=ha, json={"raw_bytes": 42318})
            assert pv.status_code == 200 and pv.json()["padded_bytes"] >= 42318 + 8
            ev = await client.post("/api/v1/privacy/padme/evaluate", headers=ha, json={"samples_per_type": 40, "seed": 7})
            assert ev.status_code == 200 and len(ev.json()["schemes"]) == 4

            # Multi-chunk document (>64 KB) with padding_mode='padme'
            payload = b"Padme length-hiding medical record payload line.\n" * 1700  # ~83.3 KB
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("padme.txt", io.BytesIO(payload), "text/plain")},
                data={"title": "R3 Padme Doc", "document_type": "circular"},
            )
            did = up.json()["id"]
            pr = await client.post(
                f"/api/v1/documents/{did}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b], "profile_id": prof_id, "shelf_life_years": 2, "padding_mode": "padme"},
            )
            assert pr.status_code == 200, pr.text
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
            vr = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
            assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
            dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
            assert dl.status_code == 200 and dl.content == payload
