"""Integration tests for R1: Pluggable Hybrid KEM Combiners & Attack Simulator."""
from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
import sys
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    return Path("/home/user/_oqs/lib/liboqs.so").exists() or bool(os.environ.get("OQS_INSTALL_PATH"))


def _cfg(tmp_path: Path) -> Settings:
    return Settings(
        app_env="test",
        demo_mode=True,
        secret_key="e" * 64,
        sqlite_path=tmp_path / "r1.sqlite3",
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


@pytest.mark.asyncio
async def test_r1_combiner_lab_and_classical_fallback(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    req_oqs = _liboqs_present()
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

            # List combiners
            cl = await client.get("/api/v1/combiners", headers=ha)
            assert cl.status_code == 200, cl.text
            ids = {c["id"] for c in cl.json()["items"]}
            assert {"PQDX2-KitchenSink", "PQDX2-QSF", "PQDX2-DualPRF", "LAB-NaiveXOR"} <= ids

            # LAB-NaiveXOR must be rejected fail-closed on real document prepare
            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("r1.txt", io.BytesIO(b"R1 combiner test payload\n" * 4), "text/plain")},
                data={"title": "R1 Doc", "document_type": "circular"},
            )
            did = up.json()["id"]
            bad = await client.post(
                f"/api/v1/documents/{did}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b], "profile_id": 1, "combiner": "LAB-NaiveXOR"},
            )
            assert bad.status_code in (400, 409) or bad.json().get("error", {}).get("code") == "INVALID_COMBINER"

            # PQDX2-QSF requires a 2-component C2PRI hybrid profile -> rejected on CLASSICAL (profile 1)
            bad_qsf = await client.post(
                f"/api/v1/documents/{did}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b], "profile_id": 1, "combiner": "PQDX2-QSF"},
            )
            assert bad_qsf.json().get("error", {}).get("code") == "INVALID_COMBINER"

            # Simulate endpoint runs ATK-01..ATK-05
            prof_sim = 3 if req_oqs else 1
            sim = await client.post(
                "/api/v1/combiners/simulate",
                headers=ha,
                json={"profile_id": prof_sim, "iterations": 20},
            )
            assert sim.status_code == 200, sim.text
            by_id = {r["combiner_id"]: r for r in sim.json()["results"]}
            assert by_id["PQDX2-KitchenSink"]["attacks_passed"] == 5
            assert by_id["PQDX2-DualPRF"]["attacks_passed"] == 5
            assert by_id["LAB-NaiveXOR"]["attacks_passed"] < 5  # Must catch unbound XOR vulnerabilities!

            if req_oqs:
                assert "PQDX2-QSF" in by_id
                assert by_id["PQDX2-QSF"]["attacks_passed"] == 5
                assert by_id["PQDX2-QSF"]["ct_bytes_omitted"] == 1088  # ML-KEM-768 ciphertext omitted!

                # Live end-to-end send/verify/decrypt with PQDX2-QSF and PQDX2-DualPRF on HYBRID
                for hdr in (ha, hb):
                    ks = (await client.get("/api/v1/keys/mine", headers=hdr)).json()
                    kids = [k["id"] for k in ks if k["status"] == "active" and k["purpose"] in ("sig", "kem")]
                    assert (await client.post("/api/v1/keys/unlock", headers=hdr, json={"key_ids": kids, "passphrase": DEMO_KEY_PASS})).status_code == 200

                for combiner in ("PQDX2-KitchenSink", "PQDX2-QSF", "PQDX2-DualPRF"):
                    payload = f"Live R1 end-to-end test using {combiner}\n".encode() * 8
                    u = await client.post(
                        "/api/v1/documents",
                        headers=ha,
                        files={"file": ("msg.txt", io.BytesIO(payload), "text/plain")},
                        data={"title": f"R1 {combiner}", "document_type": "circular"},
                    )
                    d = u.json()["id"]
                    p = await client.post(
                        f"/api/v1/documents/{d}/prepare",
                        headers=ha,
                        json={"recipient_institution_ids": [inst_b], "profile_id": 3, "shelf_life_years": 2, "combiner": combiner},
                    )
                    assert p.status_code == 200, p.text
                    assert (await client.post(f"/api/v1/documents/{d}/send", headers=ha)).status_code == 200
                    assert (await client.post(f"/api/v1/documents/{d}/accept", headers=hb)).status_code == 200
                    vr = await client.post(f"/api/v1/documents/{d}/verify", headers=hb)
                    assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
                    dl = await client.get(f"/api/v1/documents/{d}/plaintext", headers=hb)
                    assert dl.status_code == 200 and dl.content == payload
                    insp = (await client.get(f"/api/v1/documents/{d}/inspector", headers=hb)).json()
                    assert insp["combiner"] == combiner
                    assert all(w["combiner"] == combiner for w in insp["key_wraps"])


@pytest.mark.asyncio
@pytest.mark.skipif(not _liboqs_present(), reason="liboqs shared library not accessible in this environment")
@pytest.mark.parametrize(
    ("combiner", "steps"),
    [
        ("PQDX2-KitchenSink", [(7, "PQDX2-KitchenSink")]),
        ("PQDX2-DualPRF", [(7, "PQDX2-DualPRF")]),
        # CROSS_DUAL has two KEMs so QSF is kept; LATTICE_L5 has one, so QSF cannot apply and the default is used
        ("PQDX2-QSF", [(5, "PQDX2-QSF"), (7, "PQDX2-KitchenSink")]),
    ],
)
async def test_r1_combiners_survive_recipient_add_and_migration(
    tmp_path: Path, combiner: str, steps: list[tuple[int, str]]
) -> None:
    cfg = _cfg(tmp_path)
    await bootstrap(cfg, require_liboqs=True)
    await seed(cfg, require_liboqs=True)
    app = create_app(cfg, require_liboqs=True)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            hdrs: dict[str, dict[str, str]] = {}
            insts: dict[str, str] = {}
            for name in ("college-a", "hospital-b", "university-c"):
                r = await client.post("/api/v1/auth/login", json={"email": f"staff@{name}.test", "password": DEMO_PASS})
                h = hdrs[name] = {"Authorization": f"Bearer {r.json()['access_token']}"}
                insts[name] = r.json()["user"]["institution"]["id"]
                ks = (await client.get("/api/v1/keys/mine", headers=h)).json()
                kids = [k["id"] for k in ks if k["status"] == "active" and k["purpose"] in ("sig", "kem")]
                un = await client.post("/api/v1/keys/unlock", headers=h, json={"key_ids": kids, "passphrase": DEMO_KEY_PASS})
                assert un.status_code == 200
            ha, hb, hc = hdrs["college-a"], hdrs["hospital-b"], hdrs["university-c"]
            payload = f"Combiner lifecycle {combiner}\n".encode() * 8

            async def assert_opens(did: str, h: dict[str, str]) -> None:
                vr = await client.post(f"/api/v1/documents/{did}/verify", headers=h)
                assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
                dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=h)
                assert dl.status_code == 200 and dl.content == payload

            up = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("c.txt", io.BytesIO(payload), "text/plain")},
                data={"title": combiner, "document_type": "circular"},
            )
            did = up.json()["id"]
            pr = await client.post(
                f"/api/v1/documents/{did}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [insts["hospital-b"]], "profile_id": 3, "combiner": combiner},
            )
            assert pr.status_code == 200, pr.text
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200

            # A8: a recipient added after sending can verify and decrypt
            add = await client.post(
                f"/api/v1/documents/{did}/recipients/add",
                headers=ha,
                json={"recipient_institution_ids": [insts["university-c"]], "note": "late recipient"},
            )
            assert add.status_code == 201, add.text
            assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hc)).status_code == 200
            await assert_opens(did, hc)

            # A4: every migration step (the last one fully re-encrypts) still verifies and decrypts
            assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
            for mode, (target, expected) in [("rewrap", s) for s in steps] + [("reencrypt", (3, steps[-1][1]))]:
                mig = await client.post(
                    "/api/v1/migrations/run",
                    headers=hb,
                    json={"document_ids": [did], "target_profile_id": target, "mode": mode},
                )
                assert mig.status_code == 201 and mig.json()["status"] == "COMPLETED", mig.text
                row = await app.state.db.fetch_one(
                    "SELECT combiner, profile_id FROM key_wraps WHERE document_id = ? AND recipient_institution_id = ? AND is_current = 1",
                    (did, insts["hospital-b"]),
                )
                assert row is not None and (row["profile_id"], row["combiner"]) == (target, expected)
                await assert_opens(did, hb)

            # A damaged wrap is reported as FAILED; the migration never stays RUNNING and the old wrap is untouched
            await app.state.db.execute(
                "UPDATE key_wraps SET wrap_nonce_b64u = 'AAAAAAAAAAAAAAAA' WHERE document_id = ? AND recipient_institution_id = ? AND is_current = 1",
                (did, insts["hospital-b"]),
            )
            broken = await client.post("/api/v1/migrations/run", headers=hb, json={"document_ids": [did], "target_profile_id": 2})
            assert broken.status_code == 201, broken.text
            assert broken.json()["status"] == "FAILED" and broken.json()["items"][0]["error_code"] == "MIGRATION_FAILED"
            running = await app.state.db.fetch_one("SELECT COUNT(*) AS n FROM envelope_migrations WHERE status = 'RUNNING'")
            assert running is not None and running["n"] == 0
