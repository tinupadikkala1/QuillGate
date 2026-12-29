"""Unit & live integration tests for R6: PQ-VSS-Lite GF(2^8) Shamir + Merkle share recovery."""
from __future__ import annotations

import copy
import itertools
import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from pqdx_core.canonical import b64u_encode
from pqdx_core.pq_vss import reconstruct_secret, split_secret, verify_share_merkle
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    return Path("/home/user/_oqs/lib/liboqs.so").exists() or bool(os.environ.get("OQS_INSTALL_PATH"))


@pytest.mark.parametrize("t,n", [(2, 3), (3, 5)])
def test_r6_all_subsets_reconstruct_and_reject_tamper(t: int, n: int) -> None:
    secret = os.urandom(32)
    meta, cards = split_secret(secret, t, n, set_id="set-test")
    assert len(cards) == n

    # Every t-subset must verify and reconstruct exact secret
    for subset in itertools.combinations(cards, t):
        ok, rec, reason = reconstruct_secret(
            list(subset),
            set_id="set-test",
            threshold_t=t,
            total_n=n,
            expected_root_hex=meta["merkle_root_hex"],
            expected_secret_sha256_hex=meta["secret_sha256_hex"],
        )
        assert ok is True and reason == "ok" and rec == secret

    # Fewer than t shares must fail
    ok_short, rec_short, _ = reconstruct_secret(
        cards[: t - 1],
        set_id="set-test",
        threshold_t=t,
        total_n=n,
        expected_root_hex=meta["merkle_root_hex"],
        expected_secret_sha256_hex=meta["secret_sha256_hex"],
    )
    assert ok_short is False and rec_short is None

    # Corrupted share must fail Merkle inclusion check
    bad = copy.deepcopy(cards[0])
    bad["share_b64u"] = b64u_encode(b"\x00" * 32)
    ok_m, _ = verify_share_merkle(bad, meta["merkle_root_hex"], n)
    assert ok_m is False


@pytest.mark.asyncio
async def test_r6_api_split_verify_reconstruct(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="1" * 64,
        sqlite_path=tmp_path / "r6.sqlite3",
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
            r = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            h = {"Authorization": f"Bearer {r.json()['access_token']}"}
            ks = (await client.get("/api/v1/keys/mine", headers=h)).json()
            sig_ids = [k["id"] for k in ks if k["status"] == "active" and k["purpose"] == "sig"]
            assert (await client.post("/api/v1/keys/unlock", headers=h, json={"key_ids": sig_ids, "passphrase": DEMO_KEY_PASS})).status_code == 200

            known_secret = os.urandom(32)
            sp = await client.post(
                "/api/v1/keys/recovery/split",
                headers=h,
                json={"label": "College A Cold Recovery", "threshold_t": 2, "total_n": 3, "secret_b64u": b64u_encode(known_secret)},
            )
            assert sp.status_code == 201, sp.text
            meta = sp.json()["metadata"]
            cards = sp.json()["share_cards"]
            if req_oqs:
                assert meta["signing_algorithm"] == "ML-DSA-65"
            assert len(cards) == 3

            # Verify single share
            vs = await client.post("/api/v1/keys/recovery/verify-share", headers=h, json={"share_card": cards[1]})
            assert vs.status_code == 200 and vs.json()["valid"] is True, vs.text

            # Reconstruct using shares #1 and #3 (indices 0 and 2)
            rc = await client.post(
                "/api/v1/keys/recovery/reconstruct",
                headers=h,
                json={"set_id": meta["set_id"], "share_cards": [cards[0], cards[2]]},
            )
            assert rc.status_code == 200 and rc.json()["ok"] is True, rc.text
            assert rc.json()["secret_b64u"] == b64u_encode(known_secret)

            # List sets stores metadata only (no share_b64u)
            ls = await client.get("/api/v1/keys/recovery/sets", headers=h)
            assert ls.status_code == 200 and ls.json()["total"] == 1
            assert "share_b64u" not in str(ls.json())
