"""Unit & integration tests for R7: C2SP tlog-witness interop & OpenTimestamps anchoring."""
from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.core.errors import ApiError
from app.main import create_app
from app.services.ots_service import submit_digest_to_ots
from pqdx_core.c2sp_witness import format_checkpoint_note, parse_checkpoint_note, verify_witness_transition
from pqdx_core.merkle import consistency_proof, leaf_hash, root_from_leaf_hashes
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_PASS, seed


def test_r7_c2sp_checkpoint_and_fork_detection() -> None:
    r1 = "aa" * 32
    r2 = "bb" * 32
    note = format_checkpoint_note("quillgate.local/pqdx/tlog/v2", 12, r1)
    parsed = parse_checkpoint_note(note)
    assert parsed.origin == "quillgate.local/pqdx/tlog/v2"
    assert parsed.tree_size == 12
    assert parsed.root_hex == r1

    assert verify_witness_transition(None, None, 12, r1)[0] is True
    assert verify_witness_transition(12, r1, 12, r1)[0] is True  # idempotent
    assert verify_witness_transition(12, r1, 15, r2)[0] is False  # growth without a proof
    lh = [leaf_hash(bytes([i])) for i in range(15)]
    heads = (12, root_from_leaf_hashes(lh[:12]).hex(), 15, root_from_leaf_hashes(lh).hex())
    assert verify_witness_transition(*heads, [p.hex() for p in consistency_proof(12, lh)])[0] is True  # proven growth
    assert verify_witness_transition(12, r1, 12, r2)[0] is False  # same-size fork!
    assert verify_witness_transition(12, r1, 10, r1)[0] is False  # rollback!


@pytest.mark.asyncio
async def test_r7_ots_client_mock_and_fail_closed() -> None:
    digest = "cc" * 32
    mock_ok = httpx.MockTransport(lambda req: httpx.Response(200, content=b"\x00OTS-MOCK-RECEIPT"))
    res = await submit_digest_to_ots(digest, transport=mock_ok)
    assert res["provider"] == "ots" and res["status"] == "pending" and res["receipt_b64u"]

    mock_down = httpx.MockTransport(lambda req: httpx.Response(503, content=b"down"))
    with pytest.raises(ApiError) as exc_info:
        await submit_digest_to_ots(digest, transport=mock_down)
    assert exc_info.value.code == "ANCHOR_UNREACHABLE"


@pytest.mark.asyncio
async def test_r7_witness_endpoints_reject_fork(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="2" * 64,
        sqlite_path=tmp_path / "r7.sqlite3",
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

            cp = await client.get("/api/v1/tlog/witness/checkpoint")
            assert cp.status_code == 200, cp.text
            note = cp.json()["checkpoint_note"]
            size = cp.json()["tree_size"]

            # First checkpoint accepted
            a1 = await client.post("/api/v1/tlog/witness/add-checkpoint", headers=h, json={"note": note})
            assert a1.status_code == 201, a1.text

            # Conflicting root at same tree_size rejected with 409 TLOG_FORK_DETECTED
            fork_note = format_checkpoint_note("quillgate.local/pqdx/tlog/v2", size, "ff" * 32)
            a2 = await client.post("/api/v1/tlog/witness/add-checkpoint", headers=h, json={"note": fork_note})
            assert a2.status_code == 409 and a2.json()["error"]["code"] == "TLOG_FORK_DETECTED"

            ls = await client.get("/api/v1/tlog/anchors", headers=h)
            assert ls.status_code == 200 and ls.json()["total"] == 1
