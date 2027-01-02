"""Receipts and batches in the offline bundle, batch recipients, padded sizes and the append-only witness."""
import copy
import importlib.util
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from app.services.fuzz_service import _build_fixture
from pqdx_core.algorithms import build_registry
from pqdx_core.bundle import verify_offline_bundle
from pqdx_core.canonical import canonical_json
from pqdx_core.merkle import consistency_proof, leaf_hash, root_from_leaf_hashes
from pqdx_core.package import parse_package
from pqdx_core.padme import padme_target_len
from pqdx_core.signing import ctx_manifest, ctx_receipt, sign_single
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _checks(result: tuple[str, list[Any], Any]) -> dict[str, Any]:
    return {c.id: c for c in result[1]}


def test_bundle_signed_by_another_institution_is_rejected() -> None:
    """A registered institution must not be able to sign in someone else's name."""
    reg = build_registry(require_liboqs=False)
    fx = _build_fixture(reg, 1)
    assert verify_offline_bundle(reg, fx["bundle"], fx["trust_anchor"])[0] == "VERIFIED"
    forged = copy.deepcopy(fx["bundle"])
    m = forged["document"]["manifest"]
    m["sender"]["key_ids"] = [fx["other_kid"]]  # the name still says "inst-sender"
    sig = sign_single(reg, fx["profile"].sig[0], fx["other_sk"], b"manifest/v2", ctx_manifest(1, 1, fx["doc_id"]), canonical_json(m))
    forged["signatures"] = [
        {"component_index": 0, "algorithm": fx["profile"].sig[0], "key_id": fx["other_kid"], "signature_b64u": sig}
    ]
    other = fx["dir_keys"][fx["other_kid"]]
    forged["keys"].append({"entry": other["entry"], "directory_signature_b64u": other["directory_signature_b64u"]})
    res = verify_offline_bundle(reg, forged, fx["trust_anchor"])
    assert _checks(res)["OFF-05"].status == "pass"  # the signature itself is genuine
    assert res[0] == "NOT_VERIFIED" and _checks(res)["OFF-04"].status == "fail"


def test_older_single_signature_receipt_still_verifies_but_is_marked() -> None:
    reg = build_registry(require_liboqs=False)
    fx = _build_fixture(reg, 1)
    receipt = {
        "v": 2,
        "doc_id": fx["doc_id"],
        "recipient_institution_id": "inst-other",
        "verdict": "verified",
        "payload_sha256_hex": fx["orig_payload_hash"],
        "created_at": fx["now"],
    }
    alg = fx["profile"].sig[0]
    sig = sign_single(reg, alg, fx["other_sk"], b"receipt/v2", ctx_receipt(1, fx["doc_id"], "inst-other"), canonical_json(receipt))
    bundle = copy.deepcopy(fx["bundle"])
    other = fx["dir_keys"][fx["other_kid"]]
    bundle["keys"].append({"entry": other["entry"], "directory_signature_b64u": other["directory_signature_b64u"]})
    bundle["receipts"] = [
        {"receipt": receipt, "signatures": [{"component_index": 0, "algorithm": alg, "key_id": fx["other_kid"], "signature_b64u": sig}]}
    ]
    res = verify_offline_bundle(reg, bundle, fx["trust_anchor"])
    assert res[0] == "VERIFIED" and _checks(res)["OFF-07"].status == "warn"
    assert "older receipt" in _checks(res)["OFF-07"].detail
    receipt["verdict"] = "rejected"
    assert "signature invalid" in _checks(verify_offline_bundle(reg, bundle, fx["trust_anchor"]))["OFF-07"].detail


def _witness() -> Any:
    path = Path(__file__).resolve().parents[3] / "scripts" / "witness_checkpoint.py"
    spec = importlib.util.spec_from_file_location("witness_checkpoint", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_witness_only_accepts_a_log_that_grew(tmp_path: Path) -> None:
    w = _witness()
    leaves = [leaf_hash(f"entry-{i}".encode()) for i in range(20)]

    def cp(lh: list[bytes]) -> dict[str, Any]:
        return {"origin": "test", "tree_size": len(lh), "root_hex": root_from_leaf_hashes(lh).hex()}

    def proof(lh: list[bytes]) -> Any:
        return lambda first, second: [p.hex() for p in consistency_proof(first, lh[:second])]

    for first in range(1, 21):
        for second in range(first, 21):
            d = tmp_path / f"{first}-{second}"
            assert w.witness(cp(leaves[:first]), d, proof(leaves)) == "first checkpoint"
            w.witness(cp(leaves[:second]), d, proof(leaves))
            assert json.loads((d / "state.json").read_text())["tree_size"] == second

    d = tmp_path / "rewritten"
    w.witness(cp(leaves[:7]), d, proof(leaves))
    before = (d / "state.json").read_text()
    rewritten = [leaf_hash(b"swapped key"), *leaves[1:]]
    for bad in (rewritten[:12], rewritten[:7], leaves[:5]):  # rewritten and grown, same-size fork, rollback
        with pytest.raises(w.WitnessAlarm):
            w.witness(cp(bad), d, proof(bad))
    with pytest.raises(w.WitnessAlarm):  # growth without a proof
        w.witness(cp(leaves[:12]), d, lambda first, second: [])
    assert (d / "state.json").read_text() == before
    assert len((d / "history.jsonl").read_text().splitlines()) == 1


@pytest.mark.asyncio
async def test_exported_evidence_covers_receipts_batches_and_padding(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        secret_key="p" * 64,
        sqlite_path=tmp_path / "p24.sqlite3",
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
        chunk_size_bytes=4096,
    )
    await bootstrap(cfg, require_liboqs=False)
    await seed(cfg, require_liboqs=False)
    app = create_app(cfg, require_liboqs=False)
    reg = build_registry(require_liboqs=False)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            db = app.state.db

            async def login(email: str) -> tuple[dict[str, str], str]:
                r = (await client.post("/api/v1/auth/login", json={"email": email, "password": DEMO_PASS})).json()
                h = {"Authorization": f"Bearer {r['access_token']}"}
                kids = [k["id"] for k in (await client.get("/api/v1/keys/mine", headers=h)).json() if k["status"] == "active"]
                ul = await client.post("/api/v1/keys/unlock", headers=h, json={"key_ids": kids, "passphrase": DEMO_KEY_PASS})
                assert ul.status_code == 200, ul.text
                return h, r["user"]["institution"]["id"]

            ha, inst_a = await login("staff@college-a.test")
            hb, inst_b = await login("staff@hospital-b.test")
            hc, inst_c = await login("staff@university-c.test")
            anchor = (await client.get("/api/v1/public/trust-anchor")).json()

            async def upload(title: str, data: bytes) -> str:
                up = await client.post(
                    "/api/v1/documents",
                    headers=ha,
                    files={"file": (f"{title}.txt", io.BytesIO(data), "text/plain")},
                    data={"title": title, "document_type": "circular"},
                )
                assert up.status_code == 201, up.text
                did: str = up.json()["id"]
                return did

            async def receive_and_sign(did: str, h: dict[str, str]) -> dict[str, Any]:
                assert (await client.post(f"/api/v1/documents/{did}/accept", headers=h)).status_code == 200
                vr = await client.post(f"/api/v1/documents/{did}/verify", headers=h)
                assert vr.json()["overall"] == "verified", vr.text
                rc = await client.post(f"/api/v1/documents/{did}/receipts", headers=h, json={"verdict": "verified"})
                assert rc.status_code == 201, rc.text
                out: dict[str, Any] = rc.json()
                return out

            async def export(did: str, h: dict[str, str]) -> dict[str, Any]:
                r = await client.get(f"/api/v1/documents/{did}/bundle", headers=h)
                assert r.status_code == 200, r.text
                b: dict[str, Any] = r.json()
                return b

            # --- Padding: the package header shows only the padded size (4090 + 8 crosses a chunk boundary) ---
            body = b"x" * 4090
            did = await upload("padded", body)
            prep = await client.post(
                f"/api/v1/documents/{did}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b, inst_c], "profile_id": 1, "shelf_life_years": 2, "padding_mode": "padme"},
            )
            assert prep.status_code == 200, prep.text
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200
            row = await db.fetch_one("SELECT package_object_key FROM documents WHERE id = ?", (did,))
            raw = await app.state.storage.get(row["package_object_key"])
            assert parse_package(raw).header["manifest"]["size_bytes"] == padme_target_len(8 + len(body))
            assert b'"size_bytes":4090' not in raw

            # --- Receipts ---
            await receive_and_sign(did, hb)
            await receive_and_sign(did, hc)
            bundle = await export(did, ha)
            assert len(bundle["receipts"]) == 2
            res = verify_offline_bundle(reg, bundle, anchor, file_bytes=body, require_receipt=True)
            assert res[0] == "VERIFIED", [c.to_dict() for c in res[1]]
            assert _checks(res)["OFF-07"].status == "pass" and _checks(res)["OFF-09"].status == "pass"
            r0 = bundle["receipts"][0]["receipt"]
            assert r0["profile_id"] == 1 and r0["sender_institution_id"] == inst_a
            assert r0["manifest_hash_hex"] and r0["verification_id"] and r0["signed_at"]

            # A recipient sees and exports only its own receipt
            assert [r["receipt"]["recipient_institution_id"] for r in (await export(did, hb))["receipts"]] == [inst_b]
            assert (await client.get(f"/api/v1/documents/{did}/receipts", headers=hb)).json()["total"] == 1

            # Changed verdict, or a receipt signed by another institution's key
            for field, value in (("verdict", "rejected"), ("recipient_institution_id", inst_a)):
                bad = copy.deepcopy(bundle)
                bad["receipts"][0]["receipt"][field] = value
                assert _checks(verify_offline_bundle(reg, bad, anchor))["OFF-07"].status == "warn"
                assert verify_offline_bundle(reg, bad, anchor, require_receipt=True)[0] == "NOT_VERIFIED"

            # A receipt altered in the database is reported as invalid, also when asking to sign again
            await db.execute("UPDATE receipts SET receipt_json = REPLACE(receipt_json, '\"v\":2', '\"v\":3') WHERE recipient_institution_id = ?", (inst_b,))
            again = await client.post(f"/api/v1/documents/{did}/receipts", headers=hb, json={"verdict": "verified"})
            assert again.json()["signature_valid"] is False
            assert (await client.get(f"/api/v1/documents/{did}/receipts", headers=hb)).json()["items"][0]["signature_valid"] is False

            # --- Batches ---
            docs = {await upload(f"batch-{i}", f"batch {i}".encode()): f"batch {i}".encode() for i in range(3)}
            disp = await client.post(
                "/api/v1/batches/dispatch",
                headers=ha,
                json={"document_ids": list(docs), "recipient_institution_ids": [inst_b], "profile_id": 1},
            )
            assert disp.status_code == 201, disp.text
            bundles = []
            for d, data in docs.items():
                await receive_and_sign(d, hb)
                b = await export(d, hb)
                res = verify_offline_bundle(reg, b, anchor, file_bytes=data, require_receipt=True)
                assert res[0] == "VERIFIED", [c.to_dict() for c in res[1]]
                assert "Batch" in _checks(res)["OFF-05"].detail
                bundles.append(b)
            swapped = {**bundles[0], "batch": bundles[1]["batch"]}
            assert _checks(verify_offline_bundle(reg, swapped, anchor))["OFF-05"].status == "fail"

            # AD-08: a batch document cannot get more recipients, and the reason is stated
            add = await client.post(
                f"/api/v1/documents/{next(iter(docs))}/recipients/add", headers=ha, json={"recipient_institution_ids": [inst_c]}
            )
            assert add.status_code == 422 and add.json()["error"]["code"] == "BATCH_FEATURE_CONFLICT"

            # --- Recorded checkpoints must extend the previous one ---
            async def record() -> Any:
                note = (await client.get("/api/v1/tlog/witness/checkpoint")).json()["checkpoint_note"]
                return await client.post("/api/v1/tlog/witness/add-checkpoint", headers=ha, json={"note": note})

            from pqdx_core.c2sp_witness import format_checkpoint_note

            size = (await client.get("/api/v1/tlog/witness/checkpoint")).json()["tree_size"]
            lh = [bytes.fromhex(r["leaf_hash_hex"]) for r in await db.fetch_all("SELECT leaf_hash_hex FROM tlog_entries ORDER BY seq")]
            early = format_checkpoint_note("quillgate.local/pqdx/tlog/v2", size - 3, root_from_leaf_hashes(lh[: size - 3]).hex())
            assert (await client.post("/api/v1/tlog/witness/add-checkpoint", headers=ha, json={"note": early})).status_code == 201
            fake = format_checkpoint_note("quillgate.local/pqdx/tlog/v2", size, "ab" * 32)
            rj = await client.post("/api/v1/tlog/witness/add-checkpoint", headers=ha, json={"note": fake})
            assert rj.status_code == 409 and rj.json()["error"]["code"] == "TLOG_FORK_DETECTED"
            assert (await record()).status_code == 201
