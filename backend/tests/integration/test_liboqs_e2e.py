"""End-to-end integration test exercising real liboqs 0.16.0 post-quantum primitives."""
import copy
import io
import os
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from pqdx_core.canonical import b64u_encode

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    """Check for a pre-installed liboqs shared library without triggering oqs auto-install."""
    candidates = [
        Path.home() / "_oqs" / "lib" / "liboqs.so",
        Path("/usr/local/lib/liboqs.so"),
        Path("/usr/lib/liboqs.so"),
    ]
    env_dir = os.environ.get("OQS_INSTALL_PATH")
    if env_dir:
        candidates.insert(0, Path(env_dir) / "lib" / "liboqs.so")
    return any(p.exists() for p in candidates)


pytestmark = pytest.mark.skipif(not _liboqs_present(), reason="liboqs shared library not accessible in this environment")


@pytest.mark.asyncio
async def test_live_liboqs_pqc_full_lifecycle(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="q" * 64,
        sqlite_path=tmp_path / "pqc.sqlite3",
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
        risk_enforcement="enforce",
    )
    await bootstrap(cfg, require_liboqs=True)
    await seed(cfg, require_liboqs=True)
    app = create_app(cfg, require_liboqs=True)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_admin = await client.post("/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"})
            assert r_admin.status_code == 200
            ph = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

            r_a = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            ha = {"Authorization": f"Bearer {r_a.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b = r_b.json()["user"]["institution"]["id"]

            # Unlock all active A sig keys and B kem+sig keys
            keys_a = (await client.get("/api/v1/keys/mine", headers=ha)).json()
            sig_a = [k["id"] for k in keys_a if k["status"] == "active" and k["purpose"] == "sig"]
            assert (await client.post("/api/v1/keys/unlock", headers=ha, json={"key_ids": sig_a, "passphrase": DEMO_KEY_PASS})).status_code == 200

            keys_b = (await client.get("/api/v1/keys/mine", headers=hb)).json()
            all_b = [k["id"] for k in keys_b if k["status"] == "active" and k["purpose"] in ("kem", "sig")]
            assert (await client.post("/api/v1/keys/unlock", headers=hb, json={"key_ids": all_b, "passphrase": DEMO_KEY_PASS})).status_code == 200

            # 1. Confirm all 7 profiles (including HQC-3 backed 4 & 5) are enabled live
            profs = {p["id"]: p for p in (await client.get("/api/v1/policy/profiles")).json()}
            for pid in (1, 2, 3, 4, 5, 6, 7):
                assert profs[pid]["enabled"] is True, f"profile {pid} unexpectedly disabled"

            # Verify HQC-192 key explicitly records liboqs mechanism name HQC-3
            hqc_b = [k for k in keys_b if k["algorithm"] == "HQC-192" and k["status"] == "active"]
            assert len(hqc_b) == 1 and hqc_b[0]["is_standby"] is True
            row_hqc = await app.state.db.fetch_one("SELECT liboqs_name FROM keys WHERE id = ?", (hqc_b[0]["id"],))
            assert row_hqc is not None and row_hqc["liboqs_name"] == "HQC-3"

            # 2. Mosca risk gate blocks LATTICE (2) on 30-yr medical_report, allows HYBRID (3)
            up_m = await client.post(
                "/api/v1/documents",
                headers=ha,
                files={"file": ("med.txt", io.BytesIO(b"secret patient history"), "text/plain")},
                data={"title": "Med Report Block Test", "document_type": "medical_report"},
            )
            assert up_m.status_code == 201
            pr_block = await client.post(
                f"/api/v1/documents/{up_m.json()['id']}/prepare",
                headers=ha,
                json={"recipient_institution_ids": [inst_b], "profile_id": 2, "shelf_life_years": 30},
            )
            assert pr_block.status_code == 409
            assert pr_block.json()["error"]["code"] == "RISK_POLICY_VIOLATION"

            # 3. Full end-to-end exchange across LATTICE (2), HYBRID (3), LATTICE_L1 (6), LATTICE_L5 (7)
            hybrid_doc_id = ""
            hybrid_bytes = b""
            for pid, doc_type, years in [
                (2, "circular", 2),
                (3, "medical_report", 30),
                (6, "circular", 2),
                (7, "medical_report", 30),
            ]:
                payload = f"QuillGate real liboqs payload profile={pid}\n".encode() * 8
                up = await client.post(
                    "/api/v1/documents",
                    headers=ha,
                    files={"file": (f"p{pid}.txt", io.BytesIO(payload), "text/plain")},
                    data={"title": f"PQ Profile {pid}", "document_type": doc_type},
                )
                assert up.status_code == 201, up.text
                did = up.json()["id"]
                pr = await client.post(
                    f"/api/v1/documents/{did}/prepare",
                    headers=ha,
                    json={"recipient_institution_ids": [inst_b], "profile_id": pid, "shelf_life_years": years},
                )
                assert pr.status_code == 200, f"profile {pid}: {pr.text}"
                assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200
                assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
                vr = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
                assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
                dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
                assert dl.status_code == 200 and dl.content == payload
                if pid == 3:
                    hybrid_doc_id = did
                    hybrid_bytes = payload

            # 4. A9 ML-DSA-65 epoch seal + public AP-01..AP-05 check + tamper detection
            seal_r = await client.post("/api/v1/audit/epochs/seal", headers=ph)
            assert seal_r.status_code == 201 and seal_r.json()["sealed"][0]["signature_valid"] is True
            proof = (await client.get("/api/v1/audit/epochs/proof?seq=1", headers=ph)).json()
            assert (await client.post("/api/v1/public/verify-audit-proof", json={"proof": proof})).json()["verdict"] == "VERIFIED"
            bad_proof = copy.deepcopy(proof)
            bad_proof["event"]["event_type"] = "tampered"
            assert (await client.post("/api/v1/public/verify-audit-proof", json={"proof": bad_proof})).json()["verdict"] == "NOT_VERIFIED"

            # 5. E3 offline evidence bundle for HYBRID doc with ML-DSA-65 trust anchor
            anchor = (await client.get("/api/v1/public/trust-anchor")).json()
            assert anchor["algorithm"] == "ML-DSA-65"
            bundle = (await client.get(f"/api/v1/documents/{hybrid_doc_id}/bundle", headers=hb)).json()
            v_off = (
                await client.post(
                    "/api/v1/public/verify-bundle",
                    json={"bundle": bundle, "trust_anchor": anchor, "file_b64u": b64u_encode(hybrid_bytes)},
                )
            ).json()
            assert v_off["verdict"] == "VERIFIED", v_off
            by_id = {c["id"]: c for c in v_off["checks"]}
            assert by_id["OFF-05"]["status"] == "pass"
            assert by_id["OFF-09"]["status"] == "pass"
            assert by_id["OFF-12"]["status"] == "pass"

            # 6. A3/A8 real ML-DSA-65 signed receipt, policy & addendum
            ap = await client.post(
                "/api/v1/approvals/policies",
                headers=ph,
                json={"document_type": "degree_certificate", "threshold_t": 2, "allowed_roles": ["Dean", "Registrar"]},
            )
            assert ap.status_code == 201 and ap.json()["signature_algorithm"] == "ML-DSA-65" and ap.json()["signature_valid"] is True

            rec = await client.post(f"/api/v1/documents/{hybrid_doc_id}/receipts", headers=hb, json={"verdict": "verified"})
            assert rec.status_code == 201 and rec.json()["signature_algorithm"] == "ECDSA-P256 + ML-DSA-65" and rec.json()["signature_valid"] is True

            add = await client.post(f"/api/v1/documents/{hybrid_doc_id}/addenda", headers=ha, json={"action": "add", "note": "Archival copy"})
            assert add.status_code == 201 and add.json()["signature_algorithm"] == "ML-DSA-65" and add.json()["signature_valid"] is True

            # 7. A7 ML-DSA-65 transparency log + local witness co-signature verification
            tl = (await client.get("/api/v1/tlog/verify")).json()
            assert tl["ok"] is True and tl["signature_valid"] is True and tl["witness_signature_valid"] is True
            assert tl["witness_algorithm"] == "ML-DSA-65"

            # 8. C11 real PQ benchmarks run across all 7 enabled profiles
            br = await client.post("/api/v1/benchmarks/run", headers=ph, json={"iterations": 2, "warmup": 0})
            assert br.status_code == 201, br.text
            bnames = {r["profile_name"] for r in br.json()["results"]}
            assert {"CLASSICAL", "LATTICE", "HYBRID", "NONLATTICE", "CROSS_DUAL", "LATTICE_L1", "LATTICE_L5"}.issubset(bnames)

            # 9. A1 Lattice Emergency Mode activates standby HQC-192 (HQC-3) + SLH-DSA-SHA2-128s keys and runs Profiles 4 & 5
            em = await client.post(
                "/api/v1/policy/emergency/activate",
                headers=ph,
                json={"confirm_text": "ACTIVATE LATTICE EMERGENCY MODE", "reason": "Live HQC-3 failover test"},
            )
            assert em.status_code == 201, em.text
            assert em.json()["emergency_mode"] is True and em.json()["allowed_profile_ids"] == [4, 5]
            keys_b_after = (await client.get("/api/v1/keys/mine", headers=hb)).json()
            assert [k for k in keys_b_after if k["algorithm"] == "HQC-192" and k["status"] == "active"][0]["is_standby"] is False

            for pid, doc_type, years in [(4, "circular", 2), (5, "medical_report", 30)]:
                payload = f"QuillGate emergency failover payload profile={pid}\n".encode() * 6
                up = await client.post(
                    "/api/v1/documents",
                    headers=ha,
                    files={"file": (f"em{pid}.txt", io.BytesIO(payload), "text/plain")},
                    data={"title": f"Emergency Profile {pid}", "document_type": doc_type},
                )
                assert up.status_code == 201, up.text
                did = up.json()["id"]
                pr = await client.post(
                    f"/api/v1/documents/{did}/prepare",
                    headers=ha,
                    json={"recipient_institution_ids": [inst_b], "profile_id": pid, "shelf_life_years": years},
                )
                assert pr.status_code == 200, f"profile {pid}: {pr.text}"
                assert (await client.post(f"/api/v1/documents/{did}/send", headers=ha)).status_code == 200
                assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
                vr = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
                assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
                dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
                assert dl.status_code == 200 and dl.content == payload

