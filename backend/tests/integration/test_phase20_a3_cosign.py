"""Integration test for A3 interactive t-of-n officer co-signing workflow."""
import copy
import io
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from pqdx_core.bundle import verify_offline_bundle
from pqdx_core.canonical import canonical_json
from pqdx_core.profiles import get_profile
from pqdx_core.signing import ctx_cosign, sign_components
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    candidates = [
        Path.home() / "_oqs" / "lib" / "liboqs.so",
        Path("/usr/local/lib/liboqs.so"),
        Path("/usr/lib/liboqs.so"),
    ]
    env_dir = os.environ.get("OQS_INSTALL_PATH")
    if env_dir:
        candidates.insert(0, Path(env_dir) / "lib" / "liboqs.so")
    return any(p.exists() for p in candidates)


@pytest.mark.asyncio
async def test_a3_interactive_t_of_n_cosigning(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    prof_id = 3 if req_oqs else 1
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="d" * 64,
        sqlite_path=tmp_path / "a3.sqlite3",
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
            r_adm = await client.post("/api/v1/auth/login", json={"email": "admin@pqdx.local", "password": "ChangeMe-Admin-2026!"})
            hadm = {"Authorization": f"Bearer {r_adm.json()['access_token']}"}
            r_staff = await client.post("/api/v1/auth/login", json={"email": "staff@college-a.test", "password": DEMO_PASS})
            hstaff = {"Authorization": f"Bearer {r_staff.json()['access_token']}"}
            inst_a = r_staff.json()["user"]["institution"]["id"]
            r_reg = await client.post("/api/v1/auth/login", json={"email": "registrar@college-a.test", "password": DEMO_PASS})
            hreg = {"Authorization": f"Bearer {r_reg.json()['access_token']}"}
            r_dean = await client.post("/api/v1/auth/login", json={"email": "dean@college-a.test", "password": DEMO_PASS})
            hdean = {"Authorization": f"Bearer {r_dean.json()['access_token']}"}
            r_b = await client.post("/api/v1/auth/login", json={"email": "staff@hospital-b.test", "password": DEMO_PASS})
            hb = {"Authorization": f"Bearer {r_b.json()['access_token']}"}
            inst_b = r_b.json()["user"]["institution"]["id"]

            # Create 2-of-3 approval policy for degree_certificate at College A
            ap = await client.post(
                "/api/v1/approvals/policies",
                headers=hadm,
                json={
                    "institution_id": inst_a,
                    "document_type": "degree_certificate",
                    "threshold_t": 2,
                    "allowed_roles": ["Controller", "Dean", "Registrar"],
                },
            )
            assert ap.status_code == 201, ap.text

            # Unlock College A staff + Hospital B keys
            for hdr in (hstaff, hb):
                ks = (await client.get("/api/v1/keys/mine", headers=hdr)).json()
                kids = [k["id"] for k in ks if k["status"] == "active" and k["purpose"] in ("sig", "kem")]
                assert (await client.post("/api/v1/keys/unlock", headers=hdr, json={"key_ids": kids, "passphrase": DEMO_KEY_PASS})).status_code == 200

            # Generate & unlock dedicated officer_sig keys for Registrar and Dean (HYBRID: ECDSA-P256 + ML-DSA-65)
            for hdr in (hreg, hdean):
                okids: list[str] = []
                for alg in ("ECDSA-P256", "ML-DSA-65"):
                    gk = await client.post(
                        "/api/v1/keys/generate",
                        headers=hdr,
                        json={"purpose": "officer_sig", "algorithm": alg, "passphrase": DEMO_KEY_PASS},
                    )
                    assert gk.status_code == 201, gk.text
                    okids.append(gk.json()["id"])
                assert (await client.post("/api/v1/keys/unlock", headers=hdr, json={"key_ids": okids, "passphrase": DEMO_KEY_PASS})).status_code == 200

            payload = b"Official Degree Certificate requiring 2-of-3 approval\n" * 4
            up = await client.post(
                "/api/v1/documents",
                headers=hstaff,
                files={"file": ("degree.txt", io.BytesIO(payload), "text/plain")},
                data={"title": "A3 Degree", "document_type": "degree_certificate"},
            )
            did = up.json()["id"]
            pr = await client.post(
                f"/api/v1/documents/{did}/prepare",
                headers=hstaff,
                json={"recipient_institution_ids": [inst_b], "profile_id": prof_id, "shelf_life_years": 2},
            )
            assert pr.status_code == 200, pr.text
            assert pr.json()["approval_required"] is True
            assert pr.json()["document"]["status"] == "AWAITING_APPROVAL"

            # Sending before threshold met is blocked fail-closed
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=hstaff)).status_code == 409

            # Officer 1 (Registrar) co-signs -> still AWAITING_APPROVAL (1/2)
            s1 = await client.post(f"/api/v1/documents/{did}/approvals/sign", headers=hreg)
            assert s1.status_code == 201, s1.text
            assert s1.json()["status"] == "AWAITING_APPROVAL"
            assert s1.json()["threshold"]["distinct_roles"] == 1 and s1.json()["threshold"]["ok"] is False

            # Duplicate signature from same officer rejected
            dup = await client.post(f"/api/v1/documents/{did}/approvals/sign", headers=hreg)
            assert dup.status_code == 409

            # Officer 2 (Dean) co-signs -> transitions to READY (2/2)
            s2 = await client.post(f"/api/v1/documents/{did}/approvals/sign", headers=hdean)
            assert s2.status_code == 201, s2.text
            assert s2.json()["status"] == "READY"
            assert s2.json()["threshold"]["distinct_roles"] == 2 and s2.json()["threshold"]["ok"] is True

            # Now send succeeds, and Hospital B verifies (including CHK-09 cosignatures) & decrypts!
            assert (await client.post(f"/api/v1/documents/{did}/send", headers=hstaff)).status_code == 200
            assert (await client.post(f"/api/v1/documents/{did}/accept", headers=hb)).status_code == 200
            vr = await client.post(f"/api/v1/documents/{did}/verify", headers=hb)
            assert vr.status_code == 200 and vr.json()["overall"] == "verified", vr.text
            chk09 = next(c for c in vr.json()["checks"] if c["id"] == "CHK-09")
            assert chk09["status"] == "pass", chk09
            dl = await client.get(f"/api/v1/documents/{did}/plaintext", headers=hb)
            assert dl.status_code == 200 and dl.content == payload

            # E3: the exported bundle proves the approval offline (OFF-06), without the server's database
            bundle = (await client.get(f"/api/v1/documents/{did}/bundle", headers=hb)).json()
            anchor = (await client.get("/api/v1/public/trust-anchor")).json()

            def offline(b: dict[str, Any]) -> tuple[str, str]:
                verdict, checks, _ = verify_offline_bundle(app.state.registry, b, anchor, file_bytes=payload)
                return verdict, next(c.status for c in checks if c.id == "OFF-06")

            assert offline(bundle) == ("VERIFIED", "pass")
            officers = {c["officer_user_id"] for c in bundle["cosignatures"]}
            assert len(officers) == 2

            # One officer removed -> threshold no longer met
            missing = copy.deepcopy(bundle)
            drop = missing["cosignatures"][0]["officer_user_id"]
            missing["cosignatures"] = [c for c in missing["cosignatures"] if c["officer_user_id"] != drop]
            assert offline(missing) == ("NOT_VERIFIED", "fail")

            # Altered signature -> rejected
            forged = copy.deepcopy(bundle)
            forged["cosignatures"][0]["signature_b64u"] = forged["cosignatures"][1]["signature_b64u"]
            assert offline(forged) == ("NOT_VERIFIED", "fail")

            # A real signature by the ordinary institution key cannot stand in for an officer's
            vault = app.state.vault
            manifest = bundle["document"]["manifest"]
            staff_id = r_staff.json()["user"]["id"]
            prof = get_profile(prof_id)
            fake_uid, fake_role = drop, next(c["officer_role"] for c in bundle["cosignatures"] if c["officer_user_id"] == drop)
            comps = sign_components(
                app.state.registry,
                prof,
                [(kid, vault.get_secret(staff_id, kid)) for kid in manifest["sender"]["key_ids"]],
                b"cosign/v2",
                ctx_cosign(manifest["approval"]["policy_id"], fake_role, fake_uid, prof_id, did),
                canonical_json(manifest),
            )
            impostor = copy.deepcopy(missing)
            impostor["cosignatures"] += [
                {
                    "approval_policy_id": manifest["approval"]["policy_id"],
                    "officer_user_id": fake_uid,
                    "officer_role": fake_role,
                    "component_index": c.component_index,
                    "algorithm": c.algorithm,
                    "key_id": c.key_id,
                    "signature_b64u": c.signature_b64u,
                }
                for c in comps
            ]
            assert offline(impostor) == ("NOT_VERIFIED", "fail")
