"""Live integration tests for R5: Hash-based Privacy-Preserving Predicate Disclosure (pqdx-disclosure/2)."""
from __future__ import annotations

import copy
import json
import os
import re
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed


def _liboqs_present() -> bool:
    return Path("/home/user/_oqs/lib/liboqs.so").exists() or bool(os.environ.get("OQS_INSTALL_PATH"))


@pytest.mark.asyncio
async def test_r5_predicate_disclosure_zero_leakage_and_tamper(tmp_path: Path) -> None:
    req_oqs = _liboqs_present()
    cfg = Settings(
        app_env="test",
        demo_mode=True,
        secret_key="c" * 64,
        sqlite_path=tmp_path / "r5.sqlite3",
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

            # Issue record with hidden exact values gpa=385, age=24 and pre-declared predicates
            iss = await client.post(
                "/api/v1/privacy/predicates/issue",
                headers=h,
                json={
                    "schema_id": "pqdx.degree.v1",
                    "fields": [{"name": "gpa", "value": 385}, {"name": "age", "value": 24}],
                    "predicates": [
                        {"field": "gpa", "op": ">=", "threshold": 350},
                        {"field": "age", "op": ">=", "threshold": 21},
                        {"field": "gpa", "op": ">=", "threshold": 400},
                    ],
                    "pad_to": 8,
                },
            )
            assert iss.status_code == 201, iss.text
            ij = iss.json()
            if req_oqs:
                assert ij["issuer_signature"]["algorithm"] == "ML-DSA-65"
            pred_map = {p["name"]: p["value"] for p in ij["available_predicates"]}
            assert pred_map["_pred:gpa>=350"] is True
            assert pred_map["_pred:age>=21"] is True
            assert pred_map["_pred:gpa>=400"] is False

            # Export pqdx-disclosure/2 revealing ONLY gpa >= 350
            disc = await client.post(
                "/api/v1/privacy/predicates/disclose",
                headers=h,
                json={
                    "record_header": ij["record_header"],
                    "record_content": ij["record_content"],
                    "issuer_signature": ij["issuer_signature"],
                    "reveal_predicate_names": ["_pred:gpa>=350"],
                },
            )
            assert disc.status_code == 200, disc.text
            bundle = disc.json()
            assert bundle["format"] == "pqdx-disclosure/2"
            assert bundle["hidden_leaf_count"] == 7
            # Exact secret values 385 and 24 must NOT appear anywhere in disclosed predicates
            # (checking revealed_predicates avoids random digit hits inside the 3.3 KB ML-DSA-65 signature)
            revealed_json = json.dumps(bundle["revealed_predicates"])
            # As a value of its own: the same digits can turn up inside a random salt or hash
            assert not re.search(r"(?<![\w-])385(?![\w-])", revealed_json)
            assert '"age"' not in revealed_json
            assert len(bundle["revealed_predicates"]) == 1
            assert bundle["revealed_predicates"][0]["name"] == "_pred:gpa>=350"
            assert bundle["revealed_predicates"][0]["value"] is True

            # Public verification (no auth header!) must succeed
            ver = await client.post("/api/v1/privacy/predicates/verify", json={"bundle": bundle})
            assert ver.status_code == 200 and ver.json()["valid"] is True, ver.text

            # Tampering with disclosed boolean value must fail Merkle verification
            tampered = copy.deepcopy(bundle)
            tampered["revealed_predicates"][0]["value"] = False
            bad = await client.post("/api/v1/privacy/predicates/verify", json={"bundle": tampered})
            assert bad.status_code == 200 and bad.json()["valid"] is False
            assert bad.json()["merkle_valid"] is False
