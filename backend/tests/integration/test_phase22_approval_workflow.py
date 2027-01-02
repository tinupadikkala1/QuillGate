"""A3 approval workflow behind the site's screens: rules, officer inbox, signing and rejecting."""
import io
import sys
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.config import Settings
from app.main import create_app
from scripts.bootstrap_platform import bootstrap
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS, seed

API = "/api/v1"


@pytest.mark.asyncio
async def test_approval_rules_inbox_and_rejection(tmp_path: Path) -> None:
    cfg = Settings(
        app_env="test",
        secret_key="w" * 64,
        sqlite_path=tmp_path / "p22.sqlite3",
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

            async def login(email: str) -> tuple[dict[str, str], dict[str, Any]]:
                r = await client.post(f"{API}/auth/login", json={"email": email, "password": DEMO_PASS})
                assert r.status_code == 200, r.text
                return {"Authorization": f"Bearer {r.json()['access_token']}"}, r.json()["user"]

            admin, _ = await login("admin@college-a.test")
            staff, _ = await login("staff@college-a.test")
            registrar, _ = await login("registrar@college-a.test")
            dean, dean_user = await login("dean@college-a.test")
            other, _ = await login("registrar@university-c.test")
            hospital, hospital_user = await login("staff@hospital-b.test")

            async def rule(h: dict[str, str], t: int, roles: list[str], doc_type: str = "transcript") -> Any:
                return await client.post(
                    f"{API}/approvals/policies",
                    headers=h,
                    json={"document_type": doc_type, "threshold_t": t, "allowed_roles": roles},
                )

            # Only an institution's own admin sets its rules, and a rule must be possible to satisfy
            assert (await rule(staff, 1, ["Dean"])).status_code == 403
            assert (await rule(admin, 3, ["Dean", "Registrar"])).status_code == 422
            assert (await rule(admin, 1, ["Wizard"])).status_code == 422
            assert (await rule(admin, 1, ["Dean"], "not_a_type")).status_code == 422
            old = await rule(admin, 1, ["Dean"])
            assert old.status_code == 201, old.text
            new = await rule(admin, 2, ["Dean", "Registrar", "Controller"])
            listed = (await client.get(f"{API}/approvals/policies", headers=admin)).json()
            assert [(p["version"], p["is_active"]) for p in listed["items"]] == [(2, True), (1, False)]
            assert {r["role"]: r["officers"] for r in listed["officer_roles"]} == {"Registrar": 1, "Dean": 1, "Controller": 1}

            keys = (await client.get(f"{API}/keys/mine", headers=staff)).json()
            kids = [k["id"] for k in keys if k["status"] == "active" and k["purpose"] == "sig"]
            await client.post(f"{API}/keys/unlock", headers=staff, json={"key_ids": kids, "passphrase": DEMO_KEY_PASS})
            up = await client.post(
                f"{API}/documents",
                headers=staff,
                files={"file": ("t.txt", io.BytesIO(b"transcript"), "text/plain")},
                data={"title": "Transcript 1", "document_type": "transcript"},
            )
            did = up.json()["id"]

            async def prepare() -> str:
                r = await client.post(
                    f"{API}/documents/{did}/prepare",
                    headers=staff,
                    json={"recipient_institution_ids": [hospital_user["institution"]["id"]], "profile_id": 1},
                )
                assert r.status_code == 200 and r.json()["approval_required"] is True, r.text
                h: str = r.json()["manifest_hash_hex"]
                return h

            async def mine(h: dict[str, str]) -> dict[str, Any]:
                r = await client.get(f"{API}/approvals/mine", headers=h)
                assert r.status_code == 200, r.text
                b: dict[str, Any] = r.json()
                return b

            first_hash = await prepare()

            # The officer sees what they would sign, and which of their own keys are needed
            item = (await mine(dean))["pending"][0]
            assert item["document_id"] == did and item["manifest_hash_hex"] == first_hash
            assert item["recipients"] == [hospital_user["institution"]["name"]]
            assert item["my_keys"] == [{"algorithm": "ECDSA-P256", "key_id": None, "unlocked": False}]
            assert (await mine(other))["pending"] == []  # another institution's officer sees nothing
            assert (await client.get(f"{API}/approvals/mine", headers=staff)).status_code == 403

            for h in (registrar, dean):
                k = await client.post(
                    f"{API}/keys/generate",
                    headers=h,
                    json={"purpose": "officer_sig", "algorithm": "ECDSA-P256", "passphrase": DEMO_KEY_PASS},
                )
                un = await client.post(
                    f"{API}/keys/unlock", headers=h, json={"key_ids": [k.json()["id"]], "passphrase": DEMO_KEY_PASS}
                )
                assert un.status_code == 200, un.text

            async def sign(h: dict[str, str], manifest_hash: str) -> Any:
                return await client.post(
                    f"{API}/documents/{did}/approvals/sign", headers=h, json={"manifest_hash_hex": manifest_hash}
                )

            async def reject(h: dict[str, str], manifest_hash: str) -> Any:
                return await client.post(
                    f"{API}/documents/{did}/approvals/reject",
                    headers=h,
                    json={"reason": "Wrong student name", "manifest_hash_hex": manifest_hash},
                )

            assert (await sign(registrar, first_hash)).status_code == 201
            assert (await reject(registrar, first_hash)).status_code == 409  # one decision per officer
            assert (await reject(other, first_hash)).status_code == 404
            assert (await reject(dean, first_hash)).status_code == 201

            # Rejection sends the document back, drops collected signatures and tells the sender why
            state = (await client.get(f"{API}/documents/{did}/approvals", headers=staff)).json()
            assert state["status"] == "UPLOADED" and state["approval"] is None
            assert [(i["status"], i["officer_name"], i["reject_reason"]) for i in state["items"]] == [
                ("REJECTED", dean_user["display_name"], "Wrong student name")
            ]
            left = await app.state.db.fetch_one(
                "SELECT COUNT(*) AS n FROM document_signatures WHERE document_id = ? AND kind = 'cosign'", (did,)
            )
            assert left is not None and left["n"] == 0
            alerts = (await client.get(f"{API}/alerts", headers=staff)).json()["items"]
            assert any(a["kind"] == "APPROVAL_REJECTED" and "Wrong student name" in a["message"] for a in alerts)
            assert (await client.post(f"{API}/documents/{did}/send", headers=staff)).status_code == 409

            # After preparing again, a decision about the old version is refused; the new one goes through
            second_hash = await prepare()
            assert (await sign(dean, first_hash)).status_code == 409
            assert (await sign(registrar, second_hash)).status_code == 201
            done = await sign(dean, second_hash)
            assert done.status_code == 201 and done.json()["status"] == "READY"
            after = await mine(dean)
            assert after["pending"] == [] and [h["status"] for h in after["history"]] == ["SIGNED"]
            assert (await client.post(f"{API}/documents/{did}/send", headers=staff)).status_code == 200

            # The recipient can see that roles signed, but not the sender's internal staff details
            seen = (await client.get(f"{API}/documents/{did}/approvals", headers=hospital)).json()
            assert seen["threshold"]["ok"] is True and {i["officer_name"] for i in seen["items"]} == {None}

            # Turning a rule off must not bring the replaced version back
            off = await client.put(f"{API}/approvals/policies/{new.json()['id']}/deactivate", headers=admin)
            assert off.status_code == 200 and off.json()["is_active"] is False
            again = await client.put(f"{API}/approvals/policies/{new.json()['id']}/deactivate", headers=admin)
            assert again.status_code == 409
            listed = (await client.get(f"{API}/approvals/policies", headers=admin)).json()
            assert not any(p["is_active"] for p in listed["items"])
