"""backend/scripts/bootstrap_platform.py - idempotent platform bootstrap (section 4.3)."""
import asyncio
import json

from pqdx_core.algorithms import build_registry
from pqdx_core.canonical import canonical_json
from pqdx_core.profiles import PROFILES, is_profile_enabled
from pqdx_core.risk import DEFAULT_MODEL
from pqdx_core.signing import ctx_policy, ctx_risk_model, sign_single

from app.cloud.factory import open_backends
from app.config import Settings
from app.core.clock import utc_now_iso
from app.core.ids import new_id
from app.core.security import make_password_hasher
from app.db.migrator import run_migrations
from app.services.audit_service import AuditService
from app.services.key_service import PLATFORM_INST_ID, KeyService
from app.services.key_vault import KeyVault


async def bootstrap(cfg: Settings | None = None, *, require_liboqs: bool = True) -> None:
    settings = cfg or Settings()
    for d in (
        settings.keystore_dir,
        settings.local_storage_dir,
        settings.draft_storage_dir,
        settings.bundle_storage_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)

    registry = build_registry(require_liboqs=require_liboqs, verify_baselines=require_liboqs)
    backends = await open_backends(settings)
    db = backends.db
    try:
        await run_migrations(db)
        audit = AuditService(db)
        vault = KeyVault(settings.keystore_dir, ttl_seconds=settings.key_unlock_ttl_seconds)
        key_svc = KeyService(db, settings, registry, vault, audit)
        now = utc_now_iso()

        # 1. Platform institution
        existing_inst = await db.fetch_one("SELECT id FROM institutions WHERE id = ?", (PLATFORM_INST_ID,))
        if existing_inst is None:
            await db.execute(
                "INSERT INTO institutions (id, slug, name, institution_type, contact_email, status, created_at, reviewed_at) "
                "VALUES (?, 'platform', 'PQDX Platform', 'platform', ?, 'approved', ?, ?)",
                (PLATFORM_INST_ID, settings.platform_admin_email, now, now),
            )

        # 2. Platform admin user
        admin_user = await db.fetch_one("SELECT id FROM users WHERE email = ?", (settings.platform_admin_email,))
        if admin_user is None:
            ph = make_password_hasher(1, 8192, 1) if settings.app_env == "test" else make_password_hasher(3, 65536, 4)
            admin_uid = new_id()
            await db.execute(
                "INSERT INTO users (id, institution_id, email, display_name, password_hash, role, is_active, last_login_at, created_at, updated_at) "
                "VALUES (?, ?, ?, 'Platform Administrator', ?, 'platform_admin', 1, ?, ?, ?)",
                (
                    admin_uid,
                    PLATFORM_INST_ID,
                    settings.platform_admin_email,
                    ph.hash(settings.platform_admin_password),
                    now,
                    now,
                    now,
                ),
            )
        else:
            admin_uid = str(admin_user["id"])

        # 3. Platform keys (admin_sig, tlog_sig, witness_sig, archive_sig if available)
        admin_alg = "ML-DSA-65" if "ML-DSA-65" in registry.enabled_sig_names() else "ECDSA-P256"
        for purpose, alg in (
            ("admin_sig", admin_alg),
            ("tlog_sig", admin_alg),
            ("witness_sig", admin_alg),
            ("archive_sig", "SLH-DSA-SHA2-128s"),
        ):
            existing_k = await db.fetch_one(
                "SELECT id, key_file_path FROM keys WHERE institution_id = ? AND purpose = ? AND status = 'active' LIMIT 1",
                (PLATFORM_INST_ID, purpose),
            )
            if existing_k is not None:
                vault.unlock_file(
                    scope="platform",
                    key_id=existing_k["id"],
                    rel_path=existing_k["key_file_path"],
                    passphrase=settings.platform_key_passphrase,
                    expires=False,
                )
                continue
            if purpose == "archive_sig" and alg not in registry.enabled_sig_names():
                print("Warning: SLH-DSA-SHA2-128s unavailable; skipping archive_sig (A2).")
                continue
            await key_svc.generate_key(
                institution_id=PLATFORM_INST_ID,
                institution_slug="platform",
                owner_user_id=None,
                created_by_user_id=admin_uid,
                purpose=purpose,
                algorithm=alg,
                passphrase=settings.platform_key_passphrase,
            )

        admin_key = await db.fetch_one(
            "SELECT id, algorithm FROM keys WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' LIMIT 1",
            (PLATFORM_INST_ID,),
        )
        assert admin_key is not None
        admin_sk = vault.get_secret("platform", admin_key["id"])

        # 4. Policy version 1
        existing_pol = await db.fetch_one("SELECT version FROM policies WHERE version = 1")
        if existing_pol is None:
            ek, es = registry.enabled_kem_names(), registry.enabled_sig_names()
            allowed = [pid for pid in sorted(PROFILES) if is_profile_enabled(pid, ek, es)[0]]
            default_pid = 2 if 2 in allowed else allowed[0]
            pol_doc = {
                "version": 1,
                "effective_from": now,
                "created_by_user_id": admin_uid,
                "allowed_profile_ids": allowed,
                "default_profile_id": default_pid,
                "min_rank": 10,
                "emergency_mode": 0,
                "lowered_min_rank": 0,
                "reason": "Initial platform policy",
            }
            pol_sig = sign_single(
                registry,
                admin_key["algorithm"],
                admin_sk,
                b"policy/v2",
                ctx_policy(1),
                canonical_json(pol_doc),
            )
            await db.execute(
                "INSERT INTO policies (version, effective_from, created_by_user_id, allowed_profile_ids_json, "
                "default_profile_id, min_rank, emergency_mode, lowered_min_rank, reason, document_json, "
                "signature_b64u, signing_key_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    1,
                    now,
                    admin_uid,
                    json.dumps(allowed),
                    default_pid,
                    10,
                    0,
                    0,
                    pol_doc["reason"],
                    canonical_json(pol_doc).decode("utf-8"),
                    pol_sig,
                    admin_key["id"],
                ),
            )

        # 5. Risk model version 1 (A10)
        existing_rm = await db.fetch_one("SELECT version FROM risk_models WHERE version = 1")
        if existing_rm is None:
            rm_sig = sign_single(
                registry,
                admin_key["algorithm"],
                admin_sk,
                b"risk-model/v2",
                ctx_risk_model(1),
                canonical_json(DEFAULT_MODEL),
            )
            await db.execute(
                "INSERT INTO risk_models (version, model_json, signature_b64u, signing_key_id, created_by_user_id, note, created_at) "
                "VALUES (1, ?, ?, ?, ?, 'Default Mosca assumptions', ?)",
                (
                    canonical_json(DEFAULT_MODEL).decode("utf-8"),
                    rm_sig,
                    admin_key["id"],
                    admin_uid,
                    now,
                ),
            )

        # 6. Initial status list
        existing_sl = await db.fetch_one("SELECT id FROM key_status_lists LIMIT 1")
        if existing_sl is None:
            await key_svc.issue_status_list()

        await audit.append(
            "platform.bootstrapped",
            actor_user_id=admin_uid,
            actor_institution_id=PLATFORM_INST_ID,
            entity_type="platform",
        )
        print("Bootstrap complete.")
    finally:
        await backends.close()


if __name__ == "__main__":
    asyncio.run(bootstrap())
