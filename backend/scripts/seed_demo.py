"""backend/scripts/seed_demo.py - idempotent demo data seed (section 4.3)."""
import asyncio

from pqdx_core.algorithms import build_registry

from app.cloud.factory import open_backends
from app.config import Settings
from app.core.clock import utc_now_iso
from app.core.ids import new_id
from app.core.security import make_password_hasher
from app.services.audit_service import AuditService
from app.services.key_service import PLATFORM_INST_ID, KeyService
from app.services.key_vault import KeyVault

DEMO_PASS = "Demo-Pass-2026!"
DEMO_KEY_PASS = "demo-key-passphrase"

DEMO_ORGS = [
    (
        "college-a",
        "Government College A",
        "college",
        [
            ("admin@college-a.test", "College A Admin", "inst_admin", None),
            ("staff@college-a.test", "College A Staff", "staff", None),
            ("registrar@college-a.test", "College A Registrar", "officer", "Registrar"),
            ("dean@college-a.test", "College A Dean", "officer", "Dean"),
            ("controller@college-a.test", "College A Controller", "officer", "Controller"),
            ("auditor@college-a.test", "College A Auditor", "auditor", None),
        ],
    ),
    (
        "hospital-b",
        "City Hospital B",
        "hospital",
        [
            ("admin@hospital-b.test", "Hospital B Admin", "inst_admin", None),
            ("staff@hospital-b.test", "Hospital B Staff", "staff", None),
            ("auditor@hospital-b.test", "Hospital B Auditor", "auditor", None),
        ],
    ),
    (
        "university-c",
        "State University C",
        "university",
        [
            ("admin@university-c.test", "University C Admin", "inst_admin", None),
            ("staff@university-c.test", "University C Staff", "staff", None),
            ("registrar@university-c.test", "University C Registrar", "officer", "Registrar"),
            ("controller@university-c.test", "University C Controller", "officer", "Controller"),
        ],
    ),
]


async def seed(cfg: Settings | None = None, *, require_liboqs: bool = True) -> None:
    settings = cfg or Settings()
    if not settings.demo_mode:
        raise RuntimeError("DEMO_MODE must be true to run seed_demo.py")

    registry = build_registry(require_liboqs=require_liboqs, verify_baselines=require_liboqs)
    backends = await open_backends(settings)
    db = backends.db
    try:
        audit = AuditService(db)
        vault = KeyVault(settings.keystore_dir, ttl_seconds=settings.key_unlock_ttl_seconds)
        key_svc = KeyService(db, settings, registry, vault, audit)
        now = utc_now_iso()
        ph = make_password_hasher(1, 8192, 1) if settings.app_env == "test" else make_password_hasher(3, 65536, 4)

        # Unlock platform keys
        for pk in await db.fetch_all(
            "SELECT id, key_file_path FROM keys WHERE institution_id = ? AND status = 'active'",
            (PLATFORM_INST_ID,),
        ):
            vault.unlock_file(
                scope="platform",
                key_id=pk["id"],
                rel_path=pk["key_file_path"],
                passphrase=settings.platform_key_passphrase,
                expires=False,
            )

        org_ids: dict[str, str] = {}
        for slug, name, inst_type, users in DEMO_ORGS:
            row = await db.fetch_one("SELECT id FROM institutions WHERE slug = ?", (slug,))
            if row is None:
                inst_id = new_id()
                await db.execute(
                    "INSERT INTO institutions (id, slug, name, institution_type, contact_email, status, created_at, reviewed_at) "
                    "VALUES (?, ?, ?, ?, ?, 'approved', ?, ?)",
                    (inst_id, slug, name, inst_type, f"contact@{slug}.test", now, now),
                )
            else:
                inst_id = str(row["id"])
            org_ids[slug] = inst_id

            for email, disp, role, off_role in users:
                if await db.fetch_one("SELECT id FROM users WHERE email = ?", (email,)) is None:
                    await db.execute(
                        "INSERT INTO users (id, institution_id, email, display_name, password_hash, role, officer_role, "
                        "is_active, last_login_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
                        (new_id(), inst_id, email, disp, ph.hash(DEMO_PASS), role, off_role, now, now, now),
                    )

            # Generate baseline keys for enabled algorithms
            ek = set(registry.enabled_kem_names())
            es = set(registry.enabled_sig_names())
            for alg in ("X25519", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
                if alg not in ek:
                    continue
                exists = await db.fetch_one(
                    "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'kem' AND algorithm = ? AND status = 'active'",
                    (inst_id, alg),
                )
                if exists is None:
                    await key_svc.generate_key(
                        institution_id=inst_id,
                        institution_slug=slug,
                        owner_user_id=None,
                        created_by_user_id=None,
                        purpose="kem",
                        algorithm=alg,
                        passphrase=DEMO_KEY_PASS,
                    )
            for alg in ("ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
                if alg not in es:
                    continue
                exists = await db.fetch_one(
                    "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'sig' AND algorithm = ? AND status = 'active'",
                    (inst_id, alg),
                )
                if exists is None:
                    await key_svc.generate_key(
                        institution_id=inst_id,
                        institution_slug=slug,
                        owner_user_id=None,
                        created_by_user_id=None,
                        purpose="sig",
                        algorithm=alg,
                        passphrase=DEMO_KEY_PASS,
                    )
            for purpose, alg in (("kem", "HQC-192"), ("sig", "SLH-DSA-SHA2-128s")):
                pool = ek if purpose == "kem" else es
                if alg not in pool:
                    continue
                exists = await db.fetch_one(
                    "SELECT id FROM keys WHERE institution_id = ? AND purpose = ? AND algorithm = ? AND status = 'active'",
                    (inst_id, purpose, alg),
                )
                if exists is None:
                    await key_svc.generate_key(
                        institution_id=inst_id,
                        institution_slug=slug,
                        owner_user_id=None,
                        created_by_user_id=None,
                        purpose=purpose,
                        algorithm=alg,
                        passphrase=DEMO_KEY_PASS,
                        is_standby=True,
                    )

        # Allow all ordered pairs among demo institutions
        admin_row = await db.fetch_one(
            "SELECT id FROM users WHERE role = 'platform_admin' LIMIT 1"
        )
        admin_uid = str(admin_row["id"]) if admin_row else ""
        ids = list(org_ids.values())
        for a in ids:
            for b in ids:
                if a == b:
                    continue
                await db.execute(
                    "INSERT INTO send_permissions (sender_institution_id, recipient_institution_id, allowed, updated_by_user_id, updated_at) "
                    "VALUES (?, ?, 1, ?, ?) "
                    "ON CONFLICT(sender_institution_id, recipient_institution_id) DO UPDATE SET allowed = 1",
                    (a, b, admin_uid, now),
                )

        await key_svc.issue_status_list()
        await audit.append("demo.seeded", actor_institution_id=PLATFORM_INST_ID, entity_type="demo")
        print("Demo seed complete.")
    finally:
        await backends.close()


if __name__ == "__main__":
    asyncio.run(seed())
