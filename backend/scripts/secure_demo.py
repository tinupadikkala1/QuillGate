"""backend/scripts/secure_demo.py - replace the public demo passwords with private random ones.

The passwords in seed_demo.py are public in the repository. This gives every account that still uses
one its own password, and re-locks key files that still open with the public passphrase. The new ones
are saved first, in a file only you can read, so an interrupted run can simply be started again.
"""
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from pqdx_core.keyfile import InvalidPassphrase, decrypt_keyfile, encrypt_keyfile

from app.cloud.factory import open_backends
from app.config import Settings
from app.core.clock import utc_now_iso
from app.core.security import make_password_hasher, verify_password
from app.db.base import Stmt
from app.services.audit_service import AuditService
from app.services.key_service import PLATFORM_INST_ID
from scripts.seed_demo import DEMO_KEY_PASS, DEMO_PASS

PUBLIC_PASSWORDS = (DEMO_PASS, str(Settings.model_fields["platform_admin_password"].default))
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # without look-alikes such as l, 1, o and 0


def new_secret() -> str:
    """Four groups of four, about 79 bits, with at least one letter and one digit."""
    while True:
        s = "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))
        if any(c.isdigit() for c in s) and any(c.isalpha() for c in s):
            return s


def _write_private(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".new")
    tmp.unlink(missing_ok=True)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(path)


def _load(path: Path) -> dict[str, str]:
    """Read back 'name<spaces>secret' lines."""
    if not path.exists():
        return {}
    pairs = (ln.split() for ln in path.read_text(encoding="utf-8").splitlines() if not ln.startswith("#"))
    return {p[0]: p[1] for p in pairs if len(p) == 2}


def _save(path: Path, accounts: dict[str, str], keys: dict[str, str]) -> None:
    lines = ["# QuillGate passwords. Keep this file private and never upload it.", "#", "# Sign in with:"]
    lines += [f"{k:<34} {v}" for k, v in accounts.items()]
    lines += ["#", "# Passphrase to unlock each institution's keys:"]
    lines += [f"{k:<34} {v}" for k, v in keys.items()]
    _write_private(path, "\n".join(lines) + "\n")


async def secure(out: Path, cfg: Settings | None = None) -> tuple[int, int]:
    """Return how many accounts and key files were changed."""
    settings = cfg or Settings()
    hasher = make_password_hasher(1, 8192, 1) if settings.app_env == "test" else make_password_hasher(3, 65536, 4)
    backends = await open_backends(settings)
    db = backends.db
    try:
        known = _load(out)
        users = await db.fetch_all("SELECT id, institution_id, email, password_hash FROM users ORDER BY email")
        public = [
            u for u in users if any(verify_password(hasher, u["password_hash"], p)[0] for p in PUBLIC_PASSWORDS)
        ]
        key_rows = await db.fetch_all(
            "SELECT k.key_file_path, i.slug FROM keys k JOIN institutions i ON i.id = k.institution_id "
            "WHERE k.institution_id <> ? ORDER BY i.slug",
            (PLATFORM_INST_ID,),
        )
        relock: list[tuple[str, Path, dict[str, Any], bytes]] = []
        for row in key_rows:
            path = settings.keystore_dir / row["key_file_path"]
            doc = json.loads(path.read_text(encoding="utf-8"))
            try:
                relock.append((row["slug"], path, doc, decrypt_keyfile(doc, DEMO_KEY_PASS)))
            except InvalidPassphrase:
                continue  # already private

        accounts = {k: v for k, v in known.items() if "@" in k}
        keys = {k: v for k, v in known.items() if "@" not in k}
        for u in public:
            accounts.setdefault(u["email"], new_secret())
        for slug, *_ in relock:
            keys.setdefault(slug, new_secret())
        if public or relock:
            _save(out, accounts, keys)

        for slug, path, doc, secret in relock:
            kdf = doc["kdf"]
            locked = encrypt_keyfile(
                secret,
                keys[slug],
                doc["key_id"],
                doc["algorithm"],
                doc["purpose"],
                time_cost=kdf["time_cost"],
                memory_kib=kdf["memory_kib"],
                parallelism=kdf["parallelism"],
            )
            if decrypt_keyfile(locked, keys[slug]) != secret:
                raise RuntimeError("a re-locked key file did not open again; nothing was overwritten")
            _write_private(path, json.dumps(locked, indent=2))

        audit = AuditService(db)
        for u in public:
            now = utc_now_iso()
            await db.batch(
                [
                    Stmt(
                        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                        (hasher.hash(accounts[u["email"]]), now, u["id"]),
                    ),
                    Stmt("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (now, u["id"])),
                ]
            )
            await audit.append(
                "auth.password_changed",
                actor_user_id=u["id"],
                actor_institution_id=u["institution_id"],
                entity_type="user",
                entity_id=u["id"],
                payload={"reason": "public_demo_password_replaced"},
            )
        return len(public), len(relock)
    finally:
        await backends.close()


if __name__ == "__main__":
    target = Path(sys.argv[1]).resolve()
    n_accounts, n_keys = asyncio.run(secure(target))
    print(f"Replaced {n_accounts} public passwords and re-locked {n_keys} key files.")
    if n_accounts or n_keys:
        print(f"The new ones are in {target}")
