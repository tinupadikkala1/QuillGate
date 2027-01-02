"""backend/app/services/auth_service.py - registration, login, refresh rotation, and user management."""
import re
from datetime import timedelta
from typing import Any

from argon2 import PasswordHasher

from ..config import Settings
from ..core.clock import format_iso, utc_now, utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..core.permissions import permissions_for_role
from ..core.security import (
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
    make_password_hasher,
    validate_password_policy,
    verify_password,
)
from ..db.base import Database, Stmt
from .audit_service import AuditService


def _derive_slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    s = s[:40].strip("-")
    return s if len(s) >= 3 else f"inst-{s or 'org'}"


def shape_user_out(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "institution": {
            "id": row["institution_id"],
            "slug": row["institution_slug"],
            "name": row["institution_name"],
        },
        "institution_status": row["institution_status"],
        "email": row["email"],
        "display_name": row["display_name"],
        "role": row["role"],
        "officer_role": row["officer_role"],
        "is_active": bool(row["is_active"]),
        "last_login_at": row["last_login_at"],
        "permissions": permissions_for_role(row["role"]),
    }


class AuthService:
    """Identity, session, and password lifecycle service (C1, C2)."""

    def __init__(self, db: Database, settings: Settings, audit: AuditService) -> None:
        self.db = db
        self.settings = settings
        self.audit = audit
        if settings.app_env == "test":
            self.hasher: PasswordHasher = make_password_hasher(1, 8192, 1)
        else:
            self.hasher = make_password_hasher(3, 65536, 4)

    async def register_institution(
        self,
        *,
        name: str,
        slug: str | None,
        institution_type: str,
        contact_email: str,
        admin_display_name: str,
        admin_email: str,
        admin_password: str,
    ) -> dict[str, Any]:
        final_slug = (slug or _derive_slug(name)).strip().lower()
        if not re.fullmatch(r"[a-z0-9-]{3,40}", final_slug):
            raise ApiError("VALIDATION_ERROR", "Slug must be 3-40 lowercase letters, digits, or hyphens.")
        pw_err = validate_password_policy(admin_password, admin_email, self.settings.password_min_length)
        if pw_err:
            raise ApiError("VALIDATION_ERROR", pw_err)

        if await self.db.fetch_one("SELECT id FROM institutions WHERE slug = ?", (final_slug,)):
            raise ApiError("CONFLICT", "An institution with this slug already exists.", {"field": "slug"})
        if await self.db.fetch_one("SELECT id FROM users WHERE email = ?", (admin_email,)):
            raise ApiError("CONFLICT", "An account with this email already exists.", {"field": "admin_email"})

        now = utc_now_iso()
        inst_id = new_id()
        user_id = new_id()
        pw_hash = self.hasher.hash(admin_password)

        await self.db.batch(
            [
                Stmt(
                    "INSERT INTO institutions (id, slug, name, institution_type, contact_email, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                    (inst_id, final_slug, name.strip(), institution_type, contact_email.strip(), now),
                ),
                Stmt(
                    "INSERT INTO users (id, institution_id, email, display_name, password_hash, role, "
                    "officer_role, is_active, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 'inst_admin', NULL, 1, ?, ?)",
                    (user_id, inst_id, admin_email.strip(), admin_display_name.strip(), pw_hash, now, now),
                ),
                Stmt(
                    "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
                    "VALUES (?, '00000000-0000-4000-8000-000000000001', 'info', 'INSTITUTION_PENDING', ?, '{}', ?)",
                    (new_id(), f"New institution awaiting review: {name.strip()}", now),
                ),
            ]
        )
        await self.audit.append(
            "institution.registered",
            actor_user_id=user_id,
            actor_institution_id=inst_id,
            entity_type="institution",
            entity_id=inst_id,
            payload={"slug": final_slug, "name": name.strip()},
        )
        return {"institution_id": inst_id, "slug": final_slug, "status": "pending"}

    async def login(
        self,
        *,
        email: str,
        password: str,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Return (TokenResponse dict, raw_refresh_token)."""
        user = await self.db.fetch_one(
            "SELECT u.id, u.institution_id, u.email, u.display_name, u.password_hash, u.role, "
            "u.officer_role, u.is_active, u.failed_login_count, u.locked_until, u.last_login_at, u.must_change_password, "
            "i.slug AS institution_slug, i.name AS institution_name, i.status AS institution_status "
            "FROM users u JOIN institutions i ON i.id = u.institution_id WHERE u.email = ?",
            (email.strip(),),
        )
        now = utc_now()
        now_iso = format_iso(now)

        if user is None or not user["is_active"]:
            raise ApiError("INVALID_CREDENTIALS", "Invalid email or password.")

        if user["locked_until"] and user["locked_until"] > now_iso:
            raise ApiError(
                "ACCOUNT_LOCKED",
                "Account temporarily locked after too many failed sign-in attempts.",
                details={"locked_until": user["locked_until"]},
            )

        ok, needs_rehash = verify_password(self.hasher, user["password_hash"], password)
        if not ok:
            count = int(user["failed_login_count"]) + 1
            locked_until = None
            if count >= self.settings.login_max_failures:
                locked_until = format_iso(now + timedelta(minutes=self.settings.login_lock_minutes))
            await self.db.execute(
                "UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                (count, locked_until, now_iso, user["id"]),
            )
            await self.audit.append(
                "auth.account_locked" if locked_until else "auth.login_failed",
                actor_user_id=user["id"],
                actor_institution_id=user["institution_id"],
                entity_type="user",
                entity_id=user["id"],
                payload={"failed_count": count},
            )
            if locked_until:
                raise ApiError(
                    "ACCOUNT_LOCKED",
                    "Account temporarily locked after too many failed sign-in attempts.",
                    details={"locked_until": locked_until},
                )
            raise ApiError("INVALID_CREDENTIALS", "Invalid email or password.")

        if user["institution_status"] == "rejected":
            raise ApiError("INSTITUTION_NOT_APPROVED", "Your institution registration was rejected.")

        if needs_rehash:
            new_hash = self.hasher.hash(password)
            await self.db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user["id"]))

        raw_refresh, refresh_hash = generate_refresh_token()
        session_id = new_id()
        expires_at = format_iso(now + timedelta(days=self.settings.refresh_token_ttl_days))
        pwd_change = bool(user["must_change_password"])

        await self.db.batch(
            [
                Stmt(
                    "UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?",
                    (now_iso, now_iso, user["id"]),
                ),
                Stmt(
                    "INSERT INTO sessions (id, user_id, refresh_token_hash, issued_at, expires_at, user_agent, ip_address) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (session_id, user["id"], refresh_hash, now_iso, expires_at, user_agent, ip_address),
                ),
            ]
        )
        await self.audit.append(
            "auth.login_success",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="session",
            entity_id=session_id,
        )

        access_token, expires_in = create_access_token(
            secret_key=self.settings.secret_key,
            user_id=user["id"],
            institution_id=user["institution_id"],
            role=user["role"],
            session_id=session_id,
            ttl_minutes=self.settings.access_token_ttl_minutes,
            pwd_change=pwd_change,
        )
        user["last_login_at"] = now_iso
        return (
            {
                "access_token": access_token,
                "token_type": "bearer",
                "expires_in": expires_in,
                "pwd_change_required": pwd_change,
                "user": shape_user_out(user),
            },
            raw_refresh,
        )

    async def refresh(self, raw_refresh: str) -> tuple[dict[str, Any], str]:
        """Rotate refresh token; reuse of a revoked token revokes ALL user sessions."""
        digest = hash_refresh_token(raw_refresh)
        session = await self.db.fetch_one(
            "SELECT id, user_id, expires_at, revoked_at FROM sessions WHERE refresh_token_hash = ?",
            (digest,),
        )
        now = utc_now()
        now_iso = format_iso(now)
        if session is None:
            raise ApiError("UNAUTHENTICATED", "Invalid refresh token.")
        if session["revoked_at"] is not None:
            # Reuse detection: revoke all active sessions of this user
            await self.db.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now_iso, session["user_id"]),
            )
            raise ApiError("UNAUTHENTICATED", "Refresh token reuse detected. All sessions revoked.")
        if session["expires_at"] < now_iso:
            raise ApiError("UNAUTHENTICATED", "Refresh token expired.")

        user = await self.db.fetch_one(
            "SELECT u.id, u.institution_id, u.email, u.display_name, u.role, u.officer_role, "
            "u.is_active, u.last_login_at, u.must_change_password, i.slug AS institution_slug, i.name AS institution_name, "
            "i.status AS institution_status "
            "FROM users u JOIN institutions i ON i.id = u.institution_id WHERE u.id = ?",
            (session["user_id"],),
        )
        if user is None or not user["is_active"]:
            raise ApiError("UNAUTHENTICATED", "Account is inactive.")

        pwd_change = bool(user["must_change_password"])
        new_raw, new_digest = generate_refresh_token()
        new_sid = new_id()
        expires_at = format_iso(now + timedelta(days=self.settings.refresh_token_ttl_days))
        await self.db.batch(
            [
                Stmt("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now_iso, session["id"])),
                Stmt(
                    "INSERT INTO sessions (id, user_id, refresh_token_hash, issued_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                    (new_sid, user["id"], new_digest, now_iso, expires_at),
                ),
            ]
        )
        access_token, expires_in = create_access_token(
            secret_key=self.settings.secret_key,
            user_id=user["id"],
            institution_id=user["institution_id"],
            role=user["role"],
            session_id=new_sid,
            ttl_minutes=self.settings.access_token_ttl_minutes,
            pwd_change=pwd_change,
        )
        return (
            {
                "access_token": access_token,
                "token_type": "bearer",
                "expires_in": expires_in,
                "pwd_change_required": pwd_change,
                "user": shape_user_out(user),
            },
            new_raw,
        )

    async def logout(self, session_id: str, user_id: str, inst_id: str) -> None:
        now = utc_now_iso()
        await self.db.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now, session_id))
        await self.audit.append(
            "auth.logout",
            actor_user_id=user_id,
            actor_institution_id=inst_id,
            entity_type="session",
            entity_id=session_id,
        )

    async def change_password(
        self, *, user_id: str, inst_id: str, email: str, session_id: str, current_password: str, new_password: str
    ) -> None:
        row = await self.db.fetch_one("SELECT password_hash FROM users WHERE id = ?", (user_id,))
        if row is None or not verify_password(self.hasher, row["password_hash"], current_password)[0]:
            raise ApiError("INVALID_CREDENTIALS", "Current password is incorrect.")
        pw_err = validate_password_policy(new_password, email, self.settings.password_min_length)
        if pw_err:
            raise ApiError("VALIDATION_ERROR", pw_err)
        if current_password == new_password:
            raise ApiError("VALIDATION_ERROR", "New password must differ from current password.")
        now = utc_now_iso()
        new_hash = self.hasher.hash(new_password)
        await self.db.batch(
            [
                Stmt(
                    "UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?",
                    (new_hash, now, user_id),
                ),
                Stmt(
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id <> ? AND revoked_at IS NULL",
                    (now, user_id, session_id),
                ),
            ]
        )
        await self.audit.append(
            "auth.password_changed",
            actor_user_id=user_id,
            actor_institution_id=inst_id,
            entity_type="user",
            entity_id=user_id,
        )
