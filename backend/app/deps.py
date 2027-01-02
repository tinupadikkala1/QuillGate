"""backend/app/deps.py - FastAPI dependencies for auth, RBAC, and app state."""
from typing import Any, Callable

from fastapi import Depends, Request
from pqdx_core.algorithms import AlgorithmRegistry

from .config import Settings
from .core.clock import utc_now_iso
from .core.errors import ApiError
from .core.permissions import has_permission, permissions_for_role
from .core.security import decode_access_token
from .db.base import Database
from .services.audit_service import AuditService
from .services.key_vault import KeyVault
from .storage.base import ObjectStorage


def get_settings(request: Request) -> Settings:
    return request.app.state.settings  # type: ignore[no-any-return]


def get_db(request: Request) -> Database:
    return request.app.state.db  # type: ignore[no-any-return]


def get_storage(request: Request) -> ObjectStorage:
    return request.app.state.storage  # type: ignore[no-any-return]


def get_vault(request: Request) -> KeyVault:
    return request.app.state.vault  # type: ignore[no-any-return]


def get_audit(request: Request) -> AuditService:
    return request.app.state.audit  # type: ignore[no-any-return]


def get_registry(request: Request) -> AlgorithmRegistry:
    return request.app.state.registry  # type: ignore[no-any-return]


async def get_session_user(request: Request) -> dict[str, Any]:
    """Authenticate Bearer JWT, verify active user and unrevoked session.

    Use only for the routes open before a forced password change; others use get_current_user.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise ApiError("UNAUTHENTICATED", "Sign in to continue.")
    token = auth_header[7:].strip()
    settings: Settings = request.app.state.settings
    try:
        claims = decode_access_token(settings.secret_key, token)
    except Exception as exc:
        raise ApiError("UNAUTHENTICATED", "Invalid or expired session token.") from exc

    db: Database = request.app.state.db
    session = await db.fetch_one(
        "SELECT id, user_id, expires_at, revoked_at FROM sessions WHERE id = ?",
        (claims["jti"],),
    )
    if (
        session is None
        or session["revoked_at"] is not None
        or session["expires_at"] < utc_now_iso()
        or session["user_id"] != claims["sub"]
    ):
        raise ApiError("UNAUTHENTICATED", "Session has been revoked or expired.")

    user = await db.fetch_one(
        "SELECT u.id, u.institution_id, u.email, u.display_name, u.role, u.officer_role, "
        "u.is_active, u.last_login_at, u.must_change_password, i.slug AS institution_slug, i.name AS institution_name, "
        "i.status AS institution_status "
        "FROM users u JOIN institutions i ON i.id = u.institution_id WHERE u.id = ?",
        (claims["sub"],),
    )
    if user is None or not user["is_active"]:
        raise ApiError("UNAUTHENTICATED", "User account is inactive.")

    user["session_id"] = claims["jti"]
    user["pwd_change_required"] = bool(user["must_change_password"])
    user["permissions"] = permissions_for_role(user["role"])
    return user


async def get_current_user(user: dict[str, Any] = Depends(get_session_user)) -> dict[str, Any]:
    """Authenticated user who is not still on an initial password set by someone else (C2)."""
    if user["pwd_change_required"]:
        raise ApiError(
            "FORBIDDEN",
            "Change your initial password before continuing.",
            details={"reason": "password_change_required"},
        )
    return user


def require(permission: str, *, allow_unapproved: bool = False) -> Callable[..., Any]:
    """Dependency enforcing RBAC permission and approved-institution rules."""

    async def _checker(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not has_permission(user["role"], permission):
            raise ApiError("FORBIDDEN", f"Missing required permission: {permission}")
        if not allow_unapproved and user["institution_status"] != "approved":
            raise ApiError(
                "INSTITUTION_NOT_APPROVED",
                "Your institution must be approved before performing this action.",
                details={"institution_status": user["institution_status"]},
            )
        return user

    return _checker
