"""backend/app/core/security.py - Argon2id passwords, HS256 JWTs, opaque refresh tokens (7.1)."""
import hashlib
import secrets
from datetime import timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from .clock import utc_now


def make_password_hasher(
    time_cost: int = 3, memory_cost: int = 65536, parallelism: int = 4
) -> PasswordHasher:
    return PasswordHasher(
        time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism
    )


def verify_password(hasher: PasswordHasher, password_hash: str, password: str) -> tuple[bool, bool]:
    """Return (ok, needs_rehash)."""
    try:
        hasher.verify(password_hash, password)
        return True, hasher.check_needs_rehash(password_hash)
    except (VerifyMismatchError, ValueError):
        return False, False


def validate_password_policy(password: str, email: str, min_length: int = 12) -> str | None:
    """Return error message if password violates policy, else None."""
    if len(password) < min_length:
        return f"Password must be at least {min_length} characters."
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Password must contain at least one letter and one digit."
    local = email.split("@", 1)[0].lower()
    if local and password.lower() == local:
        return "Password must not equal your email username."
    return None


def create_access_token(
    *,
    secret_key: str,
    user_id: str,
    institution_id: str,
    role: str,
    session_id: str,
    ttl_minutes: int,
    pwd_change: bool = False,
) -> tuple[str, int]:
    """Return (jwt_token, expires_in_seconds)."""
    now = utc_now()
    expires_in = ttl_minutes * 60
    exp = now + timedelta(seconds=expires_in)
    payload = {
        "sub": user_id,
        "inst": institution_id,
        "role": role,
        "pwd_change": pwd_change,
        "jti": session_id,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, secret_key, algorithm="HS256")
    return token, expires_in


def decode_access_token(secret_key: str, token: str) -> dict[str, Any]:
    """Decode and validate an HS256 access token strictly."""
    return dict(
        jwt.decode(
            token,
            secret_key,
            algorithms=["HS256"],
            options={"require": ["sub", "exp", "iat", "jti"]},
            leeway=5,
        )
    )


def generate_refresh_token() -> tuple[str, str]:
    """Return (raw_token_b64u, sha256_hex)."""
    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, digest


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
