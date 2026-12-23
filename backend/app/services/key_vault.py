"""backend/app/services/key_vault.py - passphrase-protected keyfile access and TTL unlock cache."""
import json
import os
import stat
from datetime import datetime, timedelta
from pathlib import Path

from pqdx_core.keyfile import InvalidPassphrase, KeyfileError, decrypt_keyfile

from ..core.clock import format_iso, utc_now
from ..core.errors import ApiError, KeyLockedError


class KeyVault:
    """In-memory cache of unlocked private keys with per-user scopes and TTL."""

    def __init__(self, keystore_dir: Path | str, ttl_seconds: int = 900) -> None:
        self.keystore_dir = Path(keystore_dir).resolve()
        self.ttl_seconds = ttl_seconds
        self._cache: dict[tuple[str, str], tuple[bytes, datetime | None]] = {}
        self._failures: dict[tuple[str, str], list[datetime]] = {}

    def _resolve_keyfile(self, rel_path: str) -> Path:
        target = (self.keystore_dir / rel_path).resolve()
        if self.keystore_dir not in target.parents:
            raise ApiError("INTERNAL_ERROR", "Invalid key file path.")
        if not target.exists():
            raise ApiError("NOT_FOUND", "Key file not found.")
        mode = stat.S_IMODE(os.stat(target).st_mode)
        if mode & 0o077:
            raise ApiError("KEYFILE_PERMISSIONS", "Key file permissions are too open (must be 0600).")
        return target

    def unlock_file(
        self,
        *,
        scope: str,
        key_id: str,
        rel_path: str,
        passphrase: str,
        expires: bool = True,
    ) -> str | None:
        """Decrypt a key file into memory with brute-force throttling."""
        now = utc_now()
        f_key = (scope, key_id)
        recent = [t for t in self._failures.get(f_key, []) if (now - t).total_seconds() < 600]
        if len(recent) >= 5:
            raise ApiError("KEY_UNLOCK_THROTTLED", "Too many failed unlock attempts. Try again later.")

        target = self._resolve_keyfile(rel_path)
        try:
            doc = json.loads(target.read_text(encoding="utf-8"))
            secret = decrypt_keyfile(doc, passphrase)
        except InvalidPassphrase as exc:
            recent.append(now)
            self._failures[f_key] = recent
            raise ApiError("INVALID_PASSPHRASE", "Wrong passphrase or modified key file.") from exc
        except (KeyfileError, json.JSONDecodeError) as exc:
            raise ApiError("INTERNAL_ERROR", f"Malformed key file: {exc}") from exc

        self._failures.pop(f_key, None)
        exp_dt = now + timedelta(seconds=self.ttl_seconds) if expires else None
        self._cache[(scope, key_id)] = (secret, exp_dt)
        return format_iso(exp_dt) if exp_dt is not None else None

    def get_secret(self, scope: str, key_id: str) -> bytes:
        entry = self._cache.get((scope, key_id))
        if entry is None:
            raise KeyLockedError([key_id])
        secret, exp_dt = entry
        if exp_dt is not None and utc_now() >= exp_dt:
            self._cache.pop((scope, key_id), None)
            raise KeyLockedError([key_id])
        return secret

    def lock(self, scope: str, key_ids: list[str] | None = None) -> None:
        if key_ids is None:
            for k in [k for k in self._cache if k[0] == scope]:
                self._cache.pop(k, None)
        else:
            for kid in key_ids:
                self._cache.pop((scope, kid), None)

    def unlocked_key_ids(self, scope: str) -> dict[str, str | None]:
        now = utc_now()
        out: dict[str, str | None] = {}
        for (sc, kid), (_, exp_dt) in list(self._cache.items()):
            if sc != scope:
                continue
            if exp_dt is not None and now >= exp_dt:
                self._cache.pop((sc, kid), None)
                continue
            out[kid] = format_iso(exp_dt) if exp_dt is not None else None
        return out

    def sweep_expired(self) -> int:
        now = utc_now()
        removed = 0
        for key, (_, exp_dt) in list(self._cache.items()):
            if exp_dt is not None and now >= exp_dt:
                self._cache.pop(key, None)
                removed += 1
        return removed
