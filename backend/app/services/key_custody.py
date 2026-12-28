"""Pluggable key-custody boundary for future PKCS#11 / HSM / KMS adapters."""
from typing import Protocol, runtime_checkable

from .key_vault import KeyVault


@runtime_checkable
class KeyCustodyProvider(Protocol):
    """Custody contract allowing PKCS#11/KMS adapters to replace local keyfiles."""

    backend_name: str

    def unlock_file(
        self,
        *,
        scope: str,
        key_id: str,
        rel_path: str,
        passphrase: str,
        expires: bool = True,
    ) -> str | None: ...

    def get_secret(self, scope: str, key_id: str) -> bytes: ...

    def lock(self, scope: str, key_ids: list[str] | None = None) -> None: ...

    def unlocked_key_ids(self, scope: str) -> dict[str, str | None]: ...

    def sweep_expired(self) -> int: ...


class LocalKeyfileCustody:
    """Default academic-prototype custody adapter backed by Argon2id + AES-256-GCM 0600 keyfiles."""

    backend_name = "local_keyfile_argon2id_aes256gcm"

    def __init__(self, vault: KeyVault) -> None:
        self._vault = vault

    def unlock_file(
        self,
        *,
        scope: str,
        key_id: str,
        rel_path: str,
        passphrase: str,
        expires: bool = True,
    ) -> str | None:
        return self._vault.unlock_file(
            scope=scope,
            key_id=key_id,
            rel_path=rel_path,
            passphrase=passphrase,
            expires=expires,
        )

    def get_secret(self, scope: str, key_id: str) -> bytes:
        return self._vault.get_secret(scope, key_id)

    def lock(self, scope: str, key_ids: list[str] | None = None) -> None:
        self._vault.lock(scope, key_ids)

    def unlocked_key_ids(self, scope: str) -> dict[str, str | None]:
        return self._vault.unlocked_key_ids(scope)

    def sweep_expired(self) -> int:
        return self._vault.sweep_expired()
