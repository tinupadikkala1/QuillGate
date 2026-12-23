"""backend/pqdx_core/keyfile.py - passphrase-protected key files (Argon2id + AES-256-GCM)."""
import os
from typing import Any, Dict

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .canonical import b64u_decode, b64u_encode

FORMAT = "pqdx-keyfile/1"
MIN_PASSPHRASE_LEN = 12
MAX_MEMORY_KIB = 262144   # refuse key files that ask for more memory than this (denial-of-service guard)
MAX_TIME_COST = 10


class KeyfileError(Exception):
    """Malformed or unsupported key file."""


class InvalidPassphrase(Exception):
    """Wrong passphrase or tampered key file (indistinguishable by design)."""


def _derive(passphrase: str, salt: bytes, time_cost: int, memory_kib: int, parallelism: int) -> bytes:
    return hash_secret_raw(secret=passphrase.encode("utf-8"), salt=salt, time_cost=time_cost,
                           memory_cost=memory_kib, parallelism=parallelism, hash_len=32, type=Type.ID)


def _aad(key_id: str, algorithm: str, purpose: str) -> bytes:
    return f"{FORMAT}|{key_id}|{algorithm}|{purpose}".encode("utf-8")


def encrypt_keyfile(secret_key: bytes, passphrase: str, key_id: str, algorithm: str, purpose: str, *,
                    time_cost: int = 3, memory_kib: int = 65536, parallelism: int = 1) -> Dict[str, Any]:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive(passphrase, salt, time_cost, memory_kib, parallelism)
    ciphertext = AESGCM(key).encrypt(nonce, secret_key, _aad(key_id, algorithm, purpose))
    return {
        "format": FORMAT, "key_id": key_id, "algorithm": algorithm, "purpose": purpose,
        "kdf": {"name": "argon2id", "time_cost": time_cost, "memory_kib": memory_kib,
                "parallelism": parallelism, "salt_b64u": b64u_encode(salt)},
        "cipher": {"name": "AES-256-GCM", "nonce_b64u": b64u_encode(nonce)},
        "ciphertext_b64u": b64u_encode(ciphertext),
    }


def decrypt_keyfile(doc: Dict[str, Any], passphrase: str) -> bytes:
    try:
        if doc["format"] != FORMAT or doc["kdf"]["name"] != "argon2id" or doc["cipher"]["name"] != "AES-256-GCM":
            raise KeyfileError("unsupported key file format")
        kdf = doc["kdf"]
        time_cost, memory_kib, parallelism = int(kdf["time_cost"]), int(kdf["memory_kib"]), int(kdf["parallelism"])
        if not (1 <= time_cost <= MAX_TIME_COST and 8192 <= memory_kib <= MAX_MEMORY_KIB and 1 <= parallelism <= 8):
            raise KeyfileError("key file KDF parameters out of accepted range")
        salt, nonce = b64u_decode(kdf["salt_b64u"]), b64u_decode(doc["cipher"]["nonce_b64u"])
        ciphertext = b64u_decode(doc["ciphertext_b64u"])
        aad = _aad(doc["key_id"], doc["algorithm"], doc["purpose"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeyfileError(f"malformed key file: {exc}") from exc
    key = _derive(passphrase, salt, time_cost, memory_kib, parallelism)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise InvalidPassphrase("wrong passphrase or modified key file") from exc
