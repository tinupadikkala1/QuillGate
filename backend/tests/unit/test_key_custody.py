"""Unit tests for the KeyCustodyProvider protocol and LocalKeyfileCustody adapter."""
import json
import os
import sys
from pathlib import Path

import pytest
from pqdx_core.keyfile import encrypt_keyfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.errors import ApiError, KeyLockedError
from app.services.key_custody import KeyCustodyProvider, LocalKeyfileCustody
from app.services.key_vault import KeyVault


def test_local_keyfile_custody_protocol_and_permissions(tmp_path: Path) -> None:
    ks = tmp_path / "ks"
    org = ks / "org"
    org.mkdir(parents=True)
    kf = org / "k1.json"
    doc = encrypt_keyfile(
        b"\x11" * 32,
        "strong-test-passphrase",
        key_id="k1",
        algorithm="ECDSA-P256",
        purpose="sig",
        time_cost=1,
        memory_kib=8192,
        parallelism=1,
    )
    kf.write_text(json.dumps(doc), encoding="utf-8")
    os.chmod(kf, 0o600)

    custody = LocalKeyfileCustody(KeyVault(ks, ttl_seconds=60))
    assert isinstance(custody, KeyCustodyProvider)
    assert custody.backend_name == "local_keyfile_argon2id_aes256gcm"

    # Wrong passphrase rejected
    with pytest.raises(ApiError) as exc:
        custody.unlock_file(
            scope="u1", key_id="k1", rel_path="org/k1.json", passphrase="wrong-passphrase"
        )
    assert exc.value.code == "INVALID_PASSPHRASE"

    # Valid unlock, read, lock
    exp = custody.unlock_file(
        scope="u1", key_id="k1", rel_path="org/k1.json", passphrase="strong-test-passphrase"
    )
    assert exp is not None
    assert custody.get_secret("u1", "k1") == b"\x11" * 32
    assert "k1" in custody.unlocked_key_ids("u1")
    custody.lock("u1", ["k1"])
    with pytest.raises(KeyLockedError):
        custody.get_secret("u1", "k1")

    # Overly permissive keyfile mode rejected fail-closed
    os.chmod(kf, 0o644)
    with pytest.raises(ApiError) as exc2:
        custody.unlock_file(
            scope="u1", key_id="k1", rel_path="org/k1.json", passphrase="strong-test-passphrase"
        )
    assert exc2.value.code == "KEYFILE_PERMISSIONS"
