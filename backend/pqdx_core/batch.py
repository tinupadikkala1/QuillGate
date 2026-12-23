"""backend/pqdx_core/batch.py - Merkle batch signing helpers (feature A5)."""
import os
from typing import Any

from .canonical import b64u_decode, b64u_encode, canonical_json, hex_decode
from .merkle import audit_path, leaf_hash, root_from_leaf_hashes, verify_inclusion


def compute_batch_leaf(salt: bytes, manifest_bytes: bytes) -> bytes:
    """Compute leaf hash over salt (16 bytes) || canonical manifest bytes."""
    if len(salt) != 16:
        raise ValueError("batch leaf salt must be 16 bytes")
    return leaf_hash(salt + manifest_bytes)


def build_batch_header(
    *,
    batch_id: str,
    issuer_institution_id: str,
    leaf_count: int,
    merkle_root_hex: str,
    policy_version: int,
    profile_id: int,
    created_at: str,
) -> dict[str, Any]:
    """Build the canonical batch header dict signed with label 'batch-header/v2'."""
    hex_decode(merkle_root_hex, 32)
    return {
        "v": 2,
        "batch_id": batch_id,
        "issuer_institution_id": issuer_institution_id,
        "leaf_count": leaf_count,
        "merkle_root_hex": merkle_root_hex,
        "policy_version": policy_version,
        "profile_id": profile_id,
        "created_at": created_at,
    }


def build_batch_proofs(
    manifest_bytes_list: list[bytes],
    salts: list[bytes] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Build Merkle root hex and per-leaf {leaf_index, salt_b64u, path_hex} proofs."""
    if not manifest_bytes_list:
        raise ValueError("batch must contain at least one document")
    n = len(manifest_bytes_list)
    if salts is None:
        salts = [os.urandom(16) for _ in range(n)]
    if len(salts) != n:
        raise ValueError("salts length must match manifest count")
    leaves = [compute_batch_leaf(salts[i], manifest_bytes_list[i]) for i in range(n)]
    root = root_from_leaf_hashes(leaves).hex()
    proofs: list[dict[str, Any]] = []
    for i in range(n):
        path = audit_path(i, leaves)
        proofs.append(
            {
                "leaf_index": i,
                "salt_b64u": b64u_encode(salts[i]),
                "path_hex": [h.hex() for h in path],
            }
        )
    return root, proofs


def verify_batch_inclusion(
    manifest_bytes: bytes,
    salt_b64u: str,
    leaf_index: int,
    leaf_count: int,
    path_hex: list[str],
    expected_root_hex: str,
) -> bool:
    """Verify that a document manifest belongs to a signed Merkle batch root."""
    try:
        salt = b64u_decode(salt_b64u)
        path = [hex_decode(p, 32) for p in path_hex]
        root = hex_decode(expected_root_hex, 32)
        leaf = compute_batch_leaf(salt, manifest_bytes)
        return verify_inclusion(leaf, leaf_index, leaf_count, path, root)
    except Exception:
        return False


def header_bytes(header: dict[str, Any]) -> bytes:
    """Return canonical JSON bytes of a batch header."""
    return canonical_json(header)
