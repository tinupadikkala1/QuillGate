"""backend/pqdx_core/tlog.py - transparency log helpers and STH formatting (A7)."""
from typing import Any

from .canonical import canonical_json, hex_decode
from .merkle import leaf_hash, verify_consistency, verify_inclusion


def build_tlog_event(
    *,
    event: str,
    institution_id: str,
    key_id: str,
    fingerprint_hex: str,
    algorithm: str,
    purpose: str,
    valid_until: str,
    supersedes_key_id: str | None,
    revocation: dict[str, str] | None,
    at: str,
) -> dict[str, Any]:
    """Build canonical transparency log event record (leaf entry)."""
    hex_decode(fingerprint_hex, 32)
    return {
        "v": 2,
        "event": event,
        "institution_id": institution_id,
        "key_id": key_id,
        "fingerprint_hex": fingerprint_hex,
        "algorithm": algorithm,
        "purpose": purpose,
        "valid_until": valid_until,
        "supersedes_key_id": supersedes_key_id,
        "revocation": revocation,
        "at": at,
    }


def tlog_leaf_hash(event_obj: dict[str, Any]) -> bytes:
    """Return RFC 6962 SHA3-256 leaf hash for a canonical tlog event."""
    return leaf_hash(canonical_json(event_obj))


def build_sth_body(tree_size: int, root_hash_hex: str, timestamp: str) -> dict[str, Any]:
    """Build canonical Signed Tree Head (STH) body signed with label 'sth/v2'."""
    hex_decode(root_hash_hex, 32)
    return {
        "v": 2,
        "tree_size": tree_size,
        "root_hash_hex": root_hash_hex,
        "timestamp": timestamp,
    }


def check_inclusion_proof(
    event_obj: dict[str, Any],
    leaf_index: int,
    tree_size: int,
    root_hash_hex: str,
    path_hex: list[str],
) -> bool:
    """Verify a transparency log inclusion proof."""
    try:
        leaf = tlog_leaf_hash(event_obj)
        root = hex_decode(root_hash_hex, 32)
        path = [hex_decode(p, 32) for p in path_hex]
        return verify_inclusion(leaf, leaf_index, tree_size, path, root)
    except Exception:
        return False


def check_consistency_proof(
    first: int,
    second: int,
    first_root_hex: str,
    second_root_hex: str,
    path_hex: list[str],
) -> bool:
    """Verify a transparency log consistency proof between tree sizes first and second."""
    try:
        r1 = hex_decode(first_root_hex, 32)
        r2 = hex_decode(second_root_hex, 32)
        path = [hex_decode(p, 32) for p in path_hex]
        return verify_consistency(first, second, r1, r2, path)
    except Exception:
        return False
