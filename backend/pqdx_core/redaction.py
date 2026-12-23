"""backend/pqdx_core/redaction.py - salted-leaf structured records and selective redaction (A6)."""
import os
import re
from typing import Any

from .canonical import b64u_decode, b64u_encode, canonical_json, hex_decode, lp
from .merkle import audit_path, leaf_hash, root_from_leaf_hashes, verify_inclusion

SCHEMA_ID_RE = re.compile(r"^[a-z0-9._-]{3,60}$")
FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_ .-]{1,60}$")


def validate_record_fields(fields: list[dict[str, Any]], max_fields: int = 64) -> None:
    """Validate structured record field names, uniqueness and JSON value types (no floats)."""
    if not (1 <= len(fields) <= max_fields):
        raise ValueError(f"record must have between 1 and {max_fields} fields")
    seen: set[str] = set()
    for f in fields:
        name = f.get("name")
        if not isinstance(name, str) or not FIELD_NAME_RE.fullmatch(name):
            raise ValueError(f"invalid field name: {name!r}")
        key = name.lower()
        if key in seen:
            raise ValueError(f"duplicate field name: {name}")
        seen.add(key)
        val = f.get("value")
        if val is None or isinstance(val, bool) or isinstance(val, int):
            continue
        if isinstance(val, str) and len(val) <= 500:
            continue
        raise ValueError(f"invalid value for field {name}: must be str(<=500), int, bool or null")


def compute_field_leaf(name: str, value: Any, salt: bytes) -> bytes:
    """Compute Merkle leaf: leaf_hash(lp(name_utf8) || lp(canonical_json(value)) || salt)."""
    if len(salt) != 32:
        raise ValueError("record field salt must be 32 bytes")
    entry = lp(name.encode("utf-8")) + lp(canonical_json(value)) + salt
    return leaf_hash(entry)


def build_record(
    *,
    doc_id: str,
    issuer_institution_id: str,
    document_type: str,
    schema_id: str,
    fields: list[dict[str, Any]],
    created_at: str,
    pad_to: int | None = None,
    max_fields: int = 64,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build (record_header, record_content) for a structured redactable record.

    record_content holds the salted fields (and any dummy padding fields) and is
    encrypted as the document payload.
    """
    if not SCHEMA_ID_RE.fullmatch(schema_id):
        raise ValueError("invalid schema_id")
    validate_record_fields(fields, max_fields=max_fields)
    if pad_to is not None and not (len(fields) <= pad_to <= max_fields):
        raise ValueError(f"pad_to must be between {len(fields)} and {max_fields}")

    stored_fields: list[dict[str, Any]] = []
    leaves: list[bytes] = []
    for f in fields:
        salt = os.urandom(32)
        name, val = f["name"], f["value"]
        leaves.append(compute_field_leaf(name, val, salt))
        stored_fields.append({"name": name, "value": val, "salt_b64u": b64u_encode(salt)})

    if pad_to is not None:
        k = 0
        while len(stored_fields) < pad_to:
            salt = os.urandom(32)
            name = f"_pad_{k}"
            leaves.append(compute_field_leaf(name, None, salt))
            stored_fields.append(
                {"name": name, "value": None, "salt_b64u": b64u_encode(salt), "dummy": True}
            )
            k += 1

    root_hex = root_from_leaf_hashes(leaves).hex()
    header: dict[str, Any] = {
        "v": 2,
        "doc_id": doc_id,
        "issuer_institution_id": issuer_institution_id,
        "document_type": document_type,
        "schema_id": schema_id,
        "field_count": len(stored_fields),
        "merkle_root_hex": root_hex,
        "created_at": created_at,
    }
    content: dict[str, Any] = {"schema_id": schema_id, "fields": stored_fields}
    return header, content


def recompute_record_root(content: dict[str, Any]) -> str:
    """Recompute the Merkle root hex from decrypted record content."""
    leaves = [
        compute_field_leaf(f["name"], f["value"], b64u_decode(f["salt_b64u"]))
        for f in content["fields"]
    ]
    return root_from_leaf_hashes(leaves).hex()


def build_revealed_entries(
    content: dict[str, Any], reveal_positions: list[int]
) -> tuple[list[dict[str, Any]], int]:
    """Build revealed field entries with Merkle inclusion paths; rejects dummy positions."""
    fields = content["fields"]
    n = len(fields)
    if not reveal_positions:
        raise ValueError("must reveal at least one field")
    if len(reveal_positions) != len(set(reveal_positions)):
        raise ValueError("reveal_positions must be unique")
    for pos in reveal_positions:
        if not (0 <= pos < n):
            raise ValueError(f"position out of range: {pos}")
        if fields[pos].get("dummy"):
            raise ValueError(f"dummy padding position cannot be revealed: {pos}")

    leaves = [
        compute_field_leaf(f["name"], f["value"], b64u_decode(f["salt_b64u"])) for f in fields
    ]
    revealed: list[dict[str, Any]] = []
    for pos in sorted(reveal_positions):
        f = fields[pos]
        path = audit_path(pos, leaves)
        revealed.append(
            {
                "position": pos,
                "name": f["name"],
                "value": f["value"],
                "salt_b64u": f["salt_b64u"],
                "path_hex": [h.hex() for h in path],
            }
        )
    return revealed, n - len(revealed)


def verify_revealed_entries(
    revealed: list[dict[str, Any]], field_count: int, expected_root_hex: str
) -> tuple[bool, str]:
    """Verify every revealed field's inclusion proof against the signed record root."""
    try:
        root = hex_decode(expected_root_hex, 32)
        seen: set[int] = set()
        if not revealed:
            return False, "no_fields_revealed"
        for item in revealed:
            pos = item["position"]
            if not isinstance(pos, int) or isinstance(pos, bool) or pos in seen:
                return False, "duplicate_or_invalid_position"
            seen.add(pos)
            salt = b64u_decode(item["salt_b64u"])
            path = [hex_decode(p, 32) for p in item["path_hex"]]
            leaf = compute_field_leaf(item["name"], item["value"], salt)
            if not verify_inclusion(leaf, pos, field_count, path, root):
                return False, f"inclusion_failed:{pos}"
        return True, "ok"
    except Exception:
        return False, "malformed_revealed_entry"
