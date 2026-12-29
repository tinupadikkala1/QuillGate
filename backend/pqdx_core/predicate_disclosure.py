"""backend/pqdx_core/predicate_disclosure.py - Hash-based Privacy-Preserving Predicate Disclosure (R5 / A6+).

Implements salted threshold-predicate Merkle leaves (`pqdx-disclosure/2`):
  - Zero elliptic curves, zero pairings (post-quantum under SHA-256 preimage/collision resistance).
  - Reveals strictly 1 boolean bit per disclosed predicate (0 extra bits about the exact field value).
  - Optional dummy padding conceals how many raw fields and predicates exist in the issued record.

Grounded in:
  - Derler, Pöhls, Samelin & Slamanig, "A General Framework for Redactable Signatures", ICISC 2015.
  - NIST FIPS 204 / 205 (ML-DSA / SLH-DSA signatures over the Merkle record root).
"""
from __future__ import annotations

import os
import re
from typing import Any

from .canonical import b64u_decode, b64u_encode, canonical_json, hex_decode
from .merkle import audit_path, root_from_leaf_hashes, verify_inclusion
from .redaction import compute_field_leaf

ALLOWED_OPS = frozenset({">=", "<=", ">", "<", "==", "!="})
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _eval_predicate(actual: Any, op: str, threshold: Any) -> bool:
    if op not in ALLOWED_OPS:
        raise ValueError(f"Unsupported predicate operator: {op}")
    if op == "==":
        return bool(actual == threshold)
    if op == "!=":
        return bool(actual != threshold)
    if isinstance(actual, bool) or isinstance(threshold, bool):
        raise ValueError("Ordering predicates are not valid on booleans")
    if isinstance(actual, (int, str)) and type(actual) is type(threshold):
        if op == ">=":
            return actual >= threshold
        if op == "<=":
            return actual <= threshold
        if op == ">":
            return actual > threshold
        if op == "<":
            return actual < threshold
    raise ValueError(f"Incompatible types for predicate {op}: {type(actual).__name__} vs {type(threshold).__name__}")


def predicate_leaf_name(field: str, op: str, threshold: Any, pred_id: str | None = None) -> str:
    if pred_id:
        if not _ID_RE.fullmatch(pred_id):
            raise ValueError(f"Invalid predicate id: {pred_id!r}")
        return f"_pred:{pred_id}"
    raw = f"{field}{op}{threshold}".replace(" ", "")
    return f"_pred:{raw[:52]}"


def build_predicate_record(
    *,
    doc_id: str,
    issuer_institution_id: str,
    schema_id: str,
    fields: list[dict[str, Any]],
    predicates: list[dict[str, Any]],
    created_at: str,
    pad_to: int | None = None,
    max_leaves: int = 64,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build (record_header, record_content) committing both raw fields and boolean predicate leaves."""
    if not fields:
        raise ValueError("At least one field is required")
    if not predicates:
        raise ValueError("At least one predicate is required")
    field_map = {str(f["name"]): f["value"] for f in fields}

    stored_leaves: list[dict[str, Any]] = []
    leaf_hashes: list[bytes] = []

    for f in fields:
        salt = os.urandom(32)
        name, val = str(f["name"]), f["value"]
        leaf_hashes.append(compute_field_leaf(name, val, salt))
        stored_leaves.append({
            "kind": "field",
            "name": name,
            "value": val,
            "salt_b64u": b64u_encode(salt),
        })

    for idx, p in enumerate(predicates):
        fname = str(p.get("field", ""))
        op = str(p.get("op", ""))
        threshold = p.get("threshold")
        if fname not in field_map:
            raise ValueError(f"Predicate references unknown field: {fname}")
        result = _eval_predicate(field_map[fname], op, threshold)
        label = predicate_leaf_name(fname, op, threshold, p.get("id"))
        # Bind full human-readable expression text into the leaf name if unique
        salt = os.urandom(32)
        leaf_hashes.append(compute_field_leaf(label, result, salt))
        stored_leaves.append({
            "kind": "predicate",
            "index": idx,
            "name": label,
            "field": fname,
            "op": op,
            "threshold": threshold,
            "value": result,
            "salt_b64u": b64u_encode(salt),
        })

    if pad_to is not None:
        if not (len(stored_leaves) <= pad_to <= max_leaves):
            raise ValueError(f"pad_to must be between {len(stored_leaves)} and {max_leaves}")
        k = 0
        while len(stored_leaves) < pad_to:
            salt = os.urandom(32)
            name = f"_pad_{k}"
            leaf_hashes.append(compute_field_leaf(name, None, salt))
            stored_leaves.append({"kind": "dummy", "name": name, "value": None, "salt_b64u": b64u_encode(salt)})
            k += 1

    root_hex = root_from_leaf_hashes(leaf_hashes).hex()
    header: dict[str, Any] = {
        "v": 2,
        "format": "pqdx-predicate-record/1",
        "doc_id": doc_id,
        "issuer_institution_id": issuer_institution_id,
        "schema_id": schema_id,
        "leaf_count": len(stored_leaves),
        "merkle_root_hex": root_hex,
        "created_at": created_at,
    }
    content: dict[str, Any] = {
        "schema_id": schema_id,
        "leaves": stored_leaves,
    }
    return header, content


def export_predicate_disclosure(
    *,
    header: dict[str, Any],
    content: dict[str, Any],
    signature_b64u: str,
    signing_key_id: str,
    signing_algorithm: str,
    reveal_predicate_names: list[str],
) -> dict[str, Any]:
    """Export a pqdx-disclosure/2 bundle containing ONLY the requested boolean predicate leaves."""
    if not reveal_predicate_names:
        raise ValueError("Select at least one predicate to disclose")
    leaves = content["leaves"]
    leaf_hashes = [
        compute_field_leaf(lf["name"], lf["value"], b64u_decode(lf["salt_b64u"]))
        for lf in leaves
    ]
    wanted = set(reveal_predicate_names)
    revealed: list[dict[str, Any]] = []
    for pos, lf in enumerate(leaves):
        if lf.get("kind") == "predicate" and lf["name"] in wanted:
            path = audit_path(pos, leaf_hashes)
            revealed.append({
                "position": pos,
                "name": lf["name"],
                "value": bool(lf["value"]),
                "salt_b64u": lf["salt_b64u"],
                "path_hex": [h.hex() for h in path],
            })
    if not revealed:
        raise ValueError("No matching predicate leaves found")
    return {
        "format": "pqdx-disclosure/2",
        "record_header": header,
        "issuer_signature": {
            "key_id": signing_key_id,
            "algorithm": signing_algorithm,
            "signature_b64u": signature_b64u,
        },
        "revealed_predicates": revealed,
        "hidden_leaf_count": len(leaves) - len(revealed),
    }


def verify_predicate_bundle_merkle(bundle: dict[str, Any]) -> tuple[bool, str]:
    """Verify format and all Merkle inclusion paths in a pqdx-disclosure/2 bundle."""
    try:
        if bundle.get("format") != "pqdx-disclosure/2":
            return False, "invalid_format"
        header = bundle["record_header"]
        root = hex_decode(header["merkle_root_hex"], 32)
        leaf_count = int(header["leaf_count"])
        revealed = bundle["revealed_predicates"]
        if not revealed:
            return False, "no_predicates_revealed"
        seen: set[int] = set()
        for item in revealed:
            pos = item["position"]
            if not isinstance(pos, int) or isinstance(pos, bool) or pos in seen:
                return False, "duplicate_or_invalid_position"
            seen.add(pos)
            name = str(item["name"])
            if not name.startswith("_pred:"):
                return False, "not_a_predicate_leaf"
            val = item["value"]
            if not isinstance(val, bool):
                return False, "predicate_value_must_be_bool"
            salt = b64u_decode(item["salt_b64u"])
            path = [hex_decode(p, 32) for p in item["path_hex"]]
            leaf = compute_field_leaf(name, val, salt)
            if not verify_inclusion(leaf, pos, leaf_count, path, root):
                return False, f"inclusion_failed:{pos}"
        return True, "ok"
    except Exception:
        return False, "malformed_bundle"


def record_header_bytes(header: dict[str, Any]) -> bytes:
    return canonical_json(header)
