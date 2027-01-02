"""backend/pqdx_core/manifest.py - manifest v2 builder and validator (section 5.0.6)."""
from typing import Any

from .canonical import b64u_decode, canonical_json, hex_decode, sha256
from .padme import PADME_HEADER_LEN, padme_target_len
from .profiles import get_profile

ALLOWED_DOCUMENT_TYPES = frozenset(
    {
        "degree_certificate",
        "transcript",
        "medical_report",
        "financial_statement",
        "circular",
        "other",
    }
)
ALLOWED_KINDS = frozenset({"file", "record"})
MIN_CHUNK_SIZE = 4096
MAX_CHUNK_SIZE = 8_388_608

REQUIRED_KEYS = frozenset(
    {
        "v",
        "doc_id",
        "kind",
        "document_type",
        "title",
        "filename",
        "mime_type",
        "size_bytes",
        "sha256_hex",
        "created_at",
        "sender",
        "recipients",
        "profile",
        "policy_version",
        "algs",
        "payload",
        "approval",
        "batch",
        "record",
    }
)


class ManifestInvalid(ValueError):
    """Raised when a manifest fails schema or canonical rules."""


def size_matches(manifest: dict[str, Any], actual_size: int) -> bool:
    """Compare a decrypted file's size with the manifest.

    With Padme padding the manifest states only the padded size, so the header does not reveal the real one.
    Manifests signed before that carry the exact size and stay valid.
    """
    declared = int(manifest["size_bytes"])
    if manifest.get("padding") == "padme" and declared == padme_target_len(PADME_HEADER_LEN + actual_size):
        return True
    return declared == actual_size


def compute_chunk_count(size_bytes: int, chunk_size: int) -> int:
    """Return max(1, ceil(size_bytes / chunk_size))."""
    if size_bytes < 0:
        raise ManifestInvalid("size_bytes must be non-negative")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise ManifestInvalid(
            f"chunk_size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}"
        )
    if size_bytes == 0:
        return 1
    return (size_bytes + chunk_size - 1) // chunk_size


def build_manifest(
    *,
    doc_id: str,
    kind: str,
    document_type: str,
    title: str,
    filename: str,
    mime_type: str,
    size_bytes: int,
    sha256_hex: str,
    created_at: str,
    sender_institution_id: str,
    sender_key_ids: list[str],
    recipients: list[dict[str, Any]],
    profile_id: int,
    policy_version: int,
    chunk_size: int,
    nonce_prefix_b64u: str,
    approval: dict[str, Any] | None = None,
    batch: dict[str, Any] | None = None,
    record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct and validate a canonical manifest v2 dict."""
    profile = get_profile(profile_id)
    sorted_recipients = sorted(
        [
            {
                "institution_id": str(r["institution_id"]),
                "kem_key_ids": [str(kid) for kid in r["kem_key_ids"]],
            }
            for r in recipients
        ],
        key=lambda r: r["institution_id"],
    )
    approval_norm: dict[str, Any] | None = None
    if approval is not None:
        approval_norm = {
            "policy_id": str(approval["policy_id"]),
            "threshold_t": int(approval["threshold_t"]),
            "allowed_roles": sorted({str(r) for r in approval["allowed_roles"]}),
        }

    manifest: dict[str, Any] = {
        "v": 2,
        "doc_id": doc_id,
        "kind": kind,
        "document_type": document_type,
        "title": title,
        "filename": filename,
        "mime_type": mime_type,
        "size_bytes": size_bytes,
        "sha256_hex": sha256_hex,
        "created_at": created_at,
        "sender": {
            "institution_id": sender_institution_id,
            "key_ids": list(sender_key_ids),
        },
        "recipients": sorted_recipients,
        "profile": {"id": profile.id, "name": profile.name},
        "policy_version": policy_version,
        "algs": {
            "kem": list(profile.kem),
            "sig": list(profile.sig),
            "kdf": profile.kdf,
            "aead": profile.aead,
            "hash": profile.doc_hash,
        },
        "payload": {
            "format": "pqdx-chunked-v2",
            "chunk_size": chunk_size,
            "chunk_count": compute_chunk_count(size_bytes, chunk_size),
            "nonce_prefix_b64u": nonce_prefix_b64u,
        },
        "approval": approval_norm,
        "batch": batch,
        "record": record,
    }
    validate_manifest(manifest)
    return manifest


def validate_manifest(m: Any) -> None:
    """Validate a manifest v2 structure; raises ManifestInvalid on any violation."""
    if not isinstance(m, dict):
        raise ManifestInvalid("manifest must be a JSON object")
    allowed_keys = REQUIRED_KEYS | {"padding"}
    extra = set(m.keys()) - allowed_keys
    missing = REQUIRED_KEYS - set(m.keys())
    if extra or missing:
        raise ManifestInvalid(f"manifest keys mismatch: extra={sorted(extra)}, missing={sorted(missing)}")
    if "padding" in m and m["padding"] not in ("none", "padme"):
        raise ManifestInvalid("invalid manifest.padding")
    if m["v"] != 2 or not isinstance(m["v"], int) or isinstance(m["v"], bool):
        raise ManifestInvalid("manifest.v must be integer 2")
    if m["kind"] not in ALLOWED_KINDS:
        raise ManifestInvalid("invalid manifest.kind")
    if m["document_type"] not in ALLOWED_DOCUMENT_TYPES:
        raise ManifestInvalid("invalid manifest.document_type")
    if not isinstance(m["doc_id"], str) or not m["doc_id"]:
        raise ManifestInvalid("invalid doc_id")
    if not isinstance(m["title"], str) or not (1 <= len(m["title"]) <= 200):
        raise ManifestInvalid("invalid title length")
    if not isinstance(m["filename"], str) or not (1 <= len(m["filename"]) <= 120):
        raise ManifestInvalid("invalid filename length")
    if not isinstance(m["mime_type"], str) or not m["mime_type"]:
        raise ManifestInvalid("invalid mime_type")
    size_bytes = m["size_bytes"]
    if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 0:
        raise ManifestInvalid("size_bytes must be a non-negative integer")
    try:
        hex_decode(m["sha256_hex"], 32)
    except ValueError as exc:
        raise ManifestInvalid(f"invalid sha256_hex: {exc}") from exc
    if not isinstance(m["created_at"], str) or not m["created_at"].endswith("Z"):
        raise ManifestInvalid("invalid created_at timestamp")

    # Profile & algorithms
    prof_obj = m["profile"]
    if not isinstance(prof_obj, dict) or set(prof_obj.keys()) != {"id", "name"}:
        raise ManifestInvalid("invalid manifest.profile")
    try:
        profile = get_profile(prof_obj["id"])
    except KeyError as exc:
        raise ManifestInvalid("unknown profile id") from exc
    if prof_obj["name"] != profile.name:
        raise ManifestInvalid("profile name mismatch")

    pv = m["policy_version"]
    if not isinstance(pv, int) or isinstance(pv, bool) or pv < 1:
        raise ManifestInvalid("invalid policy_version")

    algs = m["algs"]
    expected_algs = {
        "kem": list(profile.kem),
        "sig": list(profile.sig),
        "kdf": profile.kdf,
        "aead": profile.aead,
        "hash": profile.doc_hash,
    }
    if algs != expected_algs:
        raise ManifestInvalid("manifest.algs does not match profile")

    # Sender
    sender = m["sender"]
    if not isinstance(sender, dict) or set(sender.keys()) != {"institution_id", "key_ids"}:
        raise ManifestInvalid("invalid manifest.sender")
    if not isinstance(sender["institution_id"], str) or not sender["institution_id"]:
        raise ManifestInvalid("invalid sender.institution_id")
    if not isinstance(sender["key_ids"], list) or len(sender["key_ids"]) != len(profile.sig):
        raise ManifestInvalid("sender.key_ids length must match profile signature components")

    # Recipients
    recs = m["recipients"]
    if not isinstance(recs, list) or not recs:
        raise ManifestInvalid("recipients must be a non-empty list")
    ids: list[str] = []
    for r in recs:
        if not isinstance(r, dict) or set(r.keys()) != {"institution_id", "kem_key_ids"}:
            raise ManifestInvalid("invalid recipient entry")
        if r["institution_id"] == sender["institution_id"]:
            raise ManifestInvalid("sender cannot be listed as recipient")
        if not isinstance(r["kem_key_ids"], list) or len(r["kem_key_ids"]) != len(profile.kem):
            raise ManifestInvalid("kem_key_ids length must match profile KEM components")
        ids.append(r["institution_id"])
    if ids != sorted(ids) or len(ids) != len(set(ids)):
        raise ManifestInvalid("recipients must be strictly sorted and unique")

    # Payload
    pay = m["payload"]
    if not isinstance(pay, dict) or set(pay.keys()) != {
        "format",
        "chunk_size",
        "chunk_count",
        "nonce_prefix_b64u",
    }:
        raise ManifestInvalid("invalid manifest.payload")
    if pay["format"] != "pqdx-chunked-v2":
        raise ManifestInvalid("invalid payload format")
    expected_cc = compute_chunk_count(size_bytes, pay["chunk_size"])
    if pay["chunk_count"] != expected_cc:
        raise ManifestInvalid("chunk_count mismatch")
    try:
        np = b64u_decode(pay["nonce_prefix_b64u"])
    except ValueError as exc:
        raise ManifestInvalid(f"invalid nonce_prefix_b64u: {exc}") from exc
    if len(np) != 4:
        raise ManifestInvalid("nonce_prefix must be 4 bytes")

    # Optional structured sections
    if m["approval"] is not None:
        ap = m["approval"]
        if not isinstance(ap, dict) or set(ap.keys()) != {"policy_id", "threshold_t", "allowed_roles"}:
            raise ManifestInvalid("invalid manifest.approval")
        roles = ap["allowed_roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or roles != sorted(set(roles))
            or not isinstance(ap["threshold_t"], int)
            or isinstance(ap["threshold_t"], bool)
            or not (1 <= ap["threshold_t"] <= len(roles))
        ):
            raise ManifestInvalid("invalid approval threshold or roles")

    if m["batch"] is not None:
        bt = m["batch"]
        if not isinstance(bt, dict) or set(bt.keys()) != {"batch_id", "leaf_index"}:
            raise ManifestInvalid("invalid manifest.batch")
        if not isinstance(bt["leaf_index"], int) or isinstance(bt["leaf_index"], bool) or bt["leaf_index"] < 0:
            raise ManifestInvalid("invalid batch leaf_index")

    if m["record"] is not None:
        if m["kind"] != "record":
            raise ManifestInvalid("manifest.record requires kind='record'")
        rc = m["record"]
        if not isinstance(rc, dict) or set(rc.keys()) != {"schema_id", "root_hex", "field_count"}:
            raise ManifestInvalid("invalid manifest.record")
        try:
            hex_decode(rc["root_hex"], 32)
        except ValueError as exc:
            raise ManifestInvalid(f"invalid record.root_hex: {exc}") from exc

    # Ensure canonical JSON serializability (rejects floats/NaN)
    try:
        canonical_json(m)
    except ValueError as exc:
        raise ManifestInvalid(f"manifest not canonical-JSON safe: {exc}") from exc


def manifest_bytes_and_hash(manifest: dict[str, Any]) -> tuple[bytes, str]:
    """Return (canonical_json_bytes, sha256_hex)."""
    raw = canonical_json(manifest)
    return raw, sha256(raw).hex()
