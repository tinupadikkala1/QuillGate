"""backend/pqdx_core/package.py - package format v2 build/parse (section 5.0.7)."""
import json
import struct
from dataclasses import dataclass
from typing import Any

from .canonical import b64u_decode, canonical_json, hex_decode, sha256, u16, u32, u64
from .manifest import validate_manifest

MAGIC = b"PQDX2"
FORMAT_VERSION = 0x02
FIXED_HEADER_LEN = 24  # 5 + 1 + 2 + 4 + 4 + 8
PREFIX_LEN = 16  # 5 + 1 + 2 + 4 + 4
MAX_HEADER_LEN = 4 * 1024 * 1024  # 4 MiB

REQUIRED_HEADER_KEYS = frozenset(
    {"manifest", "signatures", "cosignatures", "key_wraps", "batch_proof", "record_header"}
)


class PackageInvalid(ValueError):
    """Raised when a PQDX2 package fails structural or canonical checks."""


@dataclass(frozen=True)
class ParsedPackage:
    profile_id: int
    policy_version: int
    header: dict[str, Any]
    header_bytes: bytes
    payload: bytes
    payload_sha256_hex: str


def build_package_prefix(
    profile_id: int, policy_version: int, header_bytes: bytes, payload_len: int
) -> bytes:
    """Build the 16-byte prefix + canonical header + 8-byte payload_len."""
    if len(header_bytes) > MAX_HEADER_LEN:
        raise PackageInvalid("header exceeds 4 MiB limit")
    if payload_len < 0:
        raise PackageInvalid("payload_len must be non-negative")
    return (
        MAGIC
        + bytes([FORMAT_VERSION])
        + u16(profile_id)
        + u32(policy_version)
        + u32(len(header_bytes))
        + header_bytes
        + u64(payload_len)
    )


def build_package(
    *,
    profile_id: int,
    policy_version: int,
    header: dict[str, Any],
    payload: bytes,
) -> bytes:
    """Build a complete PQDX2 binary package."""
    header_bytes = canonical_json(header)
    prefix = build_package_prefix(profile_id, policy_version, header_bytes, len(payload))
    return prefix + payload


def _validate_canonical_header_encodings(header: dict[str, Any]) -> None:
    """Strictly verify all b64u/hex fields in a package header (AD-28)."""
    try:
        for sig in header["signatures"]:
            b64u_decode(sig["signature_b64u"])
        for cs in header["cosignatures"]:
            b64u_decode(cs["signature_b64u"])
        for w in header["key_wraps"]:
            for ct in w["kem_ciphertexts_b64u"]:
                b64u_decode(ct)
            b64u_decode(w["wrap_nonce_b64u"])
            b64u_decode(w["wrapped_dek_b64u"])
        if header["batch_proof"] is not None:
            bp = header["batch_proof"]
            b64u_decode(bp["salt_b64u"])
            for p in bp["path_hex"]:
                hex_decode(p, 32)
            for s in bp["signatures"]:
                b64u_decode(s["signature_b64u"])
        if header["record_header"] is not None:
            rh = header["record_header"]
            hex_decode(rh["header"]["merkle_root_hex"], 32)
            for s in rh["signatures"]:
                b64u_decode(s["signature_b64u"])
    except (KeyError, TypeError, ValueError) as exc:
        raise PackageInvalid(f"invalid encoding in package header: {exc}") from exc


def parse_package(data: bytes) -> ParsedPackage:
    """Parse and strictly validate a PQDX2 package in memory."""
    if len(data) < FIXED_HEADER_LEN:
        raise PackageInvalid("package too short")
    if data[:5] != MAGIC:
        raise PackageInvalid("invalid package magic")
    if data[5] != FORMAT_VERSION:
        raise PackageInvalid("unsupported package version")
    (profile_id,) = struct.unpack(">H", data[6:8])
    (policy_version,) = struct.unpack(">I", data[8:12])
    (header_len,) = struct.unpack(">I", data[12:16])
    if header_len > MAX_HEADER_LEN:
        raise PackageInvalid("header_len exceeds 4 MiB limit")
    header_end = PREFIX_LEN + header_len
    if header_end + 8 > len(data):
        raise PackageInvalid("truncated package header")
    header_bytes = data[PREFIX_LEN:header_end]
    (payload_len,) = struct.unpack(">Q", data[header_end : header_end + 8])
    payload_start = header_end + 8
    remaining = len(data) - payload_start
    if payload_len != remaining:
        raise PackageInvalid(f"payload_len {payload_len} != remaining bytes {remaining}")

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageInvalid(f"invalid header JSON: {exc}") from exc

    if not isinstance(header, dict) or set(header.keys()) != REQUIRED_HEADER_KEYS:
        raise PackageInvalid("invalid header keys")

    try:
        reencoded = canonical_json(header)
    except ValueError as exc:
        raise PackageInvalid(f"header not canonical-JSON safe: {exc}") from exc
    if reencoded != header_bytes:
        raise PackageInvalid("header JSON is not canonical")

    try:
        validate_manifest(header["manifest"])
    except ValueError as exc:
        raise PackageInvalid(f"invalid manifest: {exc}") from exc

    manifest = header["manifest"]
    if manifest["profile"]["id"] != profile_id:
        raise PackageInvalid("profile_id mismatch between fixed header and manifest")
    if manifest["policy_version"] != policy_version:
        raise PackageInvalid("policy_version mismatch between fixed header and manifest")

    _validate_canonical_header_encodings(header)

    payload = data[payload_start:]
    return ParsedPackage(
        profile_id=profile_id,
        policy_version=policy_version,
        header=header,
        header_bytes=header_bytes,
        payload=payload,
        payload_sha256_hex=sha256(payload).hex(),
    )
