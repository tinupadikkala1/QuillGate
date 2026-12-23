"""backend/pqdx_core/canonical.py - deterministic encodings shared by backend, CLI verifier and tests."""
import base64
import hashlib
import json
import re
import struct
from typing import Any

SIGNING_PREFIX = b"PQDX-SIG\x00"


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64U_RE = re.compile(r"[A-Za-z0-9_-]*")
_HEX_RE = re.compile(r"(?:[0-9a-f]{2})*")


def b64u_decode(text: str) -> bytes:
    """STRICT base64url without padding: only the URL-safe alphabet, no padding characters, no whitespace and
    only the canonical encoding of the bytes (non-zero trailing bits are rejected). Raises ValueError otherwise.
    Strictness is a security property: two different strings must never decode to the same signed bytes."""
    if not isinstance(text, str) or len(text) % 4 == 1 or _B64U_RE.fullmatch(text) is None:
        raise ValueError("invalid base64url")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u_encode(data) != text:
        raise ValueError("non-canonical base64url")
    return data


def hex_decode(text: str, length: int | None = None) -> bytes:
    """STRICT lowercase hex (even length, digits 0-9a-f only, no whitespace, no prefix). `length` = required byte length.
    Never use bytes.fromhex on protocol data: it accepts upper case and whitespace, which makes encodings malleable."""
    if not isinstance(text, str) or _HEX_RE.fullmatch(text) is None:
        raise ValueError("invalid hex")
    data = bytes.fromhex(text)
    if length is not None and len(data) != length:
        raise ValueError("unexpected hex length")
    return data


def _reject_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ValueError("floats are not allowed in canonical JSON")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _reject_floats(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _reject_floats(v)


def canonical_json(obj: Any) -> bytes:
    """UTF-8, keys sorted, no whitespace, no floats, no NaN. The ONLY serializer allowed for signed data."""
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def u16(n: int) -> bytes:
    return struct.pack(">H", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(data: bytes) -> bytes:
    """4-byte big-endian length prefix followed by data."""
    return u32(len(data)) + data


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def build_signed_message(label: bytes, ctx: bytes, message: bytes) -> bytes:
    """Domain-separated message that every signature component signs: PREFIX || u16(len(label)) || label || u32(len(ctx)) || ctx || SHA3-256(message)."""
    return SIGNING_PREFIX + u16(len(label)) + label + u32(len(ctx)) + ctx + sha3_256(message)
