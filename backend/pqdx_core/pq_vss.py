"""backend/pqdx_core/pq_vss.py - Quantum-Safe Verifiable Secret-Shared Key Recovery (R6: PQ-VSS-Lite).

Shamir (t, n) threshold secret sharing over GF(2^8) (AES polynomial 0x11B) paired with
salted SHA-256 Merkle share commitments (zero discrete log, zero pairings):
  - Guarantees binding / non-equivocation of every issued share against the signed root.
  - Verifies reconstructed secret integrity against its committed SHA-256 digest.

Honest trade-off vs. classical Feldman VSS (IEEE FOCS 1987):
  Feldman uses discrete-log commitments g^{a_i} (broken by Shor's algorithm) for public
  pre-reconstruction consistency; PQ-VSS-Lite avoids quantum-vulnerable groups by using
  salted Merkle commitments + post-reconstruction digest verification.

Reference: Shamir, "How to Share a Secret", CACM 22(11), pp. 612-613, 1979.
"""
from __future__ import annotations

import os
import struct
from typing import Any

from .canonical import b64u_decode, b64u_encode, hex_decode, lp, sha256
from .merkle import audit_path, leaf_hash, root_from_leaf_hashes, verify_inclusion

# GF(2^8) with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)


def gf_mul(a: int, b: int) -> int:
    res = 0
    x = a & 0xFF
    y = b & 0xFF
    while y:
        if y & 1:
            res ^= x
        hi = x & 0x80
        x = (x << 1) & 0xFF
        if hi:
            x ^= 0x1B
        y >>= 1
    return res


def gf_pow(a: int, exp: int) -> int:
    res = 1
    base = a & 0xFF
    e = exp
    while e > 0:
        if e & 1:
            res = gf_mul(res, base)
        base = gf_mul(base, base)
        e >>= 1
    return res


def gf_inv(a: int) -> int:
    a &= 0xFF
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(2^8)")
    return gf_pow(a, 254)


def _eval_poly(coeffs: list[int], x: int) -> int:
    y = 0
    for c in reversed(coeffs):
        y = gf_mul(y, x) ^ c
    return y


def _lagrange_at_zero(points: list[tuple[int, int]]) -> int:
    secret = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = gf_mul(num, xj)
            den = gf_mul(den, xi ^ xj)
        secret ^= gf_mul(yi, gf_mul(num, gf_inv(den)))
    return secret


def _share_leaf(index: int, share_bytes: bytes, salt: bytes) -> bytes:
    if len(salt) != 32:
        raise ValueError("share salt must be 32 bytes")
    return leaf_hash(struct.pack(">I", index) + lp(share_bytes) + salt)


def split_secret(
    secret: bytes,
    threshold_t: int,
    total_n: int,
    *,
    set_id: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Split arbitrary secret bytes into (metadata, share_cards) with Merkle commitments."""
    if not secret:
        raise ValueError("Secret must be non-empty")
    if not (2 <= threshold_t <= total_n <= 255):
        raise ValueError("Require 2 <= threshold_t <= total_n <= 255")

    raw_shares: list[bytearray] = [bytearray(len(secret)) for _ in range(total_n)]
    for pos, byte_val in enumerate(secret):
        coeffs = [byte_val] + list(os.urandom(threshold_t - 1))
        for i in range(total_n):
            raw_shares[i][pos] = _eval_poly(coeffs, i + 1)

    salts = [os.urandom(32) for _ in range(total_n)]
    leaves = [_share_leaf(i + 1, bytes(raw_shares[i]), salts[i]) for i in range(total_n)]
    root_hex = root_from_leaf_hashes(leaves).hex()
    secret_sha = sha256(secret).hex()

    share_cards: list[dict[str, Any]] = []
    for i in range(total_n):
        path = audit_path(i, leaves)
        share_cards.append({
            "format": "pqdx-recovery-share/1",
            "set_id": set_id,
            "threshold_t": threshold_t,
            "total_n": total_n,
            "index": i + 1,
            "share_b64u": b64u_encode(bytes(raw_shares[i])),
            "salt_b64u": b64u_encode(salts[i]),
            "merkle_path_hex": [h.hex() for h in path],
            "merkle_root_hex": root_hex,
        })

    metadata = {
        "set_id": set_id,
        "threshold_t": threshold_t,
        "total_n": total_n,
        "secret_length_bytes": len(secret),
        "secret_sha256_hex": secret_sha,
        "merkle_root_hex": root_hex,
    }
    return metadata, share_cards


def verify_share_merkle(card: dict[str, Any], expected_root_hex: str, total_n: int) -> tuple[bool, str]:
    try:
        if card.get("format") != "pqdx-recovery-share/1":
            return False, "invalid_format"
        idx = int(card["index"])
        if not (1 <= idx <= total_n):
            return False, "index_out_of_range"
        share_bytes = b64u_decode(str(card["share_b64u"]))
        salt = b64u_decode(str(card["salt_b64u"]))
        path = [hex_decode(p, 32) for p in card["merkle_path_hex"]]
        root = hex_decode(expected_root_hex, 32)
        leaf = _share_leaf(idx, share_bytes, salt)
        if not verify_inclusion(leaf, idx - 1, total_n, path, root):
            return False, "merkle_inclusion_failed"
        return True, "ok"
    except Exception:
        return False, "malformed_share_card"


def reconstruct_secret(
    cards: list[dict[str, Any]],
    *,
    set_id: str,
    threshold_t: int,
    total_n: int,
    expected_root_hex: str,
    expected_secret_sha256_hex: str,
) -> tuple[bool, bytes | None, str]:
    """Verify every share card against Merkle root and reconstruct via GF(2^8) Lagrange interpolation."""
    if len(cards) < threshold_t:
        return False, None, f"need_at_least_{threshold_t}_shares"
    seen: set[int] = set()
    decoded: list[tuple[int, bytes]] = []
    expected_len: int | None = None
    for c in cards:
        if c.get("set_id") != set_id:
            return False, None, "set_id_mismatch"
        ok, reason = verify_share_merkle(c, expected_root_hex, total_n)
        if not ok:
            return False, None, reason
        idx = int(c["index"])
        if idx in seen:
            return False, None, f"duplicate_index:{idx}"
        seen.add(idx)
        sb = b64u_decode(str(c["share_b64u"]))
        if expected_len is None:
            expected_len = len(sb)
        elif len(sb) != expected_len:
            return False, None, "share_length_mismatch"
        decoded.append((idx, sb))

    use = decoded[:threshold_t]
    assert expected_len is not None
    recovered = bytearray(expected_len)
    for pos in range(expected_len):
        pts = [(idx, sb[pos]) for idx, sb in use]
        recovered[pos] = _lagrange_at_zero(pts)
    out = bytes(recovered)
    if sha256(out).hex() != expected_secret_sha256_hex:
        return False, None, "secret_digest_mismatch"
    return True, out, "ok"
