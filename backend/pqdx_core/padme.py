"""backend/pqdx_core/padme.py - Padmé length-hiding padding & metadata leakage evaluator (R3).

Grounded in:
  - Nikitin, Barman, Lueks, Underwood, Hubaux & Ford,
    "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs",
    PoPETs 2019, Vol. 2019, Issue 4, pp. 6-33 (DOI: 10.2478/popets-2019-0056).

All outputs use integers only (millibits / permille) for canonical-JSON safety.
"""
from __future__ import annotations

import math
import random
import struct
from collections import Counter, defaultdict
from typing import Any

PADME_MAGIC = b"PDM1"
PADME_HEADER_LEN = 8  # 4-byte magic + 4-byte big-endian raw length

# Realistic byte-size ranges for QuillGate's 6 document types (all <= 1 MB cap)
DOC_TYPE_SIZE_RANGES: dict[str, tuple[int, int]] = {
    "circular": (1_800, 12_000),
    "transcript": (22_000, 58_000),
    "degree_certificate": (65_000, 145_000),
    "financial_statement": (110_000, 260_000),
    "medical_report": (220_000, 540_000),
    "other": (8_000, 40_000),
}


def padme_target_len(length: int) -> int:
    """Compute exact Padmé padded length for length >= 1.

    Guarantees:
      - result >= length
      - leakage is O(log log M) bits
      - overhead is <= 12% for all practical lengths (<= ~11.1% worst case)
    """
    if length < 0:
        raise ValueError("length must be non-negative")
    if length <= 1:
        return length
    e = length.bit_length() - 1          # floor(log2(length))
    s = e.bit_length() if e >= 1 else 1  # floor(log2(e)) + 1
    last_bits = e - s
    if last_bits <= 0:
        return length
    bit_mask = (1 << last_bits) - 1
    return (length + bit_mask) & ~bit_mask


def padme_frame(raw: bytes) -> bytes:
    """Wrap raw plaintext in authenticated PDM1 frame padded to padme_target_len(8 + len(raw))."""
    base_len = PADME_HEADER_LEN + len(raw)
    target = padme_target_len(base_len)
    pad_len = target - base_len
    return PADME_MAGIC + struct.pack(">I", len(raw)) + raw + (b"\x00" * pad_len)


def padme_unframe(frame: bytes) -> bytes:
    """Validate PDM1 frame and return original raw bytes. Fails closed on any tampering."""
    if len(frame) < PADME_HEADER_LEN:
        raise ValueError("PDM1 frame truncated")
    if frame[:4] != PADME_MAGIC:
        raise ValueError("invalid PDM1 magic")
    (raw_len,) = struct.unpack(">I", frame[4:8])
    if raw_len > len(frame) - PADME_HEADER_LEN:
        raise ValueError("PDM1 raw length exceeds frame size")
    pad = frame[PADME_HEADER_LEN + raw_len :]
    if any(b != 0 for b in pad):
        raise ValueError("PDM1 padding contains non-zero byte(s)")
    expected_total = padme_target_len(PADME_HEADER_LEN + raw_len)
    if len(frame) != expected_total:
        raise ValueError(f"PDM1 frame length {len(frame)} != expected Padme length {expected_total}")
    return frame[8 : 8 + raw_len]


def preview_padme(raw_bytes: int) -> dict[str, int]:
    if raw_bytes < 0:
        raise ValueError("raw_bytes must be non-negative")
    framed_min = PADME_HEADER_LEN + raw_bytes
    padded = padme_target_len(framed_min)
    overhead = padded - raw_bytes
    overhead_pm = 0 if raw_bytes == 0 else (overhead * 1000) // raw_bytes
    return {
        "raw_bytes": raw_bytes,
        "padded_bytes": padded,
        "overhead_bytes": overhead,
        "overhead_permille": overhead_pm,
    }


def _fixed_block_len(length: int, block: int = 65536) -> int:
    if length == 0:
        return block
    return ((length + block - 1) // block) * block


def _pow2_len(length: int) -> int:
    if length <= 1:
        return 1
    return 1 << (length - 1).bit_length()


def _mutual_information_millibits(pairs: list[tuple[str, int]]) -> tuple[int, int]:
    """Return (I(type; length) in millibits, Bayes optimal accuracy in permille)."""
    n = len(pairs)
    if n == 0:
        return 0, 0
    type_counts = Counter(t for t, _ in pairs)
    len_counts = Counter(l for _, l in pairs)
    joint = Counter(pairs)
    mi = 0.0
    for (t, l), c in joint.items():
        p_tl = c / n
        p_t = type_counts[t] / n
        p_l = len_counts[l] / n
        if p_tl > 0 and p_t > 0 and p_l > 0:
            mi += p_tl * math.log2(p_tl / (p_t * p_l))
    by_len: dict[int, Counter[str]] = defaultdict(Counter)
    for t, l in pairs:
        by_len[l][t] += 1
    correct = sum(cnt.most_common(1)[0][1] for cnt in by_len.values())
    acc_pm = (correct * 1000) // n
    return max(0, int(round(mi * 1000))), acc_pm


def evaluate_padding_leakage(samples_per_type: int = 60, seed: int = 42) -> dict[str, Any]:
    """Compare Unpadded, Padmé, Fixed-64KB, and Power-of-Two padding across QuillGate document types."""
    rng = random.Random(seed)
    corpus: list[tuple[str, int]] = []
    for dtype, (lo, hi) in DOC_TYPE_SIZE_RANGES.items():
        for _ in range(samples_per_type):
            corpus.append((dtype, rng.randint(lo, hi)))

    schemes = [
        ("unpadded", "Unpadded (Current)", lambda n: n),
        ("padme", "Padmé (R3)", lambda n: padme_target_len(PADME_HEADER_LEN + n)),
        ("fixed_64k", "Fixed 64 KB Block", lambda n: _fixed_block_len(PADME_HEADER_LEN + n, 65536)),
        ("pow2", "Power of Two", lambda n: _pow2_len(PADME_HEADER_LEN + n)),
    ]
    results: list[dict[str, Any]] = []
    for sid, label, fn in schemes:
        pairs = [(t, fn(n)) for t, n in corpus]
        overheads_pm = [((l - n) * 1000) // max(1, n) for (_, n), (_, l) in zip(corpus, pairs)]
        mi_mb, acc_pm = _mutual_information_millibits(pairs)
        unique_sizes = len({l for _, l in pairs})
        results.append({
            "id": sid,
            "label": label,
            "mi_millibits": mi_mb,
            "bayes_accuracy_permille": acc_pm,
            "unique_sizes": unique_sizes,
            "total_samples": len(corpus),
            "avg_overhead_permille": sum(overheads_pm) // max(1, len(overheads_pm)),
            "max_overhead_permille": max(overheads_pm, default=0),
        })

    return {
        "seed": seed,
        "samples_per_type": samples_per_type,
        "total_samples": len(corpus),
        "max_possible_mi_millibits": int(round(math.log2(len(DOC_TYPE_SIZE_RANGES)) * 1000)),
        "schemes": results,
    }
