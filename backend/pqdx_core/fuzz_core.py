"""backend/pqdx_core/fuzz_core.py - operator catalogue, deterministic mutation helpers, verdict logic and compliance matrix
for the adversarial package fuzzer (feature A11). Pure functions. Structure-aware mutators (which parse a package) live in
app/services/fuzz_service.py and are specified operator by operator in section A11."""
import hashlib
import random
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from .canonical import canonical_json

# Operator catalogue. `expect`: "reject" (the mutant MUST be rejected) or "warn" (MUST be accepted only with an explicit warning).
# `checks`: any ONE of these failing (or warning) counts as "as expected"; `errors`: error codes that count as rejected.
OPERATORS: Tuple[Dict[str, Any], ...] = (
    {"id": "FZ-01", "layer": "payload",   "title": "Flip one bit inside a chunk ciphertext",                    "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-02", "layer": "payload",   "title": "Flip one bit inside a chunk authentication tag",            "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-03", "layer": "payload",   "title": "Corrupt a chunk length prefix",                             "expect": "reject", "checks": ["CHK-01", "CHK-07"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-04", "layer": "payload",   "title": "Swap two chunks (reordering)",                              "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-05", "layer": "payload",   "title": "Drop the final chunk (truncation at a record boundary)",    "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-06", "layer": "payload",   "title": "Duplicate a chunk (insertion)",                             "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-07", "layer": "manifest",  "title": "Alter a manifest field (size, hash or title) without re-signing", "expect": "reject", "checks": ["CHK-08"], "errors": []},
    {"id": "FZ-08", "layer": "manifest",  "title": "Change nonce prefix or chunk parameters in the manifest",   "expect": "reject", "checks": ["CHK-08", "CHK-07"], "errors": []},
    {"id": "FZ-09", "layer": "signature", "title": "Strip one signature component",                             "expect": "reject", "checks": ["CHK-08"], "errors": []},
    {"id": "FZ-10", "layer": "signature", "title": "Profile downgrade: relabel the package as CLASSICAL and strip the post-quantum half", "expect": "reject", "checks": ["CHK-04", "CHK-08"], "errors": []},
    {"id": "FZ-11", "layer": "signature", "title": "Cross-institution key substitution (another institution's key id and signature)", "expect": "reject", "checks": ["CHK-05", "CHK-08"], "errors": []},
    {"id": "FZ-12", "layer": "wrap",      "title": "Substitute another recipient's key wrap",                   "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-13", "layer": "wrap",      "title": "Flip one bit inside a KEM ciphertext",                      "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-14", "layer": "wrap",      "title": "Flip one bit in the wrapped key or its nonce",              "expect": "reject", "checks": ["CHK-07"], "errors": []},
    {"id": "FZ-15", "layer": "policy",    "title": "Roll the policy version back",                              "expect": "reject", "checks": ["CHK-04", "CHK-08"], "errors": []},
    {"id": "FZ-16", "layer": "transport", "title": "Submit the identical package twice (replay)",               "expect": "reject", "checks": [], "errors": ["PACKAGE_REPLAY"]},
    {"id": "FZ-17", "layer": "transport", "title": "Truncate the package at 64 evenly spaced offsets and at every header boundary", "expect": "reject", "checks": ["CHK-01"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-18", "layer": "sweep",     "title": "Random single-bit flips over the whole package (seeded)",   "expect": "reject", "checks": ["CHK-01", "CHK-04", "CHK-05", "CHK-07", "CHK-08"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-19", "layer": "encoding",  "title": "Non-canonical encodings: padding, whitespace, trailing bits, upper-case hex", "expect": "reject", "checks": ["CHK-01"], "errors": ["PACKAGE_INVALID"]},
    {"id": "FZ-20", "layer": "bundle",    "title": "Verify an offline bundle after its status list has expired (stale revocation data)", "expect": "warn", "checks": ["OFF-02"], "errors": []},
    {"id": "FZ-21", "layer": "bundle",    "title": "Replace a public key inside the bundle's key entries",      "expect": "reject", "checks": ["OFF-03"], "errors": []},
    {"id": "FZ-22", "layer": "bundle",    "title": "Present a different platform key as trust anchor",          "expect": "reject", "checks": ["OFF-01"], "errors": []},
)

PASS_VERDICTS = ("rejected_as_expected", "warned_as_expected")
# Severity order, worst first. `rejected_other_reason` is secure but does not match the specification and needs review.
VERDICT_ORDER = ("crashed", "accepted", "accepted_silently", "rejected_other_reason", "rejected_as_expected", "warned_as_expected")
FAIL_VERDICTS = ("crashed", "accepted", "accepted_silently")


def _rng(seed: int, label: str) -> random.Random:
    return random.Random(int.from_bytes(hashlib.sha256(f"{seed}|{label}".encode()).digest()[:8], "big"))


def bitflip_positions(seed: int, label: str, n_bytes: int, count: int) -> List[Tuple[int, int]]:
    """`count` DISTINCT (byte_offset, bit) positions, sorted; identical for identical (seed, label, n_bytes, count)."""
    if n_bytes <= 0:
        return []
    picks = _rng(seed, label).sample(range(n_bytes * 8), min(count, n_bytes * 8))
    return sorted((p // 8, p % 8) for p in picks)


def flip_bit(data: bytes, offset: int, bit: int) -> bytes:
    if not 0 <= offset < len(data) or not 0 <= bit < 8:
        raise ValueError("bit position out of range")
    out = bytearray(data)
    out[offset] ^= 1 << bit
    return bytes(out)


def truncation_offsets(length: int, parts: int, boundaries: Sequence[int]) -> List[int]:
    """Lengths to truncate to: `parts` evenly spaced lengths in [0, length) plus every boundary (and boundary - 1), sorted, unique."""
    pts = {length * i // parts for i in range(parts)}
    for b in boundaries:
        pts.update({b, max(0, b - 1)})
    return sorted(p for p in pts if 0 <= p < length)


def swap_ranges(data: bytes, a: Tuple[int, int], b: Tuple[int, int]) -> bytes:
    """Swap two non-overlapping [start, end) ranges (a before b)."""
    (a0, a1), (b0, b1) = a, b
    if not 0 <= a0 < a1 <= b0 < b1 <= len(data):
        raise ValueError("ranges must be ordered, non-empty and non-overlapping")
    return data[:a0] + data[b0:b1] + data[a1:b0] + data[a0:a1] + data[b1:]


def classify(expected: Mapping[str, Any], observed: Mapping[str, Any]) -> str:
    """expected: an OPERATORS entry. observed: {"outcome": "accepted"|"rejected", "failed_checks": [...], "warned_checks": [...],
    "error_code": str|None, "exception": str|None}. Returns one of VERDICT_ORDER."""
    if observed.get("exception"):
        return "crashed"
    failed, warned = set(observed.get("failed_checks", [])), set(observed.get("warned_checks", []))
    wanted_checks, wanted_errors = set(expected["checks"]), set(expected["errors"])
    if expected["expect"] == "warn":
        if observed["outcome"] == "rejected":
            return "rejected_other_reason"
        return "warned_as_expected" if warned & wanted_checks else "accepted_silently"
    if observed["outcome"] == "accepted":
        return "accepted"
    if failed & wanted_checks or observed.get("error_code") in wanted_errors:
        return "rejected_as_expected"
    return "rejected_other_reason"


def worst_verdict(verdicts: Sequence[str]) -> str:
    if not verdicts:
        raise ValueError("no verdicts")
    return min(verdicts, key=VERDICT_ORDER.index)


def build_matrix(results: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """results: {"operator_id", "profile_id", "verdict", "mutants": int, "accepted_mutants": int}. One row per executed mutant
    group; several rows with the same (operator, profile) are folded using the worst verdict."""
    cells: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for r in results:
        cell = cells.setdefault(r["operator_id"], {}).setdefault(str(r["profile_id"]), {"verdicts": [], "mutants": 0, "accepted_mutants": 0})
        cell["verdicts"].append(r["verdict"])
        cell["mutants"] += r["mutants"]
        cell["accepted_mutants"] += r["accepted_mutants"]
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    total = passed = failed = nonconforming = mutants = accepted = 0
    for op in sorted(cells):
        out[op] = {}
        for pid in sorted(cells[op], key=int):
            c = cells[op][pid]
            v = worst_verdict(c["verdicts"])
            out[op][pid] = {"verdict": v, "mutants": c["mutants"], "accepted_mutants": c["accepted_mutants"]}
            total += 1
            mutants += c["mutants"]
            accepted += c["accepted_mutants"]
            if v in PASS_VERDICTS:
                passed += 1
            elif v in FAIL_VERDICTS:
                failed += 1
            else:
                nonconforming += 1
    return {"operators": sorted(out), "cells": out,
            "summary": {"total_cells": total, "pass_cells": passed, "fail_cells": failed, "nonconforming_cells": nonconforming,
                        "mutants_total": mutants, "mutants_accepted": accepted,
                        "compliance_permille": 0 if total == 0 else passed * 1000 // total}}


def report_hash_hex(report: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of the report WITHOUT its own `report_sha256_hex` member."""
    body = {k: v for k, v in report.items() if k != "report_sha256_hex"}
    return hashlib.sha256(canonical_json(body)).hexdigest()
