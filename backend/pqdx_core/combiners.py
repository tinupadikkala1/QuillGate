"""backend/pqdx_core/combiners.py - Pluggable Hybrid KEM combiners & attack simulator (R1).

Grounded in:
  - Giacon, Heuer & Poettering, "KEM Combiners", PKC 2018.
  - Barbosa et al., "X-Wing: The Hybrid KEM You've Been Looking For", IACR ePrint 2024/039.
  - Connolly et al., "Starfighters -- on the general applicability of X-Wing", IACR ePrint 2025/1397.
  - IETF draft-irtf-cfrg-hybrid-kems.

All outputs use integers only (canonical-JSON safe; zero floats).
"""
from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Sequence

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import lp, sha256

DEFAULT_COMBINER = "PQDX2-KitchenSink"
QSF_ELIGIBLE_PQ_KEMS = frozenset({"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"})

COMBINER_SPECS: dict[str, dict[str, Any]] = {
    "PQDX2-KitchenSink": {
        "id": "PQDX2-KitchenSink",
        "label": "KitchenSink (HKDF-SHA256)",
        "production_safe": True,
        "requires_c2pri": False,
        "requires_two_components": False,
        "kdf": "HKDF-SHA256",
        "transcript_binding": "full",
        "omits_pq_ct": False,
        "summary": "Default PQDX v2 combiner. Hashes all shared secrets, all ciphertexts, and all recipient public keys.",
        "reference": "Giacon, Heuer & Poettering (PKC 2018); PQDX v2 baseline",
    },
    "PQDX2-QSF": {
        "id": "PQDX2-QSF",
        "label": "QSF / X-Wing Style (SHA3-256)",
        "production_safe": True,
        "requires_c2pri": True,
        "requires_two_components": True,
        "kdf": "SHA3-256",
        "transcript_binding": "qsf_c2pri",
        "omits_pq_ct": True,
        "summary": "Omits the C2PRI post-quantum ciphertext (ML-KEM) from the KDF input, hashing only the classical ct/pk + domain label.",
        "reference": "Barbosa et al. (ePrint 2024/039); Connolly et al. (ePrint 2025/1397)",
    },
    "PQDX2-DualPRF": {
        "id": "PQDX2-DualPRF",
        "label": "Dual-PRF Cascade (HMAC-SHA256)",
        "production_safe": True,
        "requires_c2pri": False,
        "requires_two_components": False,
        "kdf": "HMAC-SHA256 (dual-PRF)",
        "transcript_binding": "full",
        "omits_pq_ct": False,
        "summary": "Symmetric HMAC-SHA256 dual-PRF extraction plus full transcript binding; resists an adversarially biased component secret.",
        "reference": "Giacon, Heuer & Poettering (PKC 2018); Bellare Dual-PRF framework",
    },
    "LAB-NaiveXOR": {
        "id": "LAB-NaiveXOR",
        "label": "Naive XOR (LAB ONLY - INSECURE)",
        "production_safe": False,
        "requires_c2pri": False,
        "requires_two_components": False,
        "kdf": "XOR (none)",
        "transcript_binding": "none",
        "omits_pq_ct": True,
        "summary": "Intentionally vulnerable baseline for R1 attack simulations. Blocked from real document encryption.",
        "reference": "Negative control demonstrating why transcript-bound combiners are required",
    },
}


def list_combiners() -> list[dict[str, Any]]:
    return [dict(v) for v in COMBINER_SPECS.values()]


def _profile_has_qsf_pq_kem(kem_algs: Sequence[str]) -> bool:
    return len(kem_algs) == 2 and any(a in QSF_ELIGIBLE_PQ_KEMS for a in kem_algs)


def _split_qsf_indices(kem_algs: Sequence[str]) -> tuple[int, int]:
    """Return (trad_idx, pq_idx) for a 2-component profile with a C2PRI PQ KEM."""
    if len(kem_algs) != 2:
        raise ValueError("PQDX2-QSF requires exactly 2 KEM components")
    pq_indices = [i for i, a in enumerate(kem_algs) if a in QSF_ELIGIBLE_PQ_KEMS]
    if not pq_indices:
        raise ValueError(f"PQDX2-QSF requires a C2PRI PQ KEM ({sorted(QSF_ELIGIBLE_PQ_KEMS)})")
    pq_idx = pq_indices[-1]
    trad_idx = 1 - pq_idx
    return trad_idx, pq_idx


def validate_combiner_for_profile(
    combiner_id: str,
    kem_algs: Sequence[str],
    *,
    allow_lab_only: bool = False,
) -> dict[str, Any]:
    spec = COMBINER_SPECS.get(combiner_id)
    if spec is None:
        raise ValueError(f"Unknown KEM combiner: {combiner_id}")
    if not spec["production_safe"] and not allow_lab_only:
        raise ValueError(f"Combiner '{combiner_id}' is lab-only and cannot be used for real documents")
    if spec["requires_two_components"] and len(kem_algs) != 2:
        raise ValueError(f"Combiner '{combiner_id}' requires a 2-component hybrid profile (got {len(kem_algs)})")
    if spec["requires_c2pri"] and not _profile_has_qsf_pq_kem(kem_algs):
        raise ValueError(
            f"Combiner '{combiner_id}' requires a C2PRI-eligible PQ KEM ({sorted(QSF_ELIGIBLE_PQ_KEMS)})"
        )
    return spec


def _transcript_info(
    tag: bytes,
    profile_name: str,
    doc_id: str,
    sender_id: str,
    recipient_id: str,
    recipient_key_id: str,
    kem_ciphertexts: Sequence[bytes],
    recipient_kem_public_keys: Sequence[bytes],
) -> bytes:
    return (
        lp(tag)
        + lp(profile_name.encode())
        + lp(doc_id.encode())
        + lp(sender_id.encode())
        + lp(recipient_id.encode())
        + lp(recipient_key_id.encode())
        + lp(b"".join(lp(c) for c in kem_ciphertexts))
        + lp(b"".join(lp(k) for k in recipient_kem_public_keys))
    )


def kdf_input_size_bytes(
    combiner_id: str,
    shared_secrets: Sequence[bytes],
    profile_name: str,
    doc_id: str,
    sender_id: str,
    recipient_id: str,
    recipient_key_id: str,
    kem_ciphertexts: Sequence[bytes],
    recipient_kem_public_keys: Sequence[bytes],
    kem_algs: Sequence[str] = (),
) -> tuple[int, int]:
    """Return (kdf_input_bytes, ct_bytes_omitted)."""
    total_ct = sum(len(c) for c in kem_ciphertexts)
    if combiner_id == "PQDX2-KitchenSink":
        info = _transcript_info(
            b"PQDX2/kek", profile_name, doc_id, sender_id, recipient_id, recipient_key_id,
            kem_ciphertexts, recipient_kem_public_keys,
        )
        return sum(len(s) for s in shared_secrets) + len(info), 0
    if combiner_id == "PQDX2-QSF":
        if kem_algs:
            trad_idx, pq_idx = _split_qsf_indices(kem_algs)
        else:
            trad_idx, pq_idx = 0, 1
        label = (
            lp(b"PQDX2/qsf/v1")
            + lp(profile_name.encode())
            + lp(doc_id.encode())
            + lp(sender_id.encode())
            + lp(recipient_id.encode())
            + lp(recipient_key_id.encode())
        )
        size = (
            len(shared_secrets[pq_idx])
            + len(shared_secrets[trad_idx])
            + len(kem_ciphertexts[trad_idx])
            + len(recipient_kem_public_keys[trad_idx])
            + len(label)
        )
        return size, len(kem_ciphertexts[pq_idx])
    if combiner_id == "PQDX2-DualPRF":
        info = _transcript_info(
            b"PQDX2/dualprf/v1", profile_name, doc_id, sender_id, recipient_id, recipient_key_id,
            kem_ciphertexts, recipient_kem_public_keys,
        )
        return sum(len(s) for s in shared_secrets) + len(info), 0
    if combiner_id == "LAB-NaiveXOR":
        return sum(len(s) for s in shared_secrets), total_ct
    raise ValueError(f"Unknown KEM combiner: {combiner_id}")


def derive_kek_with_combiner(
    combiner_id: str,
    shared_secrets: Sequence[bytes],
    profile_name: str,
    doc_id: str,
    sender_id: str,
    recipient_id: str,
    recipient_key_id: str,
    kem_ciphertexts: Sequence[bytes],
    recipient_kem_public_keys: Sequence[bytes],
    *,
    kem_algs: Sequence[str] = (),
    allow_lab_only: bool = False,
) -> bytes:
    """Derive a 32-byte KEK using the specified combiner."""
    if not shared_secrets:
        raise ValueError("shared_secrets must be non-empty")
    if kem_algs:
        validate_combiner_for_profile(combiner_id, kem_algs, allow_lab_only=allow_lab_only)
    elif combiner_id == "LAB-NaiveXOR" and not allow_lab_only:
        raise ValueError("Combiner 'LAB-NaiveXOR' is lab-only and cannot be used for real documents")
    elif combiner_id == "PQDX2-QSF" and len(shared_secrets) != 2:
        raise ValueError("PQDX2-QSF requires exactly 2 KEM components")

    if combiner_id == "PQDX2-KitchenSink":
        ikm = b"".join(shared_secrets)
        salt = sha256(b"PQDX2/hkdf-salt/" + profile_name.encode())
        info = _transcript_info(
            b"PQDX2/kek", profile_name, doc_id, sender_id, recipient_id, recipient_key_id,
            kem_ciphertexts, recipient_kem_public_keys,
        )
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)

    if combiner_id == "PQDX2-QSF":
        if kem_algs:
            trad_idx, pq_idx = _split_qsf_indices(kem_algs)
        else:
            trad_idx, pq_idx = 0, 1
        label = (
            lp(b"PQDX2/qsf/v1")
            + lp(profile_name.encode())
            + lp(doc_id.encode())
            + lp(sender_id.encode())
            + lp(recipient_id.encode())
            + lp(recipient_key_id.encode())
        )
        h = hashlib.sha3_256()
        h.update(shared_secrets[pq_idx])
        h.update(shared_secrets[trad_idx])
        h.update(kem_ciphertexts[trad_idx])
        h.update(recipient_kem_public_keys[trad_idx])
        h.update(label)
        return h.digest()

    if combiner_id == "PQDX2-DualPRF":
        ctx = sha256(
            _transcript_info(
                b"PQDX2/dualprf/v1", profile_name, doc_id, sender_id, recipient_id, recipient_key_id,
                kem_ciphertexts, recipient_kem_public_keys,
            )
        )
        if len(shared_secrets) == 1:
            return hmac.new(shared_secrets[0], b"PQDX2/dualprf/single" + ctx, hashlib.sha256).digest()
        # Symmetric dual-PRF combine for 2+ secrets:
        # First fold forward cascade, then XOR with reverse-order HMAC keyed by the last secret.
        fwd = ctx
        for i, ss in enumerate(shared_secrets):
            fwd = hmac.new(ss, lp(fwd) + i.to_bytes(2, "big") + ctx, hashlib.sha256).digest()
        rev = ctx
        for i in range(len(shared_secrets) - 1, -1, -1):
            rev = hmac.new(shared_secrets[i], lp(rev) + (0xFF00 + i).to_bytes(2, "big") + ctx, hashlib.sha256).digest()
        combined = bytes(a ^ b for a, b in zip(fwd, rev))
        return hmac.new(ctx, b"PQDX2/dualprf/final" + combined, hashlib.sha256).digest()

    if combiner_id == "LAB-NaiveXOR":
        out = bytearray(32)
        for ss in shared_secrets:
            padded = (ss + b"\x00" * 32)[:32]
            for j in range(32):
                out[j] ^= padded[j]
        return bytes(out)

    raise ValueError(f"Unknown KEM combiner: {combiner_id}")


def _mutate_first_byte(data: bytes) -> bytes:
    if not data:
        return b"\x01"
    return bytes([data[0] ^ 0xFF]) + data[1:]


def run_combiner_attacks(
    combiner_id: str,
    profile_name: str,
    kem_algs: Sequence[str],
    shared_secrets: Sequence[bytes],
    kem_ciphertexts: Sequence[bytes],
    recipient_pks: Sequence[bytes],
) -> list[dict[str, Any]]:
    """Run ATK-01..ATK-05 against a combiner using real component vectors."""
    def _d(sss: Sequence[bytes], cts: Sequence[bytes], pks: Sequence[bytes]) -> bytes:
        return derive_kek_with_combiner(
            combiner_id, sss, profile_name, "r1-lab-doc", "inst-a", "inst-b", "key-r1",
            cts, pks, kem_algs=kem_algs, allow_lab_only=True,
        )

    base = _d(shared_secrets, kem_ciphertexts, recipient_pks)
    results: list[dict[str, Any]] = []

    # ATK-01: First component secret zeroed/compromised -> output must change & not expose second secret directly
    zeroed_0 = [b"\x00" * len(shared_secrets[0])] + list(shared_secrets[1:])
    k1 = _d(zeroed_0, kem_ciphertexts, recipient_pks)
    leaks_ss1 = len(shared_secrets) > 1 and k1 == shared_secrets[1][:32]
    ok1 = (k1 != base) and (not leaks_ss1)
    results.append({
        "id": "ATK-01",
        "name": "Component-0 Secret Compromise",
        "passed": ok1,
        "detail": "Derived KEK stayed bound and did not leak component-1 secret." if ok1 else "KEK exposed component-1 secret directly!",
    })

    # ATK-02: Second component secret zeroed/compromised (or skipped for 1-component)
    if len(shared_secrets) >= 2:
        zeroed_1 = [shared_secrets[0], b"\x00" * len(shared_secrets[1])] + list(shared_secrets[2:])
        k2 = _d(zeroed_1, kem_ciphertexts, recipient_pks)
        leaks_ss0 = k2 == shared_secrets[0][:32]
        ok2 = (k2 != base) and (not leaks_ss0)
        results.append({
            "id": "ATK-02",
            "name": "Component-1 Secret Compromise",
            "passed": ok2,
            "detail": "Derived KEK stayed bound and did not leak component-0 secret." if ok2 else "KEK exposed component-0 secret directly!",
        })
    else:
        results.append({
            "id": "ATK-02",
            "name": "Component-1 Secret Compromise",
            "passed": True,
            "detail": "Single-component profile (N/A).",
        })

    # ATK-03: Traditional / primary ciphertext substitution while holding shared secrets fixed
    trad_idx = _split_qsf_indices(kem_algs)[0] if (combiner_id == "PQDX2-QSF" and len(kem_algs) == 2) else 0
    mut_cts = list(kem_ciphertexts)
    mut_cts[trad_idx] = _mutate_first_byte(mut_cts[trad_idx])
    k3 = _d(shared_secrets, mut_cts, recipient_pks)
    ok3 = k3 != base
    results.append({
        "id": "ATK-03",
        "name": "Ciphertext Substitution Binding",
        "passed": ok3,
        "detail": "KEK changed on mutated ciphertext." if ok3 else "VULNERABLE: ciphertext mutation ignored!",
    })

    # ATK-04: Recipient public-key misbinding
    mut_pks = list(recipient_pks)
    mut_pks[trad_idx] = _mutate_first_byte(mut_pks[trad_idx])
    k4 = _d(shared_secrets, kem_ciphertexts, mut_pks)
    ok4 = k4 != base
    results.append({
        "id": "ATK-04",
        "name": "Recipient Public-Key Misbinding",
        "passed": ok4,
        "detail": "KEK changed on swapped recipient public key." if ok4 else "VULNERABLE: recipient public key ignored!",
    })

    # ATK-05: Cross-component reflection / order swap (catches commutative XOR!)
    if len(shared_secrets) >= 2:
        swapped_ss = [shared_secrets[1], shared_secrets[0]] + list(shared_secrets[2:])
        k5 = _d(swapped_ss, kem_ciphertexts, recipient_pks)
        ok5 = k5 != base
        results.append({
            "id": "ATK-05",
            "name": "Component Order Swap / Commutativity",
            "passed": ok5,
            "detail": "KEK distinguishes component order." if ok5 else "VULNERABLE: combiner is commutative (ss0^ss1 == ss1^ss0)!",
        })
    else:
        results.append({
            "id": "ATK-05",
            "name": "Component Order Swap / Commutativity",
            "passed": True,
            "detail": "Single-component profile (N/A).",
        })

    return results


def benchmark_combiners(
    profile_name: str,
    kem_algs: Sequence[str],
    shared_secrets: Sequence[bytes],
    kem_ciphertexts: Sequence[bytes],
    recipient_pks: Sequence[bytes],
    *,
    iterations: int = 50,
) -> list[dict[str, Any]]:
    """Run microbenchmarks and ATK-01..ATK-05 for every combiner eligible on this profile."""
    out: list[dict[str, Any]] = []
    for cid, spec in COMBINER_SPECS.items():
        if spec["requires_two_components"] and len(kem_algs) != 2:
            continue
        if spec["requires_c2pri"] and not _profile_has_qsf_pq_kem(kem_algs):
            continue
        in_bytes, omitted_bytes = kdf_input_size_bytes(
            cid, shared_secrets, profile_name, "r1-lab-doc", "inst-a", "inst-b", "key-r1",
            kem_ciphertexts, recipient_pks, kem_algs=kem_algs,
        )
        t0 = time.perf_counter_ns()
        for _ in range(iterations):
            derive_kek_with_combiner(
                cid, shared_secrets, profile_name, "r1-lab-doc", "inst-a", "inst-b", "key-r1",
                kem_ciphertexts, recipient_pks, kem_algs=kem_algs, allow_lab_only=True,
            )
        total_us = max(1, (time.perf_counter_ns() - t0) // 1000)
        avg_us = max(1, total_us // max(1, iterations))
        attacks = run_combiner_attacks(
            cid, profile_name, kem_algs, shared_secrets, kem_ciphertexts, recipient_pks,
        )
        out.append({
            "combiner_id": cid,
            "label": spec["label"],
            "production_safe": spec["production_safe"],
            "kdf": spec["kdf"],
            "omits_pq_ct": spec["omits_pq_ct"],
            "kdf_input_bytes": in_bytes,
            "ct_bytes_omitted": omitted_bytes,
            "iterations": iterations,
            "total_us": total_us,
            "avg_derive_us": avg_us,
            "attacks_passed": sum(1 for a in attacks if a["passed"]),
            "attacks_total": len(attacks),
            "attacks": attacks,
        })
    return out
