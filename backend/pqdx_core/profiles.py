"""backend/pqdx_core/profiles.py - cryptographic profile registry (section 5.0.5)."""
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Profile:
    """Immutable definition of a cryptographic protection profile."""

    id: int
    name: str
    kem: tuple[str, ...]
    sig: tuple[str, ...]
    rank: int
    category: str
    kdf: str = "HKDF-SHA256"
    aead: str = "AES-256-GCM"
    doc_hash: str = "SHA-256"
    sig_prehash: str = "SHA3-256"


PROFILES: dict[int, Profile] = {
    1: Profile(1, "CLASSICAL", ("X25519",), ("ECDSA-P256",), 10, "classical baseline"),
    2: Profile(2, "LATTICE", ("ML-KEM-768",), ("ML-DSA-65",), 30, "default PQC"),
    3: Profile(
        3,
        "HYBRID",
        ("X25519", "ML-KEM-768"),
        ("ECDSA-P256", "ML-DSA-65"),
        40,
        "hybrid (E1)",
    ),
    4: Profile(
        4,
        "NONLATTICE",
        ("HQC-192",),
        ("SLH-DSA-SHA2-128s",),
        50,
        "emergency (A1)",
    ),
    5: Profile(
        5,
        "CROSS_DUAL",
        ("ML-KEM-768", "HQC-192"),
        ("ML-DSA-65", "SLH-DSA-SHA2-128s"),
        60,
        "cross-family (A1)",
    ),
    6: Profile(
        6,
        "LATTICE_L1",
        ("ML-KEM-512",),
        ("ML-DSA-44",),
        20,
        "parameter comparison (E2)",
    ),
    7: Profile(
        7,
        "LATTICE_L5",
        ("ML-KEM-1024",),
        ("ML-DSA-87",),
        35,
        "parameter comparison (E2)",
    ),
}

HYBRID_EXPERIMENTAL_NOTE = (
    "Experimental combiner — a prototype design, not a reviewed production design"
)


def get_profile(profile_id: int) -> Profile:
    """Return a profile by id, raising KeyError if unknown."""
    if profile_id not in PROFILES:
        raise KeyError(f"unknown profile id: {profile_id}")
    return PROFILES[profile_id]


def is_profile_enabled(
    profile_id: int, enabled_kem: Iterable[str], enabled_sig: Iterable[str]
) -> tuple[bool, str | None]:
    """Check whether all KEM and signature algorithms of a profile are available."""
    p = get_profile(profile_id)
    kem_set = set(enabled_kem)
    sig_set = set(enabled_sig)
    missing = [a for a in p.kem if a not in kem_set] + [a for a in p.sig if a not in sig_set]
    if missing:
        return False, f"Not available in this liboqs build: {', '.join(missing)}"
    return True, None


def enabled_profile_ids(enabled_kem: Iterable[str], enabled_sig: Iterable[str]) -> set[int]:
    """Return the set of profile ids whose component algorithms are all enabled."""
    return {pid for pid in PROFILES if is_profile_enabled(pid, enabled_kem, enabled_sig)[0]}


def missing_key_coverage(
    profile_id: int,
    sender_sig_algs: Iterable[str],
    recipient_kem_algs: Iterable[str],
) -> list[dict[str, str]]:
    """Return list of missing {role, purpose, algorithm} gaps for sender S and recipient R."""
    p = get_profile(profile_id)
    s_set = set(sender_sig_algs)
    r_set = set(recipient_kem_algs)
    gaps: list[dict[str, str]] = []
    for alg in p.sig:
        if alg not in s_set:
            gaps.append({"role": "sender", "purpose": "sig", "algorithm": alg})
    for alg in p.kem:
        if alg not in r_set:
            gaps.append({"role": "recipient", "purpose": "kem", "algorithm": alg})
    return gaps
