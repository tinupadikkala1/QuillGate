"""backend/pqdx_core/scoring.py - multi-criteria scoring of cryptographic profiles, shared by the Mosca advisor (A10)
and the Deployment Index (A11). Pure integer arithmetic: every output is JSON- and canonical-JSON-safe (no floats).

The static tables below are ASSUMPTIONS made explicit and editable in code review. They are used for the security and
maturity criteria always, and for size and latency only when no benchmark measurement is available."""
from typing import Any, Dict, List, Mapping, Sequence

CRITERIA = ("security", "maturity", "size", "latency")

# kind, family (hardness assumption), NIST post-quantum category (0 = not quantum-resistant), bytes on the wire per use
# (KEM: ciphertext length; signature: signature length, ECDSA = maximum DER length), typical cost in microseconds for the
# operations a send+verify performs (order of magnitude only), and standardisation status.
ALGORITHM_FACTS: Dict[str, Dict[str, Any]] = {
    "X25519":             {"kind": "kem", "family": "classical", "category": 0, "bytes": 32,   "us": 100,    "standard": "final"},
    "ML-KEM-512":         {"kind": "kem", "family": "lattice",   "category": 1, "bytes": 768,  "us": 100,    "standard": "final"},
    "ML-KEM-768":         {"kind": "kem", "family": "lattice",   "category": 3, "bytes": 1088, "us": 150,    "standard": "final"},
    "ML-KEM-1024":        {"kind": "kem", "family": "lattice",   "category": 5, "bytes": 1568, "us": 200,    "standard": "final"},
    "HQC-192":            {"kind": "kem", "family": "code",      "category": 3, "bytes": 9042, "us": 1500,   "standard": "draft"},
    "ECDSA-P256":         {"kind": "sig", "family": "classical", "category": 0, "bytes": 72,   "us": 300,    "standard": "final"},
    "ML-DSA-44":          {"kind": "sig", "family": "lattice",   "category": 2, "bytes": 2420, "us": 250,    "standard": "final"},
    "ML-DSA-65":          {"kind": "sig", "family": "lattice",   "category": 3, "bytes": 3309, "us": 400,    "standard": "final"},
    "ML-DSA-87":          {"kind": "sig", "family": "lattice",   "category": 5, "bytes": 4627, "us": 600,    "standard": "final"},
    "SLH-DSA-SHA2-128s":  {"kind": "sig", "family": "hash",      "category": 1, "bytes": 7856, "us": 150000, "standard": "final"},
}

# id -> (name, kem components, sig components, rank); identical to the profile registry of section 5.0.5.
PROFILES: Dict[int, Dict[str, Any]] = {
    1: {"name": "CLASSICAL",  "kem": ("X25519",),                "sig": ("ECDSA-P256",),                         "rank": 10},
    2: {"name": "LATTICE",    "kem": ("ML-KEM-768",),            "sig": ("ML-DSA-65",),                          "rank": 30},
    3: {"name": "HYBRID",     "kem": ("X25519", "ML-KEM-768"),   "sig": ("ECDSA-P256", "ML-DSA-65"),             "rank": 40},
    4: {"name": "NONLATTICE", "kem": ("HQC-192",),               "sig": ("SLH-DSA-SHA2-128s",),                  "rank": 50},
    5: {"name": "CROSS_DUAL", "kem": ("ML-KEM-768", "HQC-192"),  "sig": ("ML-DSA-65", "SLH-DSA-SHA2-128s"),      "rank": 60},
    6: {"name": "LATTICE_L1", "kem": ("ML-KEM-512",),            "sig": ("ML-DSA-44",),                          "rank": 20},
    7: {"name": "LATTICE_L5", "kem": ("ML-KEM-1024",),           "sig": ("ML-DSA-87",),                          "rank": 35},
}

# Weight presets: integer percentages that sum to 100.
WEIGHT_PRESETS: Dict[str, Dict[str, int]] = {
    "balanced":   {"security": 35, "maturity": 15, "size": 25, "latency": 25},
    "standard":   {"security": 25, "maturity": 15, "size": 30, "latency": 30},
    "archival":   {"security": 55, "maturity": 20, "size": 15, "latency": 10},
    "bulk":       {"security": 20, "maturity": 10, "size": 30, "latency": 40},
    "cost_first": {"security": 20, "maturity": 10, "size": 35, "latency": 35},
}


def _side_strength(components: Sequence[str]) -> int:
    """A hybrid/dual side is as strong as its STRONGEST component (an attacker must break all of them)."""
    return max(ALGORITHM_FACTS[a]["category"] for a in components)


def has_pq_on_both_sides(profile_id: int) -> bool:
    p = PROFILES[profile_id]
    return _side_strength(p["kem"]) > 0 and _side_strength(p["sig"]) > 0


def profile_strength(profile_id: int) -> int:
    """NIST post-quantum category (0..5) of the weaker side; 0 when either side is classical only."""
    p = PROFILES[profile_id]
    return min(_side_strength(p["kem"]), _side_strength(p["sig"]))


def security_points(profile_id: int) -> int:
    """0..100. 16 points per NIST category step of the weaker side, +20 for defence in depth (two different hardness
    assumptions on BOTH sides), capped at 100. CLASSICAL = 0."""
    p = PROFILES[profile_id]
    strength = profile_strength(profile_id)
    fam_kem = len({ALGORITHM_FACTS[a]["family"] for a in p["kem"]})
    fam_sig = len({ALGORITHM_FACTS[a]["family"] for a in p["sig"]})
    diversity = 1 if min(fam_kem, fam_sig) >= 2 and strength > 0 else 0
    return min(100, strength * 16 + diversity * 20)


def maturity_points(profile_id: int) -> int:
    """100 when every component is a final standard; 70 when two components are combined by the experimental
    combiner of AD-06; 50 when any component is not yet a final standard."""
    p = PROFILES[profile_id]
    comps = p["kem"] + p["sig"]
    points = 100
    if len(p["kem"]) > 1 or len(p["sig"]) > 1:
        points = min(points, 70)
    if any(ALGORITHM_FACTS[a]["standard"] != "final" for a in comps):
        points = min(points, 50)
    return points


def static_size_bytes(profile_id: int) -> int:
    """Cryptographic bytes added to a package: one ciphertext per KEM component plus one signature per sig component."""
    p = PROFILES[profile_id]
    return sum(ALGORITHM_FACTS[a]["bytes"] for a in p["kem"] + p["sig"])


def static_latency_us(profile_id: int) -> int:
    p = PROFILES[profile_id]
    return sum(ALGORITHM_FACTS[a]["us"] for a in p["kem"] + p["sig"])


def static_metrics(profile_id: int) -> Dict[str, int]:
    return {"security": security_points(profile_id), "maturity": maturity_points(profile_id),
            "size": static_size_bytes(profile_id), "latency": static_latency_us(profile_id)}


def normalise_weights(raw: Mapping[str, int]) -> Dict[str, int]:
    """Scales non-negative integer weights so they sum to exactly 100 (largest-remainder method, ties by criterion order)."""
    if set(raw.keys()) != set(CRITERIA) or any((not isinstance(v, int)) or isinstance(v, bool) or v < 0 for v in raw.values()):
        raise ValueError("weights need the four integer criteria security, maturity, size, latency (>= 0)")
    total = sum(raw.values())
    if total == 0:
        raise ValueError("at least one weight must be positive")
    base = {c: raw[c] * 100 // total for c in CRITERIA}
    rest = 100 - sum(base.values())
    order = sorted(CRITERIA, key=lambda c: (-(raw[c] * 100 % total), CRITERIA.index(c)))
    for c in order[:rest]:
        base[c] += 1
    return base


def apply_urgency(weights: Mapping[str, int], urgency: str) -> Dict[str, int]:
    """`urgent` moves up to 15 weight points from security to latency; `normal` changes nothing."""
    if urgency not in ("normal", "urgent"):
        raise ValueError("urgency must be normal or urgent")
    w = dict(weights)
    if urgency == "urgent":
        moved = min(15, w["security"])
        w["security"] -= moved
        w["latency"] += moved
    return w


def shift_size_weight_if_negligible(weights: Mapping[str, int], max_overhead_bytes: int, payload_bytes: int) -> Dict[str, int]:
    """Large-file rule: when the largest candidate overhead is at most 2 % of the payload, package size cannot matter,
    so its weight moves to security."""
    w = dict(weights)
    if payload_bytes > 0 and max_overhead_bytes * 50 <= payload_bytes:
        w["security"] += w["size"]
        w["size"] = 0
    return w


def log2_milli(v: int) -> int:
    """floor(1000 * log2(v)) for an integer v >= 1, computed with integers only (so results are identical on every platform)."""
    if not isinstance(v, int) or v < 1:
        raise ValueError("value must be a positive integer")
    n = v.bit_length() - 1
    x = (v << 40) >> n                      # v / 2^n in [1, 2) as a fixed-point number with 40 fractional bits
    frac = 0
    for _ in range(10):
        x = (x * x) >> 40
        frac <<= 1
        if x >= (2 << 40):
            x >>= 1
            frac |= 1
    return n * 1000 + frac * 1000 // 1024


def _log_min_max_inverse(values: Mapping[int, int]) -> Dict[int, int]:
    """0..1000, lower is better, on a LOGARITHMIC scale: sizes and latencies of the profiles differ by orders of magnitude and a
    linear scale would let the few slowest profiles flatten every other difference."""
    logs = {k: log2_milli(v) for k, v in values.items()}
    lo, hi = min(logs.values()), max(logs.values())
    if hi == lo:
        return {k: 1000 for k in logs}
    return {k: 1000 - (v - lo) * 1000 // (hi - lo) for k, v in logs.items()}


def score_profiles(metrics: Mapping[int, Mapping[str, int]], weights: Mapping[str, int]) -> List[Dict[str, Any]]:
    """Weighted score 0..1000 per profile, best first (ties: higher rank first, then lower id). security and maturity are on an
    absolute scale (points x 10); size and latency are log-scale min-max normalised across the candidate set (lower is better)."""
    if not metrics:
        return []
    if sum(weights.values()) != 100:
        raise ValueError("weights must sum to 100")
    size_n = _log_min_max_inverse({k: m["size"] for k, m in metrics.items()})
    lat_n = _log_min_max_inverse({k: m["latency"] for k, m in metrics.items()})
    rows = []
    for pid, m in metrics.items():
        norm = {"security": m["security"] * 10, "maturity": m["maturity"] * 10, "size": size_n[pid], "latency": lat_n[pid]}
        score = sum(weights[c] * norm[c] for c in CRITERIA) // 100
        rows.append({"profile_id": pid, "score": score, "norm": norm, "metrics": dict(m)})
    rows.sort(key=lambda r: (-r["score"], -PROFILES[r["profile_id"]]["rank"], r["profile_id"]))
    return rows


def pareto_front(metrics: Mapping[int, Mapping[str, int]]) -> List[int]:
    """Profiles not dominated on (security higher, size lower, latency lower). a dominates b iff a is at least as good on
    all three and strictly better on one."""
    def dominates(a: Mapping[str, int], b: Mapping[str, int]) -> bool:
        ge = a["security"] >= b["security"] and a["size"] <= b["size"] and a["latency"] <= b["latency"]
        gt = a["security"] > b["security"] or a["size"] < b["size"] or a["latency"] < b["latency"]
        return ge and gt
    return sorted(p for p, m in metrics.items() if not any(dominates(o, m) for q, o in metrics.items() if q != p))
