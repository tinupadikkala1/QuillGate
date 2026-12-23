"""backend/pqdx_core/risk.py - Mosca risk assessment, profile advisor, Quantum Exposure Score and CBOM builder (feature A10).
Pure functions: no database, no clock (the caller passes `now_iso`), no floats (all outputs are canonical-JSON safe)."""
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .canonical import canonical_json
from .scoring import (ALGORITHM_FACTS, PROFILES, WEIGHT_PRESETS, apply_urgency, has_pq_on_both_sides, profile_strength,
                      score_profiles, shift_size_weight_if_negligible, static_metrics)

DOCUMENT_TYPES = ("degree_certificate", "transcript", "medical_report", "financial_statement", "circular", "other")
TIER2_PROFILES = frozenset({3, 5, 7})          # HYBRID, CROSS_DUAL, LATTICE_L5: defence in depth or highest category
TIER_PRESET = {0: "cost_first", 1: "standard", 2: "archival"}
MIN_STRENGTH = {0: 0, 1: 3, 2: 3}                 # minimum NIST post-quantum category the weaker side must reach
BANDS = ((70, "CRITICAL"), (40, "HIGH"), (10, "MODERATE"), (0, "LOW"))
DAYS_PER_YEAR = 365

# Every number is an ASSUMPTION of the institution, stored in a signed, versioned `risk_models` row (section 4.2).
DEFAULT_MODEL: Dict[str, Any] = {
    "version": 1,
    "threat_horizon_years": 10,      # Z: years until a cryptographically relevant quantum computer is assumed to exist
    "migration_years": 3,            # Y: years the institution needs to migrate everything to post-quantum protection
    "extreme_margin_years": 10,      # tier 2 when X + Y >= Z + margin
    "shelf_life_years": {"degree_certificate": 50, "transcript": 50, "medical_report": 30,
                         "financial_statement": 10, "circular": 2, "other": 5},          # X defaults per document type
    "sensitivity": {"degree_certificate": 80, "transcript": 80, "medical_report": 100,
                    "financial_statement": 60, "circular": 10, "other": 30},             # exposure weight 1..100
}


def validate_model(m: Mapping[str, Any]) -> None:
    """Raises ValueError (mapped to RISK_MODEL_INVALID) unless the model is complete and within range."""
    def is_int(v: Any) -> bool:
        return isinstance(v, int) and not isinstance(v, bool)
    for key, lo, hi in (("version", 1, 10**9), ("threat_horizon_years", 1, 100), ("migration_years", 0, 50), ("extreme_margin_years", 1, 100)):
        if not is_int(m.get(key)) or not lo <= m[key] <= hi:
            raise ValueError(f"{key} must be an integer between {lo} and {hi}")
    for key, lo, hi in (("shelf_life_years", 1, 100), ("sensitivity", 1, 100)):
        table = m.get(key)
        if not isinstance(table, dict) or set(table.keys()) != set(DOCUMENT_TYPES):
            raise ValueError(f"{key} must contain exactly the document types {list(DOCUMENT_TYPES)}")
        if any(not is_int(v) or not lo <= v <= hi for v in table.values()):
            raise ValueError(f"every {key} value must be an integer between {lo} and {hi}")


def mosca(x: int, y: int, z: int, extreme_margin: int) -> Dict[str, Any]:
    """Mosca's inequality: data is at risk when X + Y > Z (X shelf life, Y migration time, Z years to a quantum computer).
    tier 0 = not at risk, 1 = at risk, 2 = at risk by at least `extreme_margin` years."""
    total = x + y
    tier = 2 if total >= z + extreme_margin else (1 if total > z else 0)
    return {"x_years": x, "y_years": y, "z_years": z, "sum_years": total, "at_risk": total > z, "tier": tier, "margin_years": total - z}


def blocked_reason(profile_id: int, tier: int) -> Optional[str]:
    """None when the profile is acceptable for the tier."""
    if tier >= 1 and not has_pq_on_both_sides(profile_id):
        return "MOSCA_CLASSICAL_BLOCKED"
    if profile_strength(profile_id) < MIN_STRENGTH[tier]:
        return "MOSCA_STRENGTH_BELOW_FLOOR"
    if tier == 2 and profile_id not in TIER2_PROFILES:
        return "MOSCA_NEEDS_DEFENSE_IN_DEPTH"
    return None


def assess(model: Mapping[str, Any], *, document_type: str, shelf_life_years: Optional[int], urgency: str, size_bytes: int,
           allowed_profile_ids: Sequence[int], enabled_profile_ids: Sequence[int],
           measured: Optional[Mapping[int, Mapping[str, int]]] = None) -> Dict[str, Any]:
    """The Mosca-driven profile advisor. `measured[pid]` may hold {"size": bytes, "latency": microseconds} from the latest
    benchmark; it is used only if it covers EVERY candidate (otherwise the static table is used for all)."""
    validate_model(model)
    if document_type not in DOCUMENT_TYPES:
        raise ValueError("unknown document type")
    x = model["shelf_life_years"][document_type] if shelf_life_years is None else shelf_life_years
    if not isinstance(x, int) or isinstance(x, bool) or not 1 <= x <= 100:
        raise ValueError("shelf_life_years must be an integer between 1 and 100")
    m = mosca(x, model["migration_years"], model["threat_horizon_years"], model["extreme_margin_years"])
    allowed = set(allowed_profile_ids)
    candidates: List[int] = []
    blocked: List[Dict[str, Any]] = []
    for pid in sorted(PROFILES):
        if pid not in enabled_profile_ids:
            blocked.append({"profile_id": pid, "reason": "NOT_ENABLED"})
        elif pid not in allowed:
            blocked.append({"profile_id": pid, "reason": "POLICY_NOT_ALLOWED"})
        elif blocked_reason(pid, m["tier"]):
            blocked.append({"profile_id": pid, "reason": blocked_reason(pid, m["tier"])})
        else:
            candidates.append(pid)
    metrics = {pid: static_metrics(pid) for pid in candidates}
    source = "static"
    if candidates and measured and all(pid in measured and "size" in measured[pid] and "latency" in measured[pid] for pid in candidates):
        for pid in candidates:
            metrics[pid]["size"], metrics[pid]["latency"] = measured[pid]["size"], measured[pid]["latency"]
        source = "benchmark"
    preset = TIER_PRESET[m["tier"]]
    weights = apply_urgency(WEIGHT_PRESETS[preset], urgency)
    if candidates:
        weights = shift_size_weight_if_negligible(weights, max(v["size"] for v in metrics.values()), size_bytes)
    ranking = score_profiles(metrics, weights)
    recommended = ranking[0]["profile_id"] if ranking else None
    rationale = [
        f"Mosca: X={m['x_years']} + Y={m['y_years']} = {m['sum_years']} years versus Z={m['z_years']} years -> "
        + ("AT RISK" if m["at_risk"] else "not at risk") + f" (tier {m['tier']}).",
    ]
    if m["tier"] >= 1:
        rationale.append("Profiles without post-quantum key establishment AND signatures are blocked, and the weaker side must reach NIST category 3.")
    if m["tier"] == 2:
        rationale.append("Margin is large: only profiles with defence in depth or NIST category 5 are accepted.")
    if recommended is None:
        rationale.append("No enabled profile satisfies both the Mosca tier and the active policy.")
    else:
        rationale.append(f"Recommended {PROFILES[recommended]['name']}: best weighted score under preset '{preset}'"
                         + (", urgent" if urgency == "urgent" else "") + f" ({source} cost figures).")
    return {"model_version": model["version"], "document_type": document_type, "urgency": urgency, "size_bytes": size_bytes,
            "mosca": m, "weights_preset": preset, "weights": weights, "metrics_source": source, "candidates": candidates,
            "blocked": blocked, "ranking": ranking, "recommended_profile_id": recommended, "rationale": rationale}


def check_choice(assessment: Mapping[str, Any], profile_id: int) -> Dict[str, Any]:
    """Enforcement: {"ok": True} or {"ok": False, "reason": <code>}. Used by prepare (R-POL-9) and by send (R-POL-10)."""
    if profile_id in assessment["candidates"]:
        return {"ok": True, "reason": "ok"}
    for b in assessment["blocked"]:
        if b["profile_id"] == profile_id:
            return {"ok": False, "reason": b["reason"]}
    return {"ok": False, "reason": "NOT_ENABLED"}


# ---------------- Quantum Exposure Score ----------------

def _parse(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def exposure_permille(shelf_life_years: int, elapsed_days: int, y: int, z: int) -> int:
    """How much of the 'harvest now, decrypt later' window a classical-only document is exposed to, 0..1000:
    (remaining secrecy need + migration time) / threat horizon, capped at 100 %. 1000 means Mosca's inequality is violated."""
    remaining_days = max(0, shelf_life_years * DAYS_PER_YEAR - max(0, elapsed_days))
    return min(1000, (remaining_days + y * DAYS_PER_YEAR) * 1000 // (z * DAYS_PER_YEAR))


def band(qes: int) -> str:
    for floor, name in BANDS:
        if qes >= floor:
            return name
    return "LOW"


def exposure(model: Mapping[str, Any], documents: Sequence[Mapping[str, Any]], now_iso: str) -> Dict[str, Any]:
    """documents: {id, document_type, shelf_life_years|None, sent_at, origin_pq_kem, current_pq_kem}. Only classical key
    establishment is exposed to harvest-now-decrypt-later. Two bounds are reported:
    qes_high assumes an attacker holds the ORIGINAL package copy (migration does not help), qes_low assumes the attacker
    only ever sees the CURRENT protection (migration helps). The truth lies in between."""
    validate_model(model)
    now = _parse(now_iso)
    y, z = model["migration_years"], model["threat_horizon_years"]
    sum_w = sum_we_high = sum_we_low = 0
    per_doc: Dict[str, Dict[str, int]] = {}
    for d in documents:
        x = model["shelf_life_years"][d["document_type"]] if d.get("shelf_life_years") is None else d["shelf_life_years"]
        w = model["sensitivity"][d["document_type"]]
        elapsed = max(0, (now - _parse(d["sent_at"])).days)
        e = exposure_permille(x, elapsed, y, z)
        e_high = 0 if d["origin_pq_kem"] else e
        e_low = 0 if d["current_pq_kem"] else e
        per_doc[d["id"]] = {"shelf_life_years": x, "weight": w, "e_high": e_high, "e_low": e_low}
        sum_w += w
        sum_we_high += w * e_high
        sum_we_low += w * e_low
    def score(sum_we: int) -> int:
        return 0 if sum_w == 0 else (sum_we + 5 * sum_w) // (10 * sum_w)
    qes_high, qes_low = score(sum_we_high), score(sum_we_low)
    top = sorted(per_doc.items(), key=lambda kv: (-(kv[1]["weight"] * kv[1]["e_high"]), kv[0]))[:20]
    return {
        "model_version": model["version"], "document_count": len(per_doc), "qes_high": qes_high, "qes_low": qes_low,
        "band_high": band(qes_high), "band_low": band(qes_low),
        "exposed_high": sum(1 for v in per_doc.values() if v["e_high"] > 0),
        "exposed_low": sum(1 for v in per_doc.values() if v["e_low"] > 0),
        "migrated_count": sum(1 for d in documents if not d["origin_pq_kem"] and d["current_pq_kem"]),
        "top_exposed": [{"id": k, **v} for k, v in top if v["e_high"] > 0],
        "per_document": per_doc,
    }


# ---------------- CBOM (cryptographic bill of materials) ----------------

SUPPORT_ALGORITHMS = {
    "AES-256-GCM": {"primitive": "ae", "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 5},
    "HKDF-SHA256": {"primitive": "kdf"},
    "SHA-256": {"primitive": "hash"},
    "SHA3-256": {"primitive": "hash"},
}
_STATE = {"active": "active", "retired": "deactivated", "revoked": "deactivated", "expired": "deactivated"}


def _alg_component(name: str) -> Dict[str, Any]:
    if name in SUPPORT_ALGORITHMS:
        props = dict(SUPPORT_ALGORITHMS[name])
        quantum_safe = "true"
    else:
        f = ALGORITHM_FACTS[name]
        props = {"primitive": "key-agree" if name == "X25519" else ("kem" if f["kind"] == "kem" else "signature"),
                 "nistQuantumSecurityLevel": f["category"]}
        quantum_safe = "true" if f["category"] > 0 else "false"
    return {"type": "cryptographic-asset", "bom-ref": f"alg:{name}", "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "properties": [{"name": "pqdx:quantum_safe", "value": quantum_safe}]}


def build_cbom(*, serial: str, generated_at: str, scope: str, policy_version: int, risk_model_version: int,
               keys: Sequence[Mapping[str, Any]], documents: Sequence[Mapping[str, Any]], exposure_result: Mapping[str, Any]) -> Dict[str, Any]:
    """CBOM vocabulary borrowed from CycloneDX 1.6 (`cryptoProperties`); it is NOT a schema-valid CycloneDX document.
    Contains public metadata only: no key material, no titles, no file names, no user data.
    keys: {id, purpose, algorithm, status, valid_from, valid_until, fingerprint_hex}
    documents: {id, document_type, profile_id, current_profile_id, sent_at, status}"""
    algs = set(SUPPORT_ALGORITHMS)
    for k in keys:
        algs.add(k["algorithm"])
    for d in documents:
        for pid in {d["profile_id"], d["current_profile_id"]}:
            algs.update(PROFILES[pid]["kem"] + PROFILES[pid]["sig"])
    comps: List[Dict[str, Any]] = [_alg_component(a) for a in sorted(algs)]
    deps: List[Dict[str, Any]] = []
    for k in keys:
        comps.append({"type": "cryptographic-asset", "bom-ref": f"key:{k['id']}", "name": f"{k['purpose']} public key",
                      "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                          "type": "public-key", "id": k["id"], "state": _STATE.get(k["status"], "deactivated"),
                          "algorithmRef": f"alg:{k['algorithm']}", "creationDate": k["valid_from"], "expirationDate": k["valid_until"]}},
                      "properties": [{"name": "pqdx:status", "value": k["status"]}, {"name": "pqdx:fingerprint_hex", "value": k["fingerprint_hex"]}]})
        deps.append({"ref": f"key:{k['id']}", "dependsOn": [f"alg:{k['algorithm']}"]})
    per_doc = exposure_result["per_document"]
    for d in documents:
        p, c = PROFILES[d["profile_id"]], PROFILES[d["current_profile_id"]]
        refs = sorted({f"alg:{a}" for a in p["kem"] + p["sig"] + c["kem"] + c["sig"]} | {"alg:AES-256-GCM", "alg:HKDF-SHA256"})
        pd = per_doc.get(d["id"], {})
        comps.append({"type": "data", "bom-ref": f"pkg:{d['id']}", "name": f"{d['document_type']} package",
                      "properties": [{"name": "pqdx:status", "value": d["status"]}, {"name": "pqdx:sent_at", "value": d["sent_at"]},
                                     {"name": "pqdx:origin_profile", "value": p["name"]}, {"name": "pqdx:current_profile", "value": c["name"]},
                                     {"name": "pqdx:shelf_life_years", "value": str(pd.get("shelf_life_years", 0))},
                                     {"name": "pqdx:exposure_permille_high", "value": str(pd.get("e_high", 0))},
                                     {"name": "pqdx:exposure_permille_low", "value": str(pd.get("e_low", 0))}]})
        deps.append({"ref": f"pkg:{d['id']}", "dependsOn": refs})
    comps.sort(key=lambda c: c["bom-ref"])
    deps.sort(key=lambda d: d["ref"])
    summary = {k: v for k, v in exposure_result.items() if k not in ("per_document", "top_exposed")}
    return {"bomFormat": "pqdx-cbom", "specVersion": "1.0", "serialNumber": f"urn:uuid:{serial}", "version": 1,
            "metadata": {"timestamp": generated_at, "scope": scope, "policy_version": policy_version, "risk_model_version": risk_model_version,
                         "note": "Vocabulary borrowed from CycloneDX 1.6 CBOM; not a schema-valid CycloneDX document."},
            "components": comps, "dependencies": deps, "pqdx:exposure": summary}


def cbom_hash_hex(cbom: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(cbom)).hexdigest()
