"""backend/pqdx_core/stochastic_risk.py - Stochastic Mosca Engine, Knapsack Migration Optimizer & CycloneDX 1.6 CBOM (R2).

Grounded in:
  - Mosca, "Cybersecurity in an Era with Quantum Computers", IEEE Security & Privacy 2018.
  - Hirsch & Raab, "Architecture-Derived CBOMs for Cryptographic Migration (SATAM)", arXiv:2603.22442.
  - Cho et al., "Software-Defined Cryptography", arXiv:2404.01808.
  - OWASP CycloneDX v1.6 CBOM specification.

Pure functions: zero floats in outputs (canonical-JSON safe), no DB, no network.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from .canonical import canonical_json
from .risk import DEFAULT_MODEL, DOCUMENT_TYPES, DAYS_PER_YEAR, band
from .scoring import ALGORITHM_FACTS, PROFILES, has_pq_on_both_sides

# Discrete yearly CRQC arrival CDFs F(t) = P(T_CRQC <= t) in permille (0..1000).
# Values are explicitly CONFIGURABLE INSTITUTIONAL ASSUMPTIONS, not forecasts.
ARRIVAL_PRESETS: dict[str, dict[str, Any]] = {
    "optimistic": {
        "id": "optimistic",
        "label": "Optimistic (Later CRQC)",
        "description": "Assumes low near-term probability (median ~20 yrs). Still highlights long-lived 30-50 yr records.",
        "cdf_permille": {
            5: 20, 10: 100, 15: 280, 20: 520, 25: 760, 30: 900, 40: 980, 50: 1000,
        },
    },
    "baseline": {
        "id": "baseline",
        "label": "Baseline (Balanced)",
        "description": "Moderate uncertainty curve (median ~12-15 yrs). Recommended default assumption for planning.",
        "cdf_permille": {
            3: 30, 5: 100, 8: 260, 10: 380, 12: 500, 15: 680, 20: 860, 30: 970, 50: 1000,
        },
    },
    "pessimistic": {
        "id": "pessimistic",
        "label": "Pessimistic (Earlier CRQC)",
        "description": "Aggressive stress-test curve (median ~8 yrs) for high-sensitivity archival portfolios.",
        "cdf_permille": {
            2: 50, 5: 250, 8: 520, 10: 690, 12: 810, 15: 920, 20: 980, 30: 1000, 50: 1000,
        },
    },
}

SUPPORT_ALGORITHMS = {
    "AES-256-GCM": {"primitive": "ae", "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 5},
    "HKDF-SHA256": {"primitive": "kdf"},
    "HMAC-SHA256": {"primitive": "mac"},
    "SHA-256": {"primitive": "hash"},
    "SHA3-256": {"primitive": "hash"},
}
_KEY_STATE = {"active": "active", "retired": "deactivated", "revoked": "deactivated", "expired": "deactivated"}


def degenerate_step_cdf(z_years: int) -> dict[int, int]:
    """Point-mass CDF at Z years: F(t) = 0 for t < Z, 1000 for t >= Z (recovers classic Mosca)."""
    if not isinstance(z_years, int) or isinstance(z_years, bool) or z_years < 1:
        raise ValueError("z_years must be a positive integer")
    return {max(0, z_years - 1): 0, z_years: 1000}


def validate_cdf(cdf: Mapping[int, int]) -> list[tuple[int, int]]:
    """Validate and return sorted (year, permille) knots."""
    if not cdf:
        raise ValueError("CDF must contain at least one (year, permille) knot")
    knots: list[tuple[int, int]] = []
    for k, v in cdf.items():
        yr = int(k)
        pm = int(v)
        if yr < 0 or yr > 100:
            raise ValueError(f"CDF year out of range [0, 100]: {yr}")
        if pm < 0 or pm > 1000:
            raise ValueError(f"CDF probability must be in [0, 1000] permille: {pm}")
        knots.append((yr, pm))
    knots.sort(key=lambda pair: pair[0])
    for i in range(1, len(knots)):
        if knots[i][1] < knots[i - 1][1]:
            raise ValueError("CDF must be monotonically non-decreasing")
    return knots


def eval_cdf_permille(knots: Sequence[tuple[int, int]], horizon_years: int) -> int:
    """Linear integer interpolation on sorted (year, permille) knots."""
    if horizon_years <= 0:
        return 0 if knots[0][0] > 0 else knots[0][1]
    if horizon_years < knots[0][0]:
        # Interpolate from (0, 0) to first knot
        y0, p0 = 0, 0
        y1, p1 = knots[0]
        return (p0 + (p1 - p0) * (horizon_years - y0) // (y1 - y0)) if y1 > y0 else p1
    for i in range(len(knots)):
        yr, pm = knots[i]
        if horizon_years == yr:
            return pm
        if i + 1 < len(knots) and yr < horizon_years < knots[i + 1][0]:
            y0, p0 = yr, pm
            y1, p1 = knots[i + 1]
            return p0 + (p1 - p0) * (horizon_years - y0) // (y1 - y0)
    return knots[-1][1]


def expand_yearly_cdf(knots: Sequence[tuple[int, int]], max_year: int = 50) -> list[dict[str, int]]:
    return [{"year": y, "prob_permille": eval_cdf_permille(knots, y)} for y in range(0, max_year + 1)]


def _parse_ts(ts: str) -> datetime:
    if "." in ts:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _pm_to_band(pm: int) -> str:
    return band((pm + 5) // 10)


def stochastic_exposure(
    model: Mapping[str, Any] | None,
    documents: Sequence[Mapping[str, Any]],
    now_iso: str,
    cdf: Mapping[int, int],
) -> dict[str, Any]:
    """Compute per-document HNDL breach probability p_i = F(H_i), portfolio EWE, and CVaR-95.

    Each document dict:
      {id, document_type, shelf_life_years|None, sent_at, origin_pq_kem, current_pq_kem, size_bytes, current_profile_id}
    """
    m = dict(model or DEFAULT_MODEL)
    knots = validate_cdf(cdf)
    now = _parse_ts(now_iso)
    y_mig = int(m.get("migration_years", 3))
    sum_w = 0
    sum_wp_high = 0
    sum_wp_low = 0
    high_risk_count = 0
    per_doc: list[dict[str, Any]] = []

    for d in documents:
        dtype = str(d.get("document_type", "other"))
        if dtype not in DOCUMENT_TYPES:
            dtype = "other"
        x_val = d.get("shelf_life_years")
        x = int(m["shelf_life_years"][dtype]) if x_val is None else int(x_val)
        w = int(m["sensitivity"][dtype])
        sent_at = d.get("sent_at") or now_iso
        elapsed_years = max(0, (now - _parse_ts(sent_at)).days) // DAYS_PER_YEAR
        horizon = max(0, x - elapsed_years) + y_mig
        p_raw = eval_cdf_permille(knots, horizon)
        p_high = 0 if d.get("origin_pq_kem") else p_raw
        p_low = 0 if d.get("current_pq_kem") else p_raw
        if p_low >= 500:
            high_risk_count += 1
        sum_w += w
        sum_wp_high += w * p_high
        sum_wp_low += w * p_low
        size_b = int(d.get("size_bytes") or 1024)
        per_doc.append({
            "id": str(d["id"]),
            "document_type": dtype,
            "shelf_life_years": x,
            "horizon_years": horizon,
            "weight": w,
            "size_bytes": size_b,
            "current_profile_id": int(d.get("current_profile_id") or 1),
            "origin_pq_kem": bool(d.get("origin_pq_kem")),
            "current_pq_kem": bool(d.get("current_pq_kem")),
            "prob_high_permille": p_high,
            "prob_low_permille": p_low,
            "weighted_risk_low": w * p_low,
            "est_rewrap_ms": max(1, 2 + (size_b // 65536)),
        })

    ewe_high = 0 if sum_w == 0 else sum_wp_high // sum_w
    ewe_low = 0 if sum_w == 0 else sum_wp_low // sum_w

    # CVaR-95 over arrival years t in [1..50]: worst 5% scenarios are earliest CRQC arrivals.
    # For each arrival year t, portfolio loss (weighted exposure among classical docs with H_i >= t)
    # weighted by PMF(t) = F(t) - F(t-1).
    scenario_losses: list[tuple[int, int]] = []  # (loss_permille, pmf_permille)
    prev_f = 0
    for yr in range(1, 51):
        cur_f = eval_cdf_permille(knots, yr)
        pmf = max(0, cur_f - prev_f)
        prev_f = cur_f
        if pmf == 0:
            continue
        loss_w = sum(it["weight"] for it in per_doc if (not it["current_pq_kem"]) and it["horizon_years"] >= yr)
        loss_pm = 0 if sum_w == 0 else (loss_w * 1000) // sum_w
        scenario_losses.append((loss_pm, pmf))
    # Sort descending by loss to take top 5% (50 permille) tail
    scenario_losses.sort(key=lambda pair: -pair[0])
    tail_mass = 0
    tail_weighted = 0
    for loss_pm, pmf in scenario_losses:
        if tail_mass >= 50:
            break
        take = min(pmf, 50 - tail_mass)
        tail_weighted += loss_pm * take
        tail_mass += take
    cvar95 = ewe_low if tail_mass == 0 else tail_weighted // tail_mass

    per_doc.sort(key=lambda it: (-it["weighted_risk_low"], it["id"]))
    return {
        "document_count": len(per_doc),
        "ewe_high_permille": ewe_high,
        "ewe_low_permille": ewe_low,
        "cvar95_permille": cvar95,
        "band_high": _pm_to_band(ewe_high),
        "band_low": _pm_to_band(ewe_low),
        "high_risk_count": high_risk_count,
        "total_weight": sum_w,
        "cdf_curve": expand_yearly_cdf(knots, max_year=35),
        "per_document": per_doc,
    }


def _item_cost(item: Mapping[str, Any], budget_mode: str) -> int:
    if budget_mode == "docs":
        return 1
    if budget_mode == "bytes":
        return max(1, (int(item["size_bytes"]) + 1023) // 1024)  # cost in KB
    if budget_mode == "cpu_ms":
        return max(1, int(item.get("est_rewrap_ms") or 2))
    raise ValueError(f"Unsupported budget_mode: {budget_mode}")


def optimize_migration_plan(
    per_document: Sequence[Mapping[str, Any]],
    *,
    budget_mode: str = "docs",
    budget_value: int = 5,
    target_profile_id: int = 3,
) -> dict[str, Any]:
    """Select legacy (non-PQ-KEM) documents to migrate under budget_value.

    Uses exact 0/1 DP knapsack when feasible (n <= 200 and budget_value <= 2000),
    otherwise greedy by marginal delta_risk / cost.
    """
    if target_profile_id not in PROFILES or not has_pq_on_both_sides(target_profile_id):
        raise ValueError("target_profile_id must be a post-quantum profile (both KEM and sig)")
    budget = max(0, int(budget_value))
    eligible = [d for d in per_document if (not d.get("current_pq_kem")) and int(d.get("weighted_risk_low", 0)) > 0]
    total_weight = sum(int(d["weight"]) for d in per_document)
    current_sum_wr = sum(int(d.get("weighted_risk_low", 0)) for d in per_document)
    ewe_before = 0 if total_weight == 0 else current_sum_wr // total_weight

    if not eligible or budget == 0:
        return {
            "solver": "dp_exact",
            "budget_mode": budget_mode,
            "budget_value": budget,
            "budget_used": 0,
            "target_profile_id": target_profile_id,
            "target_profile_name": PROFILES[target_profile_id]["name"],
            "eligible_count": len(eligible),
            "selected_count": 0,
            "selected_ids": [],
            "selected": [],
            "risk_reduction": 0,
            "ewe_before_permille": ewe_before,
            "ewe_after_permille": ewe_before,
        }

    costs = [_item_cost(d, budget_mode) for d in eligible]
    values = [int(d["weighted_risk_low"]) for d in eligible]
    n = len(eligible)

    if n <= 200 and budget <= 2000:
        solver = "dp_exact"
        dp = [0] * (budget + 1)
        keep: list[list[bool]] = []
        for i in range(n):
            ci, vi = costs[i], values[i]
            row = [False] * (budget + 1)
            if ci <= budget:
                for b in range(budget, ci - 1, -1):
                    cand = dp[b - ci] + vi
                    if cand > dp[b]:
                        dp[b] = cand
                        row[b] = True
            keep.append(row)
        chosen_idx: list[int] = []
        rem = budget
        for i in range(n - 1, -1, -1):
            if keep[i][rem]:
                chosen_idx.append(i)
                rem -= costs[i]
        chosen_idx.reverse()
    else:
        solver = "greedy"
        order = sorted(range(n), key=lambda i: (-(values[i] * 10000 // max(1, costs[i])), -values[i]))
        chosen_idx = []
        used = 0
        for i in order:
            if used + costs[i] <= budget:
                chosen_idx.append(i)
                used += costs[i]

    budget_used = sum(costs[i] for i in chosen_idx)
    reduction = sum(values[i] for i in chosen_idx)
    ewe_after = 0 if total_weight == 0 else max(0, current_sum_wr - reduction) // total_weight
    selected = [
        {
            "id": str(eligible[i]["id"]),
            "document_type": eligible[i]["document_type"],
            "cost": costs[i],
            "risk_reduction": values[i],
            "prob_permille": int(eligible[i]["prob_low_permille"]),
            "current_profile_id": int(eligible[i]["current_profile_id"]),
        }
        for i in chosen_idx
    ]
    return {
        "solver": solver,
        "budget_mode": budget_mode,
        "budget_value": budget,
        "budget_used": budget_used,
        "target_profile_id": target_profile_id,
        "target_profile_name": PROFILES[target_profile_id]["name"],
        "eligible_count": len(eligible),
        "selected_count": len(selected),
        "selected_ids": [s["id"] for s in selected],
        "selected": selected,
        "risk_reduction": reduction,
        "ewe_before_permille": ewe_before,
        "ewe_after_permille": ewe_after,
    }


def pareto_frontier(
    per_document: Sequence[Mapping[str, Any]],
    *,
    budget_mode: str = "docs",
    target_profile_id: int = 3,
    steps: int = 6,
) -> list[dict[str, int]]:
    eligible = [d for d in per_document if (not d.get("current_pq_kem")) and int(d.get("weighted_risk_low", 0)) > 0]
    total_cost = sum(_item_cost(d, budget_mode) for d in eligible)
    if total_cost == 0:
        return [{"budget": 0, "ewe_after_permille": 0, "docs_migrated": 0}]
    points: list[dict[str, int]] = []
    seen_b: set[int] = set()
    for s in range(0, steps + 1):
        b = (total_cost * s) // steps
        if b in seen_b:
            continue
        seen_b.add(b)
        plan = optimize_migration_plan(
            per_document, budget_mode=budget_mode, budget_value=b, target_profile_id=target_profile_id
        )
        points.append({
            "budget": b,
            "ewe_after_permille": int(plan["ewe_after_permille"]),
            "docs_migrated": int(plan["selected_count"]),
        })
    return points


def _cdx_alg_component(name: str) -> dict[str, Any]:
    if name in SUPPORT_ALGORITHMS:
        props = dict(SUPPORT_ALGORITHMS[name])
        qsafe = "true"
    else:
        f = ALGORITHM_FACTS[name]
        props = {
            "primitive": "key-agree" if name == "X25519" else ("kem" if f["kind"] == "kem" else "signature"),
            "nistQuantumSecurityLevel": f["category"],
        }
        qsafe = "true" if f["category"] > 0 else "false"
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"alg:{name}",
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
        "properties": [{"name": "pqdx:quantum_safe", "value": qsafe}],
    }


def build_cyclonedx_16_cbom(
    *,
    serial: str,
    generated_at: str,
    scope: str,
    policy_version: int,
    keys: Sequence[Mapping[str, Any]],
    documents: Sequence[Mapping[str, Any]],
    stochastic_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX v1.6 compliant CBOM JSON (public metadata only; zero secrets)."""
    algs = set(SUPPORT_ALGORITHMS)
    for k in keys:
        algs.add(str(k["algorithm"]))
    for d in documents:
        for pid in {int(d["profile_id"]), int(d.get("current_profile_id") or d["profile_id"])}:
            if pid in PROFILES:
                algs.update(PROFILES[pid]["kem"] + PROFILES[pid]["sig"])

    components: list[dict[str, Any]] = [_cdx_alg_component(a) for a in sorted(algs)]
    dependencies: list[dict[str, Any]] = []

    for k in keys:
        kid = str(k["id"])
        alg = str(k["algorithm"])
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"key:{kid}",
            "name": f"{k['purpose']} public key",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "public-key",
                    "id": kid,
                    "state": _KEY_STATE.get(str(k["status"]), "deactivated"),
                    "algorithmRef": f"alg:{alg}",
                    "creationDate": str(k["valid_from"]),
                    "expirationDate": str(k["valid_until"]),
                },
            },
            "properties": [
                {"name": "pqdx:status", "value": str(k["status"])},
                {"name": "pqdx:fingerprint_hex", "value": str(k["fingerprint_hex"])},
            ],
        })
        dependencies.append({"ref": f"key:{kid}", "dependsOn": [f"alg:{alg}"]})

    for d in documents:
        did = str(d["id"])
        p = PROFILES[int(d["profile_id"])]
        c = PROFILES[int(d.get("current_profile_id") or d["profile_id"])]
        refs = sorted({f"alg:{a}" for a in p["kem"] + p["sig"] + c["kem"] + c["sig"]} | {"alg:AES-256-GCM", "alg:HKDF-SHA256"})
        components.append({
            "type": "data",
            "bom-ref": f"pkg:{did}",
            "name": f"{d['document_type']} package",
            "properties": [
                {"name": "pqdx:status", "value": str(d["status"])},
                {"name": "pqdx:origin_profile", "value": p["name"]},
                {"name": "pqdx:current_profile", "value": c["name"]},
            ],
        })
        dependencies.append({"ref": f"pkg:{did}", "dependsOn": refs})

    components.sort(key=lambda item: item["bom-ref"])
    dependencies.sort(key=lambda item: item["ref"])
    props: list[dict[str, str]] = [
        {"name": "pqdx:scope", "value": scope},
        {"name": "pqdx:policy_version", "value": str(policy_version)},
    ]
    if stochastic_summary:
        props.append({"name": "pqdx:ewe_low_permille", "value": str(stochastic_summary.get("ewe_low_permille", 0))})
        props.append({"name": "pqdx:cvar95_permille", "value": str(stochastic_summary.get("cvar95_permille", 0))})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": generated_at,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "QuillGate PQDX CBOM Generator",
                    "version": "1.1.0",
                }]
            },
            "properties": props,
        },
        "components": components,
        "dependencies": dependencies,
    }


def cbom_digest_hex(cbom: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(cbom)).hexdigest()


def validate_cyclonedx_16_cbom(cbom: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Validate a CBOM dict offline against the vendored official CycloneDX v1.6 JSON Schema."""
    import json
    from pathlib import Path

    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    schema_dir = Path(__file__).resolve().parents[1] / "app" / "schemas"
    bom_schema = json.loads((schema_dir / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    spdx_schema = json.loads((schema_dir / "spdx.schema.json").read_text(encoding="utf-8"))
    jsf_schema = json.loads((schema_dir / "jsf-0.82.schema.json").read_text(encoding="utf-8"))
    registry = Registry().with_resources(
        [
            ("spdx.schema.json", Resource.from_contents(spdx_schema)),
            ("http://cyclonedx.org/schema/spdx.schema.json", Resource.from_contents(spdx_schema)),
            ("jsf-0.82.schema.json", Resource.from_contents(jsf_schema)),
            ("http://cyclonedx.org/schema/jsf-0.82.schema.json", Resource.from_contents(jsf_schema)),
            ("http://cyclonedx.org/schema/bom-1.6.schema.json", Resource.from_contents(bom_schema)),
        ]
    )
    validator = Draft7Validator(bom_schema, registry=registry)
    errors = [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in validator.iter_errors(dict(cbom))]
    return (len(errors) == 0), errors

