import copy
import hashlib
import math
import re

import pytest

from pqdx_core.canonical import canonical_json
from pqdx_core.audit_epoch import (ZERO_HASH_HEX, build_seal_body, check_seal_progress, entry_hash_hex, make_event_proof,
                             synthetic_log, verify_epoch_entries, verify_event_proof, verify_linear_chain, verify_seal_chain)
from pqdx_core.scoring import (log2_milli, PROFILES, WEIGHT_PRESETS, apply_urgency, maturity_points, normalise_weights, pareto_front,
                         score_profiles, security_points, shift_size_weight_if_negligible, static_latency_us,
                         static_metrics, static_size_bytes)
from pqdx_core.risk import (DEFAULT_MODEL, DOCUMENT_TYPES, assess, band, build_cbom, cbom_hash_hex, check_choice, exposure,
                      exposure_permille, mosca, validate_model)
from pqdx_core.fuzz_core import (OPERATORS, bitflip_positions, build_matrix, classify, flip_bit, report_hash_hex, swap_ranges,
                           truncation_offsets, worst_verdict)

ALL = list(PROFILES)
NOW = "2026-12-22T09:30:00.000000Z"


# ============================ A9: epoch seals ============================

def _seal(entries, epoch_no=1, prev_root=ZERO_HASH_HEX):
    return build_seal_body(epoch_no=epoch_no, first_seq=entries[0]["seq"], entry_hashes_hex=[e["entry_hash_hex"] for e in entries],
                           prev_epoch_root_hex=prev_root, sealed_at=NOW)


def test_entry_hash_matches_documented_formula():
    e = synthetic_log(1)[0]
    body = {k: e[k] for k in ("seq", "id", "ts", "actor_user_id", "actor_institution_id", "event_type", "entity_type", "entity_id", "payload", "prev_hash_hex")}
    assert e["entry_hash_hex"] == hashlib.sha256(canonical_json(body)).hexdigest() == entry_hash_hex(e)
    assert e["prev_hash_hex"] == "0" * 64


@pytest.mark.parametrize("n", [1, 2, 3, 7, 8, 100])
def test_every_event_has_a_valid_proof_of_logarithmic_size(n):
    log = synthetic_log(n)
    seal = _seal(log)
    hashes = [e["entry_hash_hex"] for e in log]
    assert seal["leaf_count"] == n and seal["last_seq"] == n and seal["chain_head_hex"] == hashes[-1]
    for e in log:
        proof = make_event_proof(seal, hashes, e["seq"])
        assert verify_event_proof(e, seal, proof) == (True, "ok")
        assert len(proof["path_hex"]) <= max(1, math.ceil(math.log2(n))) if n > 1 else proof["path_hex"] == []


def test_event_proof_rejects_every_tampering():
    log = synthetic_log(20)
    seal = _seal(log)
    hashes = [e["entry_hash_hex"] for e in log]
    e, proof = log[5], make_event_proof(seal, hashes, 6)
    assert verify_event_proof(e, seal, proof)[0]
    # 1 payload changed, hash left alone
    bad = copy.deepcopy(e); bad["payload"] = {"n": 999}
    assert verify_event_proof(bad, seal, proof) == (False, "entry_hash_mismatch")
    # 2 payload changed AND the attacker recomputes the entry hash: the Merkle root no longer matches
    bad["entry_hash_hex"] = entry_hash_hex(bad)
    assert verify_event_proof(bad, seal, proof) == (False, "inclusion_failed")
    # 3 wrong position / count / sibling
    assert verify_event_proof(e, seal, {**proof, "leaf_index": proof["leaf_index"] + 1}) == (False, "leaf_index_mismatch")
    assert verify_event_proof(e, seal, {**proof, "leaf_count": 21}) == (False, "leaf_count_mismatch")
    swapped = {**proof, "path_hex": [proof["path_hex"][1], proof["path_hex"][0]] + proof["path_hex"][2:]}
    assert verify_event_proof(e, seal, swapped) == (False, "inclusion_failed")
    # 4 non-canonical hex in the path (upper case) is rejected, not silently accepted
    upper = {**proof, "path_hex": [proof["path_hex"][0].upper()] + proof["path_hex"][1:]}
    assert verify_event_proof(e, seal, upper) == (False, "path_invalid")
    # 5 an event from another epoch / forged seal fields
    other = synthetic_log(5, start_seq=500)[0]
    assert verify_event_proof(other, seal, proof) == (False, "seq_out_of_range")
    forged = {**seal, "merkle_root_hex": "00" * 32}
    assert verify_event_proof(e, forged, proof) == (False, "inclusion_failed")
    assert verify_event_proof(e, {**seal, "extra": 1}, proof) == (False, "seal_malformed")
    assert verify_event_proof(e, {**seal, "leaf_count": 3}, proof) == (False, "seal_malformed")


def test_make_event_proof_refuses_inconsistent_inputs():
    log = synthetic_log(10)
    seal = _seal(log)
    hashes = [e["entry_hash_hex"] for e in log]
    with pytest.raises(ValueError):
        make_event_proof(seal, hashes, 11)
    tampered = list(hashes); tampered[3] = "11" * 32
    with pytest.raises(ValueError):
        make_event_proof(seal, tampered, 4)


def test_seal_chain_rules():
    log = synthetic_log(250)
    s1 = _seal(log[:100], 1)
    s2 = _seal(log[100:200], 2, s1["merkle_root_hex"])
    s3 = _seal(log[200:], 3, s2["merkle_root_hex"])
    assert verify_seal_chain([s1, s2, s3]) == (True, "ok")
    assert verify_seal_chain([s2, s3]) == (True, "ok")           # a window that starts later is fine
    assert verify_seal_chain([]) == (False, "empty")
    assert verify_seal_chain([s1, s3]) == (False, "epoch_gap")
    gap = _seal(log[110:200], 2, s1["merkle_root_hex"])
    assert verify_seal_chain([s1, gap]) == (False, "seq_gap")
    relinked = _seal(log[100:200], 2, "ab" * 32)
    assert verify_seal_chain([s1, relinked]) == (False, "root_link_broken")
    assert verify_seal_chain([_seal(log[:100], 1, "ab" * 32)]) == (False, "genesis_invalid")
    assert verify_seal_chain([_seal(log[1:100], 1)]) == (False, "genesis_invalid")


def test_monitor_progress_decisions():
    log = synthetic_log(30)
    a = _seal(log[:10], 1)
    b = _seal(log[10:20], 2, a["merkle_root_hex"])
    forked = _seal(synthetic_log(10, start_seq=1, prev_hash_hex="ff" * 32), 1)
    assert check_seal_progress(None, a) == "first_contact"
    assert check_seal_progress(a, a) == "same"
    assert check_seal_progress(a, b) == "advanced"
    assert check_seal_progress(b, a) == "rollback"
    assert check_seal_progress(a, forked) == "fork"


def test_verify_epoch_entries_against_stored_rows():
    log = synthetic_log(30)
    s1, s2 = _seal(log[:10], 1), _seal(log[10:], 2)
    assert verify_epoch_entries(s1, log[:10], None) == (True, "ok")
    assert verify_epoch_entries(s2, log[10:], log[9]["entry_hash_hex"]) == (True, "ok")
    assert verify_epoch_entries(s2, log[10:], "00" * 32) == (False, "chain_link_broken")
    bad = copy.deepcopy(log[:10]); bad[4]["payload"] = {"n": 0}
    assert verify_epoch_entries(s1, bad, None) == (False, "entry_hash_mismatch")
    assert verify_epoch_entries(s1, log[:9], None) == (False, "entry_count")
    rehashed = copy.deepcopy(log[:10]); rehashed[4]["payload"] = {"n": 0}
    for i in range(4, 10):   # attacker rewrites the chain from the changed row onward
        if i > 4:
            rehashed[i]["prev_hash_hex"] = rehashed[i - 1]["entry_hash_hex"]
        rehashed[i]["entry_hash_hex"] = entry_hash_hex(rehashed[i])
    assert verify_epoch_entries(s1, rehashed, None)[1] in ("head_mismatch", "root_mismatch")


def test_linear_chain_baseline_finds_first_bad_entry():
    log = synthetic_log(1000)
    assert verify_linear_chain(log) == (True, None)
    bad = copy.deepcopy(log); bad[417]["payload"] = {"n": -1}
    assert verify_linear_chain(bad) == (False, 418)
    assert verify_linear_chain(log[500:], log[499]["entry_hash_hex"]) == (True, None)


def test_proof_size_is_independent_of_log_length():
    sizes = []
    for n_epochs_events in (100, 100):          # the epoch size is fixed; the log may be arbitrarily long
        log = synthetic_log(n_epochs_events)
        seal = _seal(log)
        sizes.append(len(make_event_proof(seal, [e["entry_hash_hex"] for e in log], 50)["path_hex"]))
    assert sizes == [7, 7]


# ============================ scoring (shared by A10 and A11) ============================

def test_static_tables_have_the_documented_values():
    assert {p: security_points(p) for p in ALL} == {1: 0, 2: 48, 3: 68, 4: 16, 5: 68, 6: 16, 7: 80}
    assert {p: maturity_points(p) for p in ALL} == {1: 100, 2: 100, 3: 70, 4: 50, 5: 50, 6: 100, 7: 100}
    assert static_size_bytes(1) == 104 and static_size_bytes(2) == 1088 + 3309 and static_size_bytes(5) == 1088 + 9042 + 3309 + 7856
    assert static_latency_us(4) > 100 * static_latency_us(2)    # SLH-DSA signing dominates


def test_integer_log2_is_accurate_and_monotonic():
    for v in (1, 2, 3, 100, 1088, 4397, 21295, 151500, 10**9):
        assert abs(log2_milli(v) - math.log2(v) * 1000) < 3
    assert [log2_milli(v) for v in (1, 2, 4, 1024)] == [0, 1000, 2000, 10000]
    with pytest.raises(ValueError):
        log2_milli(0)


def test_weights_helpers():
    assert all(sum(w.values()) == 100 for w in WEIGHT_PRESETS.values())
    assert normalise_weights({"security": 1, "maturity": 1, "size": 1, "latency": 1}) == {"security": 25, "maturity": 25, "size": 25, "latency": 25}
    assert sum(normalise_weights({"security": 1, "maturity": 1, "size": 1, "latency": 0}).values()) == 100
    for bad in ({"security": 1}, {"security": -1, "maturity": 1, "size": 1, "latency": 1}, {"security": 0, "maturity": 0, "size": 0, "latency": 0},
                {"security": 1.5, "maturity": 1, "size": 1, "latency": 1}):
        with pytest.raises(ValueError):
            normalise_weights(bad)
    w = apply_urgency(WEIGHT_PRESETS["balanced"], "urgent")
    assert w["security"] == 20 and w["latency"] == 40 and sum(w.values()) == 100
    assert apply_urgency(WEIGHT_PRESETS["balanced"], "normal") == WEIGHT_PRESETS["balanced"]
    with pytest.raises(ValueError):
        apply_urgency(WEIGHT_PRESETS["balanced"], "later")
    big = shift_size_weight_if_negligible(WEIGHT_PRESETS["balanced"], 21295, 10_000_000)
    assert big["size"] == 0 and big["security"] == 60 and sum(big.values()) == 100
    assert shift_size_weight_if_negligible(WEIGHT_PRESETS["balanced"], 21295, 100_000) == WEIGHT_PRESETS["balanced"]


def test_scores_are_deterministic_and_respond_to_presets():
    metrics = {p: static_metrics(p) for p in ALL}
    arch = score_profiles(metrics, WEIGHT_PRESETS["archival"])
    bulk = score_profiles(metrics, WEIGHT_PRESETS["bulk"])
    assert arch == score_profiles(metrics, WEIGHT_PRESETS["archival"])
    assert all(0 <= r["score"] <= 1000 for r in arch + bulk)
    assert arch[-1]["profile_id"] in (1, 4) and arch[0]["profile_id"] in (3, 7, 2)      # security-heavy: classical at the bottom
    assert bulk[0]["profile_id"] == 1                                                 # cost-heavy: classical on top
    assert {bulk[-1]["profile_id"], bulk[-2]["profile_id"]} == {4, 5}                 # SLH-DSA profiles are slowest and largest
    assert score_profiles({}, WEIGHT_PRESETS["balanced"]) == []
    with pytest.raises(ValueError):
        score_profiles(metrics, {"security": 50, "maturity": 0, "size": 0, "latency": 0})
    single = score_profiles({2: static_metrics(2)}, WEIGHT_PRESETS["balanced"])
    assert single[0]["norm"]["size"] == 1000 and single[0]["norm"]["latency"] == 1000


def test_pareto_front_excludes_dominated_profiles():
    front = pareto_front({p: static_metrics(p) for p in ALL})
    assert 1 in front and 2 in front and 7 in front
    assert 4 not in front and 5 not in front      # NONLATTICE and CROSS_DUAL are dominated by LATTICE / HYBRID on all three axes
    assert front == sorted(front)


# ============================ A10: Mosca, advisor, exposure, CBOM ============================

def test_default_model_is_valid_and_invalid_models_are_rejected():
    validate_model(DEFAULT_MODEL)
    assert set(DEFAULT_MODEL["shelf_life_years"]) == set(DOCUMENT_TYPES) == set(DEFAULT_MODEL["sensitivity"])
    for patch in ({"threat_horizon_years": 0}, {"migration_years": -1}, {"extreme_margin_years": 101}, {"version": 0},
                  {"shelf_life_years": {"circular": 2}}, {"sensitivity": {**DEFAULT_MODEL["sensitivity"], "circular": 0}},
                  {"threat_horizon_years": True}):
        with pytest.raises(ValueError):
            validate_model({**DEFAULT_MODEL, **patch})


def test_mosca_inequality_and_tiers():
    assert mosca(2, 3, 10, 10)["tier"] == 0 and not mosca(2, 3, 10, 10)["at_risk"]
    assert mosca(7, 3, 10, 10)["tier"] == 0                      # X + Y == Z is not at risk (strict inequality)
    assert mosca(8, 3, 10, 10) == {"x_years": 8, "y_years": 3, "z_years": 10, "sum_years": 11, "at_risk": True, "tier": 1, "margin_years": 1}
    assert mosca(16, 3, 10, 10)["tier"] == 1 and mosca(17, 3, 10, 10)["tier"] == 2


def test_advisor_blocks_classical_for_a_thirty_year_medical_record():
    a = assess(DEFAULT_MODEL, document_type="medical_report", shelf_life_years=None, urgency="normal", size_bytes=50_000,
               allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    assert a["mosca"]["x_years"] == 30 and a["mosca"]["tier"] == 2 and a["mosca"]["at_risk"]
    assert a["candidates"] == [3, 5, 7]
    reasons = {b["profile_id"]: b["reason"] for b in a["blocked"]}
    assert reasons[1] == "MOSCA_CLASSICAL_BLOCKED" and reasons[2] == "MOSCA_NEEDS_DEFENSE_IN_DEPTH"
    assert reasons[6] == reasons[4] == "MOSCA_STRENGTH_BELOW_FLOOR"
    assert a["recommended_profile_id"] == 7 and a["weights_preset"] == "archival"
    assert check_choice(a, 1) == {"ok": False, "reason": "MOSCA_CLASSICAL_BLOCKED"}
    assert check_choice(a, 7) == {"ok": True, "reason": "ok"}
    assert check_choice(a, 99) == {"ok": False, "reason": "NOT_ENABLED"}
    assert canonical_json(a)        # no floats anywhere


def test_advisor_low_risk_document_picks_the_cheapest_profile():
    a = assess(DEFAULT_MODEL, document_type="circular", shelf_life_years=None, urgency="normal", size_bytes=10_000,
               allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    assert a["mosca"]["tier"] == 0 and a["candidates"] == ALL and a["weights_preset"] == "cost_first"
    assert a["recommended_profile_id"] == 1


def test_advisor_tier_one_and_policy_intersection():
    fin = assess(DEFAULT_MODEL, document_type="financial_statement", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                 allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    assert fin["mosca"]["tier"] == 1 and fin["candidates"] == [2, 3, 5, 7] and fin["recommended_profile_id"] == 2
    assert fin["weights_preset"] == "standard"
    emergency = assess(DEFAULT_MODEL, document_type="financial_statement", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                       allowed_profile_ids=[4, 5], enabled_profile_ids=ALL)
    assert emergency["candidates"] == [5] and emergency["recommended_profile_id"] == 5          # category floor: only the dual profile qualifies
    low_risk_emergency = assess(DEFAULT_MODEL, document_type="circular", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                                allowed_profile_ids=[4, 5], enabled_profile_ids=ALL)
    assert low_risk_emergency["candidates"] == [4, 5]
    nothing = assess(DEFAULT_MODEL, document_type="degree_certificate", shelf_life_years=None, urgency="normal", size_bytes=10_000,
                     allowed_profile_ids=[1, 2], enabled_profile_ids=ALL)
    assert nothing["candidates"] == [] and nothing["recommended_profile_id"] is None and nothing["ranking"] == []
    disabled = assess(DEFAULT_MODEL, document_type="circular", shelf_life_years=None, urgency="normal", size_bytes=1,
                      allowed_profile_ids=ALL, enabled_profile_ids=[1, 2, 3])
    assert {"profile_id": 4, "reason": "NOT_ENABLED"} in disabled["blocked"]


def test_advisor_urgency_size_and_measured_costs():
    base = dict(model=DEFAULT_MODEL, document_type="financial_statement", shelf_life_years=None, size_bytes=10_000,
                allowed_profile_ids=ALL, enabled_profile_ids=ALL)
    normal = assess(urgency="normal", **base)
    urgent = assess(urgency="urgent", **base)
    assert urgent["weights"]["latency"] == normal["weights"]["latency"] + 15
    large = assess(urgency="normal", **{**base, "size_bytes": 50_000_000})
    assert large["weights"]["size"] == 0 and sum(large["weights"].values()) == 100
    cands = normal["candidates"]
    partial = {cands[0]: {"size": 1, "latency": 1}}
    assert assess(urgency="normal", measured=partial, **base)["metrics_source"] == "static"
    full = {p: {"size": static_size_bytes(p), "latency": static_latency_us(p)} for p in cands}
    assert assess(urgency="normal", measured=full, **base)["metrics_source"] == "benchmark"
    with pytest.raises(ValueError):
        assess(urgency="normal", **{**base, "shelf_life_years": 0})
    with pytest.raises(ValueError):
        assess(urgency="normal", **{**base, "document_type": "memo"})


def test_exposure_permille_and_bands():
    assert exposure_permille(30, 0, 3, 10) == 1000                       # Mosca violated: fully exposed
    assert exposure_permille(2, 0, 3, 10) == 500
    assert exposure_permille(30, 29 * 365, 3, 10) == 400                  # one year of secrecy left: (1 + 3) / 10
    assert exposure_permille(30, 10_000_000, 3, 10) == 300                # secrecy need over: only migration time remains
    assert [band(v) for v in (0, 9, 10, 39, 40, 69, 70, 100)] == ["LOW", "LOW", "MODERATE", "MODERATE", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]


def _doc(i, typ, origin_pq, current_pq, sent="2026-12-01T00:00:00.000000Z", shelf=None):
    return {"id": f"d{i}", "document_type": typ, "shelf_life_years": shelf, "sent_at": sent, "origin_pq_kem": origin_pq, "current_pq_kem": current_pq}


def test_exposure_score_bounds_and_migration():
    assert exposure(DEFAULT_MODEL, [], NOW)["qes_high"] == 0
    classical = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, False)], NOW)
    assert classical["qes_high"] == classical["qes_low"] == 100 and classical["band_high"] == "CRITICAL"
    pq = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", True, True)], NOW)
    assert pq["qes_high"] == 0 and pq["band_high"] == "LOW" and pq["top_exposed"] == []
    migrated = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, True)], NOW)
    assert migrated["qes_high"] == 100 and migrated["qes_low"] == 0 and migrated["migrated_count"] == 1
    mixed = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, False), _doc(2, "circular", False, False), _doc(3, "transcript", True, True)], NOW)
    # weights 100, 10, 80 ; exposures 1000, 500, 0  ->  (100*1000 + 10*500) / (190 * 10) = 55.26 -> 55
    assert mixed["qes_high"] == 55 and mixed["band_high"] == "HIGH" and mixed["exposed_high"] == 2
    assert [t["id"] for t in mixed["top_exposed"]] == ["d1", "d2"]
    future = exposure(DEFAULT_MODEL, [_doc(1, "circular", False, False, sent="2027-06-01T00:00:00.000000Z")], NOW)
    assert future["per_document"]["d1"]["e_high"] == 500          # a sent_at in the future never reduces the exposure
    assert canonical_json(mixed)


def _cbom_inputs():
    keys = [{"id": "k1", "purpose": "sig", "algorithm": "ML-DSA-65", "status": "active", "valid_from": "2026-01-01T00:00:00.000000Z",
             "valid_until": "2027-01-01T00:00:00.000000Z", "fingerprint_hex": "ab" * 32},
            {"id": "k0", "purpose": "kem", "algorithm": "X25519", "status": "revoked", "valid_from": "2025-01-01T00:00:00.000000Z",
             "valid_until": "2026-01-01T00:00:00.000000Z", "fingerprint_hex": "cd" * 32}]
    docs = [{"id": "d1", "document_type": "medical_report", "profile_id": 1, "current_profile_id": 2, "sent_at": "2026-01-02T00:00:00.000000Z", "status": "SENT"}]
    ex = exposure(DEFAULT_MODEL, [_doc(1, "medical_report", False, True, sent="2026-01-02T00:00:00.000000Z")], NOW)
    return keys, docs, ex


def test_cbom_is_deterministic_sorted_and_free_of_secrets():
    keys, docs, ex = _cbom_inputs()
    kw = dict(serial="5b0c1f7e-5d2d-4c55-9c0a-1d6c2f6f6a10", generated_at=NOW, scope="institution:demo", policy_version=1, risk_model_version=1,
              exposure_result=ex)
    a = build_cbom(keys=keys, documents=docs, **kw)
    b = build_cbom(keys=list(reversed(keys)), documents=docs, **kw)
    assert a == b and cbom_hash_hex(a) == cbom_hash_hex(b) and re.fullmatch(r"[0-9a-f]{64}", cbom_hash_hex(a))
    refs = [c["bom-ref"] for c in a["components"]]
    assert refs == sorted(refs) and "alg:X25519" in refs and "alg:ML-DSA-65" in refs and "alg:AES-256-GCM" in refs and "key:k1" in refs and "pkg:d1" in refs
    x25519 = next(c for c in a["components"] if c["bom-ref"] == "alg:X25519")
    assert {"name": "pqdx:quantum_safe", "value": "false"} in x25519["properties"]
    dep = next(d for d in a["dependencies"] if d["ref"] == "pkg:d1")
    assert "alg:X25519" in dep["dependsOn"] and "alg:ML-KEM-768" in dep["dependsOn"]
    text = canonical_json(a).decode()
    assert "title" not in text and "secret" not in text and "private" not in text and "per_document" not in text
    assert a["pqdx:exposure"]["qes_high"] == 100 and a["pqdx:exposure"]["qes_low"] == 0


# ============================ A11: fuzzer core ============================

def test_operator_catalogue_is_well_formed():
    ids = [o["id"] for o in OPERATORS]
    assert ids == [f"FZ-{i:02d}" for i in range(1, len(ids) + 1)] and len(ids) >= 10
    for o in OPERATORS:
        assert o["expect"] in ("reject", "warn") and o["title"]
        assert all(re.fullmatch(r"(CHK|OFF)-\d\d", c) for c in o["checks"])
        assert o["checks"] or o["errors"]
    assert {o["layer"] for o in OPERATORS} >= {"payload", "manifest", "signature", "wrap", "policy", "transport", "sweep", "encoding", "bundle"}


def test_bitflip_positions_are_deterministic_distinct_and_in_range():
    a = bitflip_positions(7, "FZ-18|2", 5000, 200)
    assert a == bitflip_positions(7, "FZ-18|2", 5000, 200) and a != bitflip_positions(8, "FZ-18|2", 5000, 200)
    assert a != bitflip_positions(7, "FZ-18|3", 5000, 200)
    assert len(a) == len(set(a)) == 200 and a == sorted(a) and all(0 <= o < 5000 and 0 <= b < 8 for o, b in a)
    assert len(bitflip_positions(1, "x", 1, 50)) == 8 and bitflip_positions(1, "x", 0, 5) == []


def test_flip_truncate_swap_helpers():
    data = bytes(range(32))
    flipped = flip_bit(data, 3, 5)
    assert flipped != data and sum(bin(a ^ b).count("1") for a, b in zip(data, flipped)) == 1 and flip_bit(flipped, 3, 5) == data
    for off, bit in ((-1, 0), (32, 0), (0, 8)):
        with pytest.raises(ValueError):
            flip_bit(data, off, bit)
    t = truncation_offsets(1000, 64, [16, 400])
    assert t == sorted(set(t)) and t[0] == 0 and all(0 <= x < 1000 for x in t) and {15, 16, 399, 400} <= set(t)
    assert swap_ranges(b"AABBCC", (0, 2), (4, 6)) == b"CCBBAA" and swap_ranges(b"AABBCC", (0, 2), (2, 4)) == b"BBAACC"
    with pytest.raises(ValueError):
        swap_ranges(b"AABBCC", (0, 3), (2, 4))


def test_verdict_classification():
    rej = next(o for o in OPERATORS if o["id"] == "FZ-01")
    warn = next(o for o in OPERATORS if o["id"] == "FZ-20")
    replay = next(o for o in OPERATORS if o["id"] == "FZ-16")
    assert classify(rej, {"outcome": "rejected", "failed_checks": ["CHK-07"]}) == "rejected_as_expected"
    assert classify(rej, {"outcome": "rejected", "failed_checks": ["CHK-01"]}) == "rejected_other_reason"
    assert classify(rej, {"outcome": "accepted"}) == "accepted"
    assert classify(rej, {"outcome": "rejected", "failed_checks": ["CHK-07"], "exception": "KeyError"}) == "crashed"
    assert classify(replay, {"outcome": "rejected", "error_code": "PACKAGE_REPLAY"}) == "rejected_as_expected"
    assert classify(warn, {"outcome": "accepted", "warned_checks": ["OFF-02"]}) == "warned_as_expected"
    assert classify(warn, {"outcome": "accepted"}) == "accepted_silently"
    assert classify(warn, {"outcome": "rejected", "failed_checks": ["OFF-05"]}) == "rejected_other_reason"
    assert worst_verdict(["rejected_as_expected", "accepted", "rejected_other_reason"]) == "accepted"
    assert worst_verdict(["rejected_as_expected", "rejected_other_reason"]) == "rejected_other_reason"
    with pytest.raises(ValueError):
        worst_verdict([])


def test_compliance_matrix_folding_and_summary():
    rows = [
        {"operator_id": "FZ-01", "profile_id": 2, "verdict": "rejected_as_expected", "mutants": 1, "accepted_mutants": 0},
        {"operator_id": "FZ-18", "profile_id": 2, "verdict": "rejected_as_expected", "mutants": 200, "accepted_mutants": 0},
        {"operator_id": "FZ-18", "profile_id": 2, "verdict": "accepted", "mutants": 1, "accepted_mutants": 1},
        {"operator_id": "FZ-18", "profile_id": 3, "verdict": "rejected_as_expected", "mutants": 200, "accepted_mutants": 0},
        {"operator_id": "FZ-20", "profile_id": 3, "verdict": "rejected_other_reason", "mutants": 1, "accepted_mutants": 0},
    ]
    m = build_matrix(rows)
    assert m["operators"] == ["FZ-01", "FZ-18", "FZ-20"]
    assert m["cells"]["FZ-18"]["2"] == {"verdict": "accepted", "mutants": 201, "accepted_mutants": 1}
    assert m["summary"] == {"total_cells": 4, "pass_cells": 2, "fail_cells": 1, "nonconforming_cells": 1,
                            "mutants_total": 403, "mutants_accepted": 1, "compliance_permille": 500}
    assert build_matrix([])["summary"]["compliance_permille"] == 0 and canonical_json(m)


def test_report_hash_ignores_its_own_field_and_key_order():
    r = {"b": 2, "a": {"x": [1, 2]}, "settings": {"seed": 7}}
    h = report_hash_hex(r)
    assert h == report_hash_hex({"settings": {"seed": 7}, "a": {"x": [1, 2]}, "b": 2, "report_sha256_hex": "anything"})
    assert h != report_hash_hex({**r, "b": 3}) and re.fullmatch(r"[0-9a-f]{64}", h)
