"""backend/app/services/fuzz_service.py - A11 22-operator adversarial package & bundle fuzzer."""
import copy
import json
import os
import sqlite3
import struct
from contextlib import closing
from typing import Any

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.bundle import verify_offline_bundle
from pqdx_core.canonical import b64u_decode, b64u_encode, canonical_json, sha256
from pqdx_core.envelope_core import derive_kek, encrypt_chunks, split_plaintext, wrap_dek
from pqdx_core.fuzz_core import (
    OPERATORS,
    bitflip_positions,
    build_matrix,
    classify,
    flip_bit,
    report_hash_hex,
    swap_ranges,
    truncation_offsets,
)
from pqdx_core.manifest import build_manifest, manifest_bytes_and_hash
from pqdx_core.package import build_package, parse_package
from pqdx_core.policy_rules import Policy
from pqdx_core.profiles import PROFILES, get_profile, is_profile_enabled
from pqdx_core.signing import (
    compute_fingerprint_hex,
    ctx_key_entry,
    ctx_manifest,
    ctx_status_list,
    sign_components,
    sign_single,
)
from pqdx_core.verify import VerifyContext, verify_package

from ..core.clock import utc_now_iso
from ..db.migrator import MIGRATIONS_DIR
from .document_service import MARK_SENT_SQL, is_replay_error


def _make_dir_entry(
    key_id: str,
    inst_id: str,
    purpose: str,
    alg: str,
    pk: bytes,
    vf: str,
    vu: str,
    reg: AlgorithmRegistry,
    admin_alg: str,
    admin_sk: bytes,
) -> dict[str, Any]:
    fp = compute_fingerprint_hex(alg, pk)
    entry = {
        "key_id": key_id,
        "institution_id": inst_id,
        "owner_user_id": None,
        "purpose": purpose,
        "algorithm": alg,
        "public_key_b64u": b64u_encode(pk),
        "fingerprint_hex": fp,
        "valid_from": vf,
        "valid_until": vu,
        "supersedes_key_id": None,
    }
    dir_sig = sign_single(reg, admin_alg, admin_sk, b"key-entry/v2", ctx_key_entry(key_id), canonical_json(entry))
    return {
        "entry": entry,
        "directory_signature_b64u": dir_sig,
        "algorithm": alg,
        "purpose": purpose,
        "institution_id": inst_id,
        "owner_user_id": None,
        "valid_from": vf,
        "valid_until": vu,
        "public_key_b64u": entry["public_key_b64u"],
        "fingerprint_hex": fp,
        "revoked_effective_at": None,
    }


def _split_records(payload: bytes) -> list[tuple[int, int]]:
    off, total = 0, len(payload)
    ranges: list[tuple[int, int]] = []
    while off + 4 <= total:
        (n,) = struct.unpack(">I", payload[off : off + 4])
        end = off + 4 + n
        if end > total:
            break
        ranges.append((off, end))
        off = end
    return ranges


def _build_fixture(reg: AlgorithmRegistry, profile_id: int) -> dict[str, Any]:
    prof = get_profile(profile_id)
    now = "2026-06-01T12:00:00.000000Z"
    vf = "2025-01-01T00:00:00.000000Z"
    vu = "2028-01-01T00:00:00.000000Z"

    admin_alg = "ML-DSA-65" if "ML-DSA-65" in reg.enabled_sig_names() else "ECDSA-P256"
    admin_pk, admin_sk = reg.get_sig(admin_alg).keygen()
    admin_kid = "admin-fuzz-key"
    admin_fp = compute_fingerprint_hex(admin_alg, admin_pk)

    other_pk, other_sk = reg.get_sig(prof.sig[0]).keygen()
    other_entry = _make_dir_entry("other-sig", "inst-other", "sig", prof.sig[0], other_pk, vf, vu, reg, admin_alg, admin_sk)

    sender_id, rec_id, doc_id = "inst-sender", "inst-rec", "fuzz-doc-001"
    s_kids, s_secrets, dir_keys = [], [], {other_entry["entry"]["key_id"]: other_entry}
    for i, salg in enumerate(prof.sig):
        spk, ssk = reg.get_sig(salg).keygen()
        kid = f"s-sig-{profile_id}-{i}"
        s_kids.append(kid)
        s_secrets.append((kid, ssk))
        dir_keys[kid] = _make_dir_entry(kid, sender_id, "sig", salg, spk, vf, vu, reg, admin_alg, admin_sk)

    r_kids, r_pks, r_sks, kem_cts, kem_ss = [], [], [], [], []
    for i, kalg in enumerate(prof.kem):
        kpk, ksk = reg.get_kem(kalg).keygen()
        ct, ss = reg.get_kem(kalg).encaps(kpk)
        kid = f"r-kem-{profile_id}-{i}"
        r_kids.append(kid)
        r_pks.append(kpk)
        r_sks.append(ksk)
        kem_cts.append(ct)
        kem_ss.append(ss)
        dir_keys[kid] = _make_dir_entry(kid, rec_id, "kem", kalg, kpk, vf, vu, reg, admin_alg, admin_sk)

    # Multi-chunk plaintext (> 2 * 4096 bytes) so reorder/drop/duplicate operators work cleanly
    plaintext = b"FuzzPayloadBlock-" * 600  # 10,200 bytes -> 3 chunks at 4096B
    chunk_size = 4096
    nonce_prefix = b"\xaa\xbb\xcc\xdd"
    manifest = build_manifest(
        doc_id=doc_id,
        kind="file",
        document_type="circular",
        title="Fuzz Test Document",
        filename="fuzz.txt",
        mime_type="text/plain",
        size_bytes=len(plaintext),
        sha256_hex=sha256(plaintext).hex(),
        created_at=now,
        sender_institution_id=sender_id,
        sender_key_ids=s_kids,
        recipients=[{"institution_id": rec_id, "kem_key_ids": r_kids}],
        profile_id=profile_id,
        policy_version=1,
        chunk_size=chunk_size,
        nonce_prefix_b64u=b64u_encode(nonce_prefix),
    )
    m_bytes, m_hash_hex = manifest_bytes_and_hash(manifest)
    dek = os.urandom(32)
    kek = derive_kek(kem_ss, prof.name, doc_id, sender_id, rec_id, r_kids[0], kem_cts, r_pks)
    wrap_nonce = os.urandom(12)
    wrapped_dek = wrap_dek(kek, dek, doc_id, rec_id, wrap_nonce)
    payload = b"".join(encrypt_chunks(dek, nonce_prefix, doc_id, bytes.fromhex(m_hash_hex), split_plaintext(plaintext, chunk_size)))

    comps = sign_components(reg, prof, s_secrets, b"manifest/v2", ctx_manifest(profile_id, 1, doc_id), m_bytes)
    sig_dicts = [
        {"component_index": c.component_index, "algorithm": c.algorithm, "key_id": c.key_id, "signature_b64u": c.signature_b64u}
        for c in comps
    ]
    wrap_dict = {
        "recipient_institution_id": rec_id,
        "is_sender_copy": False,
        "profile_id": profile_id,
        "kem_key_ids": r_kids,
        "kem_algorithms": list(prof.kem),
        "kem_ciphertexts_b64u": [b64u_encode(c) for c in kem_cts],
        "wrap_nonce_b64u": b64u_encode(wrap_nonce),
        "wrapped_dek_b64u": b64u_encode(wrapped_dek),
        "generation": 1,
    }
    header = {
        "manifest": manifest,
        "signatures": sig_dicts,
        "cosignatures": [],
        "key_wraps": [wrap_dict],
        "batch_proof": None,
        "record_header": None,
    }
    pkg = build_package(profile_id=profile_id, policy_version=1, header=header, payload=payload)
    policy = Policy(version=1, effective_from="2025-01-01T00:00:00.000000Z", allowed_profile_ids=(1, 2, 3, 4, 5, 6, 7), default_profile_id=profile_id, min_rank=0, emergency_mode=False)

    # Offline bundle fixture for FZ-20..FZ-22
    sl_body = {"issued_at": "2026-06-01T00:00:00.000000Z", "valid_until": "2026-06-02T00:00:00.000000Z", "keys": [], "revoked_documents": []}
    sl_sig = sign_single(reg, admin_alg, admin_sk, b"status-list/v2", ctx_status_list(), canonical_json(sl_body))
    trust_anchor = {"key_id": admin_kid, "purpose": "admin_sig", "algorithm": admin_alg, "public_key_b64u": b64u_encode(admin_pk), "fingerprint_hex": admin_fp}
    bundle = {
        "format": "pqdx-bundle/1",
        "created_at": now,
        "platform_keys": [trust_anchor],
        "status_list": {"list": sl_body, "signature_b64u": sl_sig},
        "keys": [{"entry": dir_keys[kid]["entry"], "directory_signature_b64u": dir_keys[kid]["directory_signature_b64u"]} for kid in s_kids],
        "document": {"manifest": manifest, "sent_at": now, "status": "SENT"},
        "signatures": sig_dicts,
        "cosignatures": [],
        "receipts": [],
        "audit_proofs": [],
    }
    return {
        "profile": prof,
        "pkg": pkg,
        "header": header,
        "payload": payload,
        "orig_payload_hash": sha256(payload).hex(),
        "manifest": manifest,
        "m_bytes": m_bytes,
        "wrap": wrap_dict,
        "r_sks": r_sks,
        "r_pks": r_pks,
        "dir_keys": dir_keys,
        "admin_alg": admin_alg,
        "admin_pk": admin_pk,
        "admin_sk": admin_sk,
        "policy": policy,
        "now": now,
        "rec_id": rec_id,
        "bundle": bundle,
        "trust_anchor": trust_anchor,
        "other_sk": other_sk,
        "other_kid": other_entry["entry"]["key_id"],
        "doc_id": doc_id,
        "sender_id": sender_id,
        "dek": dek,
        "r_kids": r_kids,
    }


def _verify_pkg_obs(
    reg: AlgorithmRegistry,
    fx: dict[str, Any],
    pkg_bytes: bytes,
    *,
    wrap_override: dict[str, Any] | None = None,
    stored_manifest_override: str | None = None,
    stored_payload_hash_override: str | None = None,
    policies_override: list[Policy] | None = None,
) -> dict[str, Any]:
    try:
        parsed = parse_package(pkg_bytes)
    except Exception as exc:
        return {"outcome": "rejected", "failed_checks": ["CHK-01"], "warned_checks": [], "error_code": "PACKAGE_INVALID", "exception": None if isinstance(exc, ValueError) else str(exc)}
    try:
        ctx = VerifyContext(
            package_bytes=pkg_bytes,
            stored_manifest_json=stored_manifest_override or canonical_json(fx["manifest"]).decode("utf-8"),
            stored_payload_sha256_hex=stored_payload_hash_override or parsed.payload_sha256_hex,
            verifying_institution_id=fx["rec_id"],
            sender_institution_status="approved",
            document_status="SENT",
            document_revoked=False,
            sent_at=fx["now"],
            policies=policies_override or [fx["policy"]],
            directory_keys=fx["dir_keys"],
            admin_public_key=fx["admin_pk"],
            admin_algorithm=fx["admin_alg"],
            current_wrap=wrap_override or fx["wrap"],
            recipient_kem_secrets=fx["r_sks"],
            recipient_kem_public_keys=fx["r_pks"],
            now_iso=fx["now"],
        )
        rep = verify_package(reg, ctx)
        failed = [c.id for c in rep.checks if c.status == "fail"]
        warned = [c.id for c in rep.checks if c.status == "warn"]
        return {"outcome": "accepted" if rep.overall == "verified" else "rejected", "failed_checks": failed, "warned_checks": warned, "error_code": None, "exception": None}
    except Exception as exc:
        return {"outcome": "rejected", "failed_checks": [], "warned_checks": [], "error_code": None, "exception": str(exc)}


def _replay_obs(pkg: bytes) -> dict[str, Any]:
    """Record `pkg` as sent twice, with the statement and database schema real sends use (in-memory sandbox)."""
    obs: dict[str, Any] = {"outcome": "accepted", "failed_checks": [], "warned_checks": [], "error_code": None, "exception": None}
    with closing(sqlite3.connect(":memory:")) as con:
        for sql_file in sorted(MIGRATIONS_DIR.glob("*.sql")):
            con.executescript(sql_file.read_text(encoding="utf-8"))
        con.execute("PRAGMA foreign_keys = OFF")  # only the documents table matters here
        for doc_id in ("first", "other", "replayed"):
            con.execute(
                "INSERT INTO documents (id, sender_institution_id, sender_user_id, kind, document_type, title, original_filename, "
                "mime_type, size_bytes, sha256_hex, status, created_at) "
                "VALUES (?, 'i', 'u', 'file', 'circular', 'Replay', 'r.txt', 'text/plain', 1, 'x', 'READY', 'now')",
                (doc_id,),
            )

        def submit(doc_id: str, data: bytes) -> None:
            digest = sha256(data).hex()
            con.execute(MARK_SENT_SQL, ("now", f"{doc_id}.pqdx", len(data), digest, digest, doc_id))

        submit("first", pkg)
        submit("other", pkg + b"x")  # control: a different package must still be accepted
        try:
            submit("replayed", pkg)
        except sqlite3.IntegrityError as exc:
            if is_replay_error(exc):
                obs.update(outcome="rejected", error_code="PACKAGE_REPLAY")
            else:
                obs.update(outcome="rejected", exception=str(exc))
    return obs


def run_fuzz_suite(reg: AlgorithmRegistry, *, seed: int = 20261228, profile_ids: list[int] | None = None, random_mutants: int = 8) -> dict[str, Any]:
    ek, es = reg.enabled_kem_names(), reg.enabled_sig_names()
    enabled = [pid for pid in (profile_ids or sorted(PROFILES)) if pid in PROFILES and is_profile_enabled(pid, ek, es)[0]]
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for pid in enabled:
        fx = _build_fixture(reg, pid)
        hdr_len = len(canonical_json(fx["header"]))
        payload_off = 16 + hdr_len + 8
        recs = _split_records(fx["payload"])

        def record(op_def: dict[str, Any], obs_list: list[dict[str, Any]]) -> None:
            verdicts = [classify(op_def, o) for o in obs_list]
            accepted_n = sum(1 for o in obs_list if o["outcome"] == "accepted")
            for v in verdicts:
                results.append({"operator_id": op_def["id"], "profile_id": pid, "verdict": v, "mutants": 1, "accepted_mutants": 1 if v in ("accepted", "accepted_silently") else 0})
                if v not in ("rejected_as_expected", "warned_as_expected"):
                    findings.append({"operator_id": op_def["id"], "profile_id": pid, "verdict": v, "accepted": accepted_n, "obs": [o for o in obs_list if classify(op_def, o) == v][:1]})

        for op in OPERATORS:
            oid = op["id"]
            if oid == "FZ-01":
                mp = fx["pkg"][:payload_off] + flip_bit(fx["payload"], 6, 0)
                record(op, [_verify_pkg_obs(reg, fx, mp)])
            elif oid == "FZ-02":
                mp = fx["pkg"][:payload_off] + flip_bit(fx["payload"], recs[0][1] - 1, 0)
                record(op, [_verify_pkg_obs(reg, fx, mp)])
            elif oid == "FZ-03":
                mp = fx["pkg"][:payload_off] + flip_bit(fx["payload"], 0, 0)
                record(op, [_verify_pkg_obs(reg, fx, mp)])
            elif oid == "FZ-04":
                sw = swap_ranges(fx["payload"], recs[0], recs[1])
                record(op, [_verify_pkg_obs(reg, fx, fx["pkg"][:payload_off] + sw)])
            elif oid == "FZ-05":
                tr = fx["payload"][: recs[-1][0]]
                mp = build_package(profile_id=pid, policy_version=1, header=fx["header"], payload=tr)
                record(op, [_verify_pkg_obs(reg, fx, mp)])
            elif oid == "FZ-06":
                dup = fx["payload"] + fx["payload"][recs[0][0] : recs[0][1]]
                mp = build_package(profile_id=pid, policy_version=1, header=fx["header"], payload=dup)
                record(op, [_verify_pkg_obs(reg, fx, mp)])
            elif oid == "FZ-07":
                h = copy.deepcopy(fx["header"])
                h["manifest"]["title"] = "Tampered Title"
                m_str = canonical_json(h["manifest"]).decode("utf-8")
                record(op, [_verify_pkg_obs(reg, fx, build_package(profile_id=pid, policy_version=1, header=h, payload=fx["payload"]), stored_manifest_override=m_str)])
            elif oid == "FZ-08":
                h = copy.deepcopy(fx["header"])
                h["manifest"]["payload"]["nonce_prefix_b64u"] = b64u_encode(b"\x00\x00\x00\x00")
                m_str = canonical_json(h["manifest"]).decode("utf-8")
                record(op, [_verify_pkg_obs(reg, fx, build_package(profile_id=pid, policy_version=1, header=h, payload=fx["payload"]), stored_manifest_override=m_str)])
            elif oid == "FZ-09":
                h = copy.deepcopy(fx["header"])
                h["signatures"] = h["signatures"][:-1]
                record(op, [_verify_pkg_obs(reg, fx, build_package(profile_id=pid, policy_version=1, header=h, payload=fx["payload"]))])
            elif oid == "FZ-10":
                h = copy.deepcopy(fx["header"])
                c_prof = get_profile(1)
                h["signatures"] = h["signatures"][:1]
                h["manifest"]["profile"] = {"id": 1, "name": c_prof.name}
                h["manifest"]["algs"] = {"kem": list(c_prof.kem), "sig": list(c_prof.sig), "kdf": c_prof.kdf, "aead": c_prof.aead, "hash": c_prof.doc_hash}
                h["manifest"]["sender"]["key_ids"] = h["manifest"]["sender"]["key_ids"][:1]
                h["manifest"]["recipients"][0]["kem_key_ids"] = h["manifest"]["recipients"][0]["kem_key_ids"][:1]
                m_str = canonical_json(h["manifest"]).decode("utf-8")
                strict_pol = Policy(version=1, effective_from="2025-01-01T00:00:00.000000Z", allowed_profile_ids=(2, 3, 6, 7), default_profile_id=2, min_rank=10, emergency_mode=False)
                record(op, [_verify_pkg_obs(reg, fx, build_package(profile_id=1, policy_version=1, header=h, payload=fx["payload"]), stored_manifest_override=m_str, policies_override=[strict_pol])])
            elif oid == "FZ-11":
                h = copy.deepcopy(fx["header"])
                bad_sig = sign_single(reg, fx["profile"].sig[0], fx["other_sk"], b"manifest/v2", ctx_manifest(pid, 1, fx["manifest"]["doc_id"]), fx["m_bytes"])
                h["signatures"][0]["key_id"] = fx["other_kid"]
                h["signatures"][0]["signature_b64u"] = bad_sig
                record(op, [_verify_pkg_obs(reg, fx, build_package(profile_id=pid, policy_version=1, header=h, payload=fx["payload"]))])
            elif oid == "FZ-12":
                # Substitute a genuine wrap generated for another recipient ("inst-other")
                other_wrap = copy.deepcopy(fx["wrap"])
                other_cts = [b64u_decode(c) for c in fx["wrap"]["kem_ciphertexts_b64u"]]
                other_kek = derive_kek([b"\x42" * 32 for _ in fx["r_pks"]], fx["profile"].name, fx["doc_id"], fx["sender_id"], "inst-other", fx["r_kids"][0], other_cts, fx["r_pks"])
                other_wrapped = wrap_dek(other_kek, fx["dek"], fx["doc_id"], "inst-other", b64u_decode(fx["wrap"]["wrap_nonce_b64u"]))
                other_wrap["wrapped_dek_b64u"] = b64u_encode(other_wrapped)
                record(op, [_verify_pkg_obs(reg, fx, fx["pkg"], wrap_override=other_wrap)])
            elif oid == "FZ-13":
                w = copy.deepcopy(fx["wrap"])
                ct0 = flip_bit(b64u_decode(w["kem_ciphertexts_b64u"][0]), 0, 0)
                w["kem_ciphertexts_b64u"][0] = b64u_encode(ct0)
                record(op, [_verify_pkg_obs(reg, fx, fx["pkg"], wrap_override=w)])
            elif oid == "FZ-14":
                w = copy.deepcopy(fx["wrap"])
                wn = flip_bit(b64u_decode(w["wrap_nonce_b64u"]), 0, 0)
                w["wrap_nonce_b64u"] = b64u_encode(wn)
                record(op, [_verify_pkg_obs(reg, fx, fx["pkg"], wrap_override=w)])
            elif oid == "FZ-15":
                h = copy.deepcopy(fx["header"])
                h["manifest"]["policy_version"] = 1
                m_str = canonical_json(h["manifest"]).decode("utf-8")
                v2_pol = Policy(version=2, effective_from="2025-01-01T00:00:00.000000Z", allowed_profile_ids=(2, 3, 7), default_profile_id=3, min_rank=50, emergency_mode=False)
                record(op, [_verify_pkg_obs(reg, fx, build_package(profile_id=pid, policy_version=1, header=h, payload=fx["payload"]), stored_manifest_override=m_str, policies_override=[v2_pol])])
            elif oid == "FZ-16":
                record(op, [_replay_obs(fx["pkg"])])
            elif oid == "FZ-17":
                offs = truncation_offsets(len(fx["pkg"]), 8, [5, 16, payload_off])
                record(op, [_verify_pkg_obs(reg, fx, fx["pkg"][:o]) for o in offs])
            elif oid == "FZ-18":
                pts = bitflip_positions(seed, f"fz18-{pid}", len(fx["pkg"]), random_mutants)
                record(op, [_verify_pkg_obs(reg, fx, flip_bit(fx["pkg"], off, bit)) for off, bit in pts])
            elif oid == "FZ-19":
                bad_hdr = canonical_json(fx["header"]).replace(b'"v":2', b'"v": 2', 1)
                bad_pkg = b"PQDX2\x02" + pid.to_bytes(2, "big") + (1).to_bytes(4, "big") + len(bad_hdr).to_bytes(4, "big") + bad_hdr + len(fx["payload"]).to_bytes(8, "big") + fx["payload"]
                record(op, [_verify_pkg_obs(reg, fx, bad_pkg)])
            elif oid == "FZ-20":
                v, ch, _ = verify_offline_bundle(reg, fx["bundle"], fx["trust_anchor"], at_iso="2027-01-01T00:00:00.000000Z")
                obs = {"outcome": "accepted" if v == "VERIFIED" else "rejected", "failed_checks": [c.id for c in ch if c.status == "fail"], "warned_checks": [c.id for c in ch if c.status == "warn"], "error_code": None, "exception": None}
                record(op, [obs])
            elif oid == "FZ-21":
                b2 = copy.deepcopy(fx["bundle"])
                b2["keys"][0]["entry"]["public_key_b64u"] = b64u_encode(flip_bit(b64u_decode(b2["keys"][0]["entry"]["public_key_b64u"]), 0, 0))
                v, ch, _ = verify_offline_bundle(reg, b2, fx["trust_anchor"])
                obs = {"outcome": "accepted" if v == "VERIFIED" else "rejected", "failed_checks": [c.id for c in ch if c.status == "fail"], "warned_checks": [c.id for c in ch if c.status == "warn"], "error_code": None, "exception": None}
                record(op, [obs])
            elif oid == "FZ-22":
                bad_anchor = copy.deepcopy(fx["trust_anchor"])
                bad_anchor["key_id"] = "attacker-anchor"
                v, ch, _ = verify_offline_bundle(reg, fx["bundle"], bad_anchor)
                obs = {"outcome": "accepted" if v == "VERIFIED" else "rejected", "failed_checks": [c.id for c in ch if c.status == "fail"], "warned_checks": [c.id for c in ch if c.status == "warn"], "error_code": None, "exception": None}
                record(op, [obs])

    matrix = build_matrix(results)
    report = {
        "seed": seed,
        "profiles": enabled,
        "matrix": matrix,
        "findings": findings,
        "generated_at": utc_now_iso(),
    }
    report["report_sha256_hex"] = report_hash_hex(report)
    return report
