"""backend/pqdx_core/bundle.py - offline verification bundle verifier (E3, OFF-01..OFF-12)."""
from typing import Any

from .algorithms import AlgorithmRegistry
from .audit_epoch import SEAL_LABEL, seal_ctx, verify_event_proof
from .batch import verify_batch_inclusion
from .canonical import b64u_decode, canonical_json, hex_decode, sha256
from .cosign import VerifiedCosig, evaluate_threshold
from .evidence import validate_chain
from .manifest import size_matches, validate_manifest
from .profiles import PROFILES, get_profile
from .receipts import LEGACY, VALID, check_receipt
from .redaction import verify_revealed_entries
from .signing import (
    SigComponent,
    compute_fingerprint_hex,
    ctx_batch_header,
    ctx_cosign,
    ctx_key_entry,
    ctx_manifest,
    ctx_presentation,
    ctx_record_header,
    ctx_status_list,
    ctx_sth,
    verify_components,
    verify_single,
)
from .tlog import check_inclusion_proof
from .verify import CheckResult


def verify_audit_proof_checks(
    registry: AlgorithmRegistry,
    proof_obj: dict[str, Any],
    *,
    trusted_admin_fingerprint_hex: str,
    admin_public_key_bytes: bytes,
    admin_key_id: str,
    admin_algorithm: str = "ML-DSA-65",
) -> tuple[str, list[CheckResult]]:
    """Verify AP-01..AP-05 for one AuditProofOut (feature A9)."""
    checks: list[CheckResult] = []
    event = proof_obj.get("event", {})
    seal = proof_obj.get("seal", {})
    proof = proof_obj.get("proof", {})
    sig_b64u = proof_obj.get("seal_signature_b64u", "")
    key_id = proof_obj.get("seal_signing_key_id", "")

    ok, reason = verify_event_proof(event, seal, proof)
    if ok:
        checks.append(CheckResult("AP-01", "entry_hash", "pass", "Entry hash matches event fields."))
        checks.append(CheckResult("AP-02", "position", "pass", "Sequence, index and path valid."))
        checks.append(CheckResult("AP-03", "merkle_root", "pass", "Path recomputes signed epoch root."))
    elif reason == "entry_hash_mismatch":
        checks.append(CheckResult("AP-01", "entry_hash", "fail", "Entry hash mismatch."))
        checks.append(CheckResult("AP-02", "position", "skipped", "Skipped after AP-01 failure."))
        checks.append(CheckResult("AP-03", "merkle_root", "skipped", "Skipped after AP-01 failure."))
    elif reason in ("seal_malformed", "seq_out_of_range", "leaf_index_mismatch", "leaf_count_mismatch", "path_invalid"):
        checks.append(CheckResult("AP-01", "entry_hash", "pass", "Entry hash matches event fields."))
        checks.append(CheckResult("AP-02", "position", "fail", f"Position/structure check failed: {reason}."))
        checks.append(CheckResult("AP-03", "merkle_root", "skipped", "Skipped after AP-02 failure."))
    else:
        checks.append(CheckResult("AP-01", "entry_hash", "pass", "Entry hash matches event fields."))
        checks.append(CheckResult("AP-02", "position", "pass", "Sequence, index and path valid."))
        checks.append(CheckResult("AP-03", "merkle_root", "fail", f"Merkle inclusion failed: {reason}."))

    # AP-04: seal signature
    sig_ok = False
    try:
        epoch_no = int(seal["epoch_no"])
        sig_ok = verify_single(
            registry,
            admin_algorithm,
            admin_public_key_bytes,
            sig_b64u,
            SEAL_LABEL,
            seal_ctx(epoch_no),
            canonical_json(seal),
        )
    except Exception:
        sig_ok = False
    checks.append(
        CheckResult(
            "AP-04",
            "seal_signature",
            "pass" if sig_ok else "fail",
            f"{admin_algorithm} seal signature valid." if sig_ok else "Seal signature invalid.",
        )
    )

    # AP-05: signer trust
    fp = compute_fingerprint_hex(admin_algorithm, admin_public_key_bytes)
    trust_ok = fp == trusted_admin_fingerprint_hex and key_id == admin_key_id
    checks.append(
        CheckResult(
            "AP-05",
            "signer_trust",
            "pass" if trust_ok else "fail",
            "Signed by trusted platform admin_sig key." if trust_ok else "Signing key does not match trust anchor.",
        )
    )

    verdict = "VERIFIED" if all(c.status != "fail" for c in checks) else "NOT_VERIFIED"
    return verdict, checks


def verify_offline_bundle(
    registry: AlgorithmRegistry,
    bundle: dict[str, Any],
    trust_anchor: dict[str, Any],
    *,
    file_bytes: bytes | None = None,
    at_iso: str | None = None,
    require_receipt: bool = False,
) -> tuple[str, list[CheckResult], str | None]:
    """Execute offline verification checks OFF-01..OFF-12 (section E3)."""
    checks: list[CheckResult] = []
    if bundle.get("format") != "pqdx-bundle/1":
        raise ValueError("unsupported bundle format")

    def skip_rest(from_num: int, msg: str = "Skipped due to trust anchor failure.") -> None:
        names = {
            2: "status_list",
            3: "key_entries",
            4: "key_trust_at_send_time",
            5: "origin_signature",
            6: "cosignatures",
            7: "receipts",
            8: "transparency",
            9: "document_hash",
            10: "document_status",
            11: "archive",
            12: "audit_proofs",
        }
        for i in range(from_num, 13):
            checks.append(CheckResult(f"OFF-{i:02d}", names[i], "skipped", msg))

    # OFF-01: trust anchor
    try:
        anchor_pk = b64u_decode(trust_anchor["public_key_b64u"])
        anchor_fp = compute_fingerprint_hex(trust_anchor["algorithm"], anchor_pk)
        platform_keys = bundle.get("platform_keys", [])
        admin_pk_entry = next((p for p in platform_keys if p.get("purpose") == "admin_sig"), None)
        ok = (
            anchor_fp == trust_anchor.get("fingerprint_hex")
            and admin_pk_entry is not None
            and admin_pk_entry.get("fingerprint_hex") == anchor_fp
            and admin_pk_entry.get("key_id") == trust_anchor.get("key_id")
        )
        if not ok:
            checks.append(CheckResult("OFF-01", "trust_anchor", "fail", "Trust anchor mismatch."))
            skip_rest(2)
            return "NOT_VERIFIED", checks, None
        checks.append(CheckResult("OFF-01", "trust_anchor", "pass", f"Trust anchor {anchor_fp[:8]} matched."))
    except Exception:
        checks.append(CheckResult("OFF-01", "trust_anchor", "fail", "Malformed trust anchor."))
        skip_rest(2)
        return "NOT_VERIFIED", checks, None

    # OFF-02: status list
    sl = bundle["status_list"]
    sl_body = sl["list"]
    issued_at = sl_body.get("issued_at", "")
    valid_until = sl_body.get("valid_until", "")
    sl_ok = verify_single(
        registry,
        trust_anchor["algorithm"],
        anchor_pk,
        sl["signature_b64u"],
        b"status-list/v2",
        ctx_status_list(),
        canonical_json(sl_body),
    )
    if not sl_ok:
        checks.append(CheckResult("OFF-02", "status_list", "fail", "Status list signature invalid."))
    else:
        check_time = at_iso or bundle.get("created_at", issued_at)
        freshness_note = f"Revocations after {issued_at} are not known to this check."
        if check_time > valid_until:
            checks.append(CheckResult("OFF-02", "status_list", "warn", f"Status list expired. {freshness_note}"))
        else:
            checks.append(CheckResult("OFF-02", "status_list", "pass", f"Status list valid. {freshness_note}"))

    # Build lookup of status list entries
    status_by_key: dict[str, dict[str, Any]] = {k["key_id"]: k for k in sl_body.get("keys", [])}

    # OFF-03: key entries
    keys_map: dict[str, dict[str, Any]] = {}
    all_keys_ok = True
    for kw in bundle.get("keys", []):
        entry = kw["entry"]
        kid = entry["key_id"]
        try:
            pk = b64u_decode(entry["public_key_b64u"])
            fp = compute_fingerprint_hex(entry["algorithm"], pk)
            dir_ok = verify_single(
                registry,
                trust_anchor["algorithm"],
                anchor_pk,
                kw["directory_signature_b64u"],
                b"key-entry/v2",
                ctx_key_entry(kid),
                canonical_json(entry),
            )
            if fp != entry["fingerprint_hex"] or not dir_ok:
                all_keys_ok = False
            keys_map[kid] = entry
        except Exception:
            all_keys_ok = False
    checks.append(
        CheckResult(
            "OFF-03",
            "key_entries",
            "pass" if all_keys_ok else "fail",
            f"Verified {len(keys_map)} directory key entries." if all_keys_ok else "One or more key entries failed verification.",
        )
    )

    doc = bundle["document"]
    manifest = doc["manifest"]
    validate_manifest(manifest)
    m_bytes = canonical_json(manifest)
    sent_at = doc["sent_at"]
    doc_id = manifest["doc_id"]
    profile_id = int(manifest["profile"]["id"])
    profile = get_profile(profile_id)
    policy_ver = int(manifest["policy_version"])

    # OFF-04: key trust at send time
    k4_ok = True
    k4_detail = "Sender keys valid and unrevoked at send time."
    for i, kid in enumerate(manifest["sender"]["key_ids"]):
        entry = keys_map.get(kid)
        if entry is None or entry.get("algorithm") != profile.sig[i]:
            k4_ok = False
            k4_detail = f"Sender key {kid} missing or algorithm mismatch."
            break
        if entry["purpose"] != "sig" or entry["institution_id"] != manifest["sender"]["institution_id"]:
            k4_ok = False
            k4_detail = f"Key {kid} is not a signing key of the sender named in the manifest."
            break
        if not (entry["valid_from"] <= sent_at <= entry["valid_until"]):
            k4_ok = False
            k4_detail = f"Sender key {kid} outside validity window at send time."
            break
        st = status_by_key.get(kid)
        if st and st.get("revoked_effective_at") and st["revoked_effective_at"] <= sent_at:
            k4_ok = False
            k4_detail = f"Sender key {kid} was revoked effective {st['revoked_effective_at']}."
            break
    checks.append(CheckResult("OFF-04", "key_trust_at_send_time", "pass" if k4_ok else "fail", k4_detail))

    # OFF-05: origin signature (or batch)
    try:
        sender_pks = [(kid, b64u_decode(keys_map[kid]["public_key_b64u"])) for kid in manifest["sender"]["key_ids"]]
        if bundle.get("batch") is not None:
            bp = bundle["batch"]
            bh = bp["header"]
            bsigs = [
                SigComponent(int(s["component_index"]), s["algorithm"], s["key_id"], s["signature_b64u"])
                for s in bp["signatures"]
            ]
            ok, reason = verify_components(
                registry,
                profile,
                sender_pks,
                bsigs,
                b"batch-header/v2",
                ctx_batch_header(profile_id, policy_ver, bh["batch_id"]),
                canonical_json(bh),
            )
            bound = (
                bh["batch_id"] == manifest["batch"]["batch_id"]
                and bh["profile_id"] == profile_id
                and bh["issuer_institution_id"] == manifest["sender"]["institution_id"]
            )
            inc_ok = bound and verify_batch_inclusion(
                m_bytes,
                bp["salt_b64u"],
                int(bp["leaf_index"]),
                int(bh["leaf_count"]),
                bp["path_hex"],
                bh["merkle_root_hex"],
            )
            checks.append(
                CheckResult(
                    "OFF-05",
                    "origin_signature",
                    "pass" if (ok and inc_ok) else "fail",
                    "Batch header signature and proof valid." if (ok and inc_ok) else f"Batch proof invalid ({reason}).",
                )
            )
        else:
            osigs = [
                SigComponent(int(s["component_index"]), s["algorithm"], s["key_id"], s["signature_b64u"])
                for s in bundle.get("signatures", [])
            ]
            ok, reason = verify_components(
                registry,
                profile,
                sender_pks,
                osigs,
                b"manifest/v2",
                ctx_manifest(profile_id, policy_ver, doc_id),
                m_bytes,
            )
            checks.append(
                CheckResult(
                    "OFF-05",
                    "origin_signature",
                    "pass" if ok else "fail",
                    "Origin signature valid." if ok else f"Origin signature failed: {reason}.",
                )
            )
    except Exception as exc:
        checks.append(CheckResult("OFF-05", "origin_signature", "fail", f"Signature check failed: {exc}"))

    # OFF-06: cosignatures
    approval = manifest.get("approval")
    if approval is None:
        checks.append(CheckResult("OFF-06", "cosignatures", "skipped", "No approval policy."))
    else:
        try:
            grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
            for entry in bundle.get("cosignatures", []):
                k = (entry["officer_user_id"], entry["officer_role"], entry["approval_policy_id"])
                grouped.setdefault(k, []).append(entry)
            sender_inst_id = manifest["sender"]["institution_id"]

            def officer_key_ok(c: SigComponent, uid: str) -> bool:
                """Same rule as CHK-09: the key is this officer's own officer_sig key, trusted at send time."""
                ke = keys_map.get(c.key_id)
                st = status_by_key.get(c.key_id)
                if ke is None or st is None or c.component_index >= len(profile.sig):
                    return False
                revoked_at = st.get("revoked_effective_at")
                return bool(
                    ke["purpose"] == "officer_sig"
                    and ke["owner_user_id"] == uid
                    and ke["institution_id"] == sender_inst_id
                    and ke["algorithm"] == profile.sig[c.component_index]
                    and ke["valid_from"] <= sent_at <= ke["valid_until"]
                    and not (revoked_at and revoked_at <= sent_at)
                )

            verified: list[VerifiedCosig] = []
            for (uid, role, pid), entries in grouped.items():
                entries.sort(key=lambda e: int(e["component_index"]))
                comps = [
                    SigComponent(int(e["component_index"]), e["algorithm"], e["key_id"], e["signature_b64u"])
                    for e in entries
                ]
                if not all(officer_key_ok(c, uid) for c in comps):
                    continue
                pks = [(c.key_id, b64u_decode(keys_map[c.key_id]["public_key_b64u"])) for c in comps]
                ok, _ = verify_components(
                    registry,
                    profile,
                    pks,
                    comps,
                    b"cosign/v2",
                    ctx_cosign(pid, role, uid, profile_id, doc_id),
                    m_bytes,
                )
                if ok:
                    verified.append(VerifiedCosig(uid, role, pid))
            res = evaluate_threshold(approval, verified)
            checks.append(
                CheckResult(
                    "OFF-06",
                    "cosignatures",
                    "pass" if res.ok else "fail",
                    f"{res.distinct_roles} of {res.required} distinct roles signed.",
                )
            )
        except Exception as exc:
            checks.append(CheckResult("OFF-06", "cosignatures", "fail", f"Co-signature check failed: {exc}"))

    # OFF-07: receipts
    receipts = bundle.get("receipts", [])
    if not receipts:
        checks.append(CheckResult("OFF-07", "receipts", "fail" if require_receipt else "skipped", "No receipts bundled."))
    else:
        listed = {r["institution_id"] for r in manifest["recipients"]}
        revoked_at = {kid: k.get("revoked_effective_at") for kid, k in status_by_key.items()}
        good, notes = 0, []
        for item in receipts:
            body = item.get("receipt", {})
            outcome = check_receipt(registry, manifest, body, item.get("signatures", []), keys_map, revoked_at)
            who = str(body.get("recipient_institution_id"))[:8]
            if outcome == VALID and body["recipient_institution_id"] in listed:
                good += 1
                notes.append(f"{who}: {body['verdict']}")
            elif outcome == VALID:
                notes.append(f"{who}: {body['verdict']}, but not in the signed recipient list (added after sending)")
            elif outcome == LEGACY:
                notes.append(f"{who}: {body['verdict']}, older receipt with a single signature")
            else:
                notes.append(f"{who}: {outcome}")
        st = "pass" if good == len(receipts) else ("fail" if require_receipt else "warn")
        checks.append(CheckResult("OFF-07", "receipts", st, f"{good} of {len(receipts)} receipt(s) fully valid. {'; '.join(notes)}."))

    # OFF-08: transparency
    tlog = bundle.get("tlog")
    tlog_pk_entry = next((p for p in platform_keys if p.get("purpose") == "tlog_sig"), None)
    if not tlog or not tlog_pk_entry:
        checks.append(CheckResult("OFF-08", "transparency", "skipped", "No transparency data in bundle."))
    else:
        try:
            sth = tlog["sth"]
            tlog_pk = b64u_decode(tlog_pk_entry["public_key_b64u"])
            sth_body = {
                "v": 2,
                "tree_size": sth["tree_size"],
                "root_hash_hex": sth["root_hash_hex"],
                "timestamp": sth["timestamp"],
            }
            sth_ok = verify_single(
                registry,
                tlog_pk_entry["algorithm"],
                tlog_pk,
                sth["signature_b64u"],
                b"sth/v2",
                ctx_sth(),
                canonical_json(sth_body),
            )
            inc_ok = sth_ok
            for inc in tlog.get("inclusion", []):
                if not check_inclusion_proof(
                    inc["event"],
                    int(inc["leaf_index"]),
                    int(sth["tree_size"]),
                    sth["root_hash_hex"],
                    inc["path_hex"],
                ):
                    inc_ok = False
                    break
            checks.append(
                CheckResult(
                    "OFF-08",
                    "transparency",
                    "pass" if inc_ok else "fail",
                    f"STH and {len(tlog.get('inclusion', []))} inclusion proof(s) valid." if inc_ok else "Transparency proof failed.",
                )
            )
        except Exception as exc:
            checks.append(CheckResult("OFF-08", "transparency", "fail", f"Transparency check error: {exc}"))

    # OFF-09: document hash
    if file_bytes is None:
        checks.append(CheckResult("OFF-09", "document_hash", "skipped", "Supply --file to check the contents."))
    else:
        ok = sha256(file_bytes).hex() == manifest["sha256_hex"] and size_matches(manifest, len(file_bytes))
        checks.append(
            CheckResult(
                "OFF-09",
                "document_hash",
                "pass" if ok else "fail",
                "File hash and size match manifest." if ok else "File hash or size mismatch.",
            )
        )

    # OFF-10: document status
    revoked_docs = set(sl_body.get("revoked_documents", []))
    if doc_id in revoked_docs:
        checks.append(CheckResult("OFF-10", "document_status", "fail", "Document is revoked in status list."))
    else:
        checks.append(CheckResult("OFF-10", "document_status", "pass", "Document is not revoked."))

    # OFF-11: archive
    seals = bundle.get("seals") or []
    evidence = bundle.get("evidence")
    if not seals or not evidence:
        checks.append(CheckResult("OFF-11", "archive", "skipped", "No archival seals in bundle."))
    else:
        archive_pks: dict[str, tuple[bytes, str, str]] = {}
        for p in platform_keys:
            if p.get("purpose") == "archive_sig":
                ke = keys_map.get(p["key_id"])
                if ke:
                    archive_pks[p["key_id"]] = (b64u_decode(p["public_key_b64u"]), ke["valid_from"], ke["valid_until"])
        st, _ = validate_chain(
            registry=registry,
            manifest_hash_hex=sha256(m_bytes).hex(),
            sent_at=sent_at,
            evidence_wrapper=evidence["record"],
            evidence_signature_b64u=evidence["signature_b64u"],
            admin_public_key=anchor_pk,
            seals=seals,
            archive_public_keys=archive_pks,
            now_iso=at_iso or bundle.get("created_at", sent_at),
        )
        checks.append(
            CheckResult(
                "OFF-11",
                "archive",
                "fail" if st == "chain_broken" else ("warn" if st == "renewal_due" else "pass"),
                f"Archive seal chain status: {st}.",
            )
        )

    # OFF-12: audit proofs (A9)
    audit_proofs = bundle.get("audit_proofs") or []
    if not audit_proofs:
        checks.append(CheckResult("OFF-12", "audit_proofs", "skipped", "No audit proofs in this bundle."))
    else:
        bad_detail: str | None = None
        for ap in audit_proofs:
            ev = ap.get("event", {})
            if ev.get("entity_type") != "document" or ev.get("entity_id") != doc_id:
                bad_detail = f"Proof for seq {ev.get('seq')} does not belong to this document."
                break
            v, ap_checks = verify_audit_proof_checks(
                registry,
                ap,
                trusted_admin_fingerprint_hex=anchor_fp,
                admin_public_key_bytes=anchor_pk,
                admin_key_id=trust_anchor["key_id"],
                admin_algorithm=trust_anchor["algorithm"],
            )
            if v != "VERIFIED":
                first_bad = next((c.id for c in ap_checks if c.status == "fail"), "AP-01")
                bad_detail = f"Proof for seq {ev.get('seq')} failed {first_bad}."
                break
        if bad_detail:
            checks.append(CheckResult("OFF-12", "audit_proofs", "fail", bad_detail))
        else:
            epochs = sorted({int(ap["seal"]["epoch_no"]) for ap in audit_proofs})
            checks.append(
                CheckResult("OFF-12", "audit_proofs", "pass", f"All {len(audit_proofs)} audit proof(s) valid (epochs {epochs}).")
            )

    verdict = "VERIFIED" if all(c.status != "fail" for c in checks) else "NOT_VERIFIED"
    return verdict, checks, issued_at


def verify_disclosure_bundle(
    registry: AlgorithmRegistry,
    bundle: dict[str, Any],
    trust_anchor: dict[str, Any],
) -> tuple[str, list[CheckResult], str]:
    """Execute disclosure verification checks D-01..D-06 (feature A6)."""
    checks: list[CheckResult] = []
    if bundle.get("format") != "pqdx-disclosure/1":
        raise ValueError("unsupported disclosure format")

    anchor_pk = b64u_decode(trust_anchor["public_key_b64u"])
    anchor_fp = compute_fingerprint_hex(trust_anchor["algorithm"], anchor_pk)
    sl = bundle["status_list"]
    sl_ok = verify_single(
        registry,
        trust_anchor["algorithm"],
        anchor_pk,
        sl["signature_b64u"],
        b"status-list/v2",
        ctx_status_list(),
        canonical_json(sl["list"]),
    )
    d1_ok = anchor_fp == trust_anchor.get("fingerprint_hex") and sl_ok
    checks.append(
        CheckResult("D-01", "anchor_and_status_list", "pass" if d1_ok else "fail", "Trust anchor and status list valid." if d1_ok else "Anchor or status list invalid.")
    )

    header = bundle["header"]
    doc_id = header["doc_id"]
    schema_id = header["schema_id"]
    created_at = header["created_at"]
    keys_map: dict[str, dict[str, Any]] = {}
    status_by_key = {k["key_id"]: k for k in sl["list"].get("keys", [])}
    d2_ok = True
    for kw in bundle.get("issuer_keys", []):
        entry = kw["entry"]
        kid = entry["key_id"]
        dir_ok = verify_single(
            registry,
            trust_anchor["algorithm"],
            anchor_pk,
            kw["directory_signature_b64u"],
            b"key-entry/v2",
            ctx_key_entry(kid),
            canonical_json(entry),
        )
        st = status_by_key.get(kid)
        revoked_at = (st or {}).get("revoked_effective_at")
        if (
            not dir_ok
            or st is None
            or entry["purpose"] != "sig"
            or entry["institution_id"] != header["issuer_institution_id"]
            or not (entry["valid_from"] <= created_at <= entry["valid_until"])
            or (revoked_at and revoked_at <= created_at)
        ):
            d2_ok = False
        keys_map[kid] = entry
    checks.append(
        CheckResult("D-02", "issuer_keys", "pass" if d2_ok else "fail", "Issuer key entries valid." if d2_ok else "Issuer key entry invalid, expired, revoked or not the issuer's.")
    )

    # D-03: header signatures
    h_sigs_raw = bundle.get("header_signatures", [])
    d3_ok = False
    try:
        algs = [s["algorithm"] for s in sorted(h_sigs_raw, key=lambda x: int(x["component_index"]))]
        prof_id = next(
            pid for pid, p in PROFILES.items()
            if list(p.sig) == algs
        )
        profile = get_profile(prof_id)
        comps = [
            SigComponent(int(s["component_index"]), s["algorithm"], s["key_id"], s["signature_b64u"])
            for s in sorted(h_sigs_raw, key=lambda x: int(x["component_index"]))
        ]
        pks = [(c.key_id, b64u_decode(keys_map[c.key_id]["public_key_b64u"])) for c in comps]
        d3_ok, _ = verify_components(
            registry,
            profile,
            pks,
            comps,
            b"record-header/v2",
            ctx_record_header(prof_id, doc_id, schema_id),
            canonical_json(header),
        )
    except Exception:
        d3_ok = False
    checks.append(
        CheckResult("D-03", "header_signature", "pass" if d3_ok else "fail", "Record header signature valid." if d3_ok else "Record header signature invalid.")
    )

    # D-04 & D-05: revealed fields & unique positions
    revealed = bundle.get("revealed", [])
    d4_ok, d4_reason = verify_revealed_entries(revealed, int(header["field_count"]), header["merkle_root_hex"])
    checks.append(
        CheckResult("D-04", "revealed_proofs", "pass" if d4_ok else "fail", "All revealed field proofs verified." if d4_ok else f"Proof failed: {d4_reason}.")
    )
    pos_list = [r.get("position") for r in revealed]
    d5_ok = len(pos_list) == len(set(pos_list))
    checks.append(
        CheckResult("D-05", "unique_positions", "pass" if d5_ok else "fail", "Revealed positions are unique." if d5_ok else "Duplicate revealed positions.")
    )

    # D-06: presentation context
    pres = bundle.get("presentation")
    if pres is None:
        checks.append(
            CheckResult(
                "D-06",
                "presentation_context",
                "warn",
                "No presentation context: this bundle is a bearer proof — anyone holding it can present it.",
            )
        )
    else:
        try:
            p_ctx = pres["context"]
            p_sigs = [
                SigComponent(int(s["component_index"]), s["algorithm"], s["key_id"], s["signature_b64u"])
                for s in sorted(pres["signatures"], key=lambda x: int(x["component_index"]))
            ]
            e_keys = {k["entry"]["key_id"]: k["entry"] for k in pres.get("exporter_keys", [])}
            algs = [c.algorithm for c in p_sigs]
            p_prof_id = next(
                pid for pid, p in PROFILES.items()
                if list(p.sig) == algs
            )
            p_prof = get_profile(p_prof_id)
            p_pks = [(c.key_id, b64u_decode(e_keys[c.key_id]["public_key_b64u"])) for c in p_sigs]
            ok, _ = verify_components(
                registry,
                p_prof,
                p_pks,
                p_sigs,
                b"presentation/v2",
                ctx_presentation(p_prof_id, doc_id, p_ctx["verifier_name"]),
                canonical_json(p_ctx),
            )
            checks.append(
                CheckResult(
                    "D-06",
                    "presentation_context",
                    "pass" if ok else "fail",
                    f"Bound to {p_ctx['verifier_name']} (nonce {p_ctx['nonce_b64u'][:8]}…)." if ok else "Presentation signature invalid.",
                )
            )
        except Exception as exc:
            checks.append(CheckResult("D-06", "presentation_context", "fail", f"Presentation check error: {exc}"))

    verdict = "VERIFIED" if all(c.status != "fail" for c in checks) else "NOT_VERIFIED"
    hidden = int(bundle.get("hidden_count", 0))
    summary = (
        f"Issuer signature valid; {len(revealed)} fields revealed; {hidden} fields hidden."
        if verdict == "VERIFIED"
        else "Disclosure verification failed. Do not rely on this proof."
    )
    return verdict, checks, summary
