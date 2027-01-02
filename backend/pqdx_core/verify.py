"""backend/pqdx_core/verify.py - pure 12-check package verification (section 5.0.12)."""
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidTag

from .algorithms import AlgorithmRegistry
from .batch import verify_batch_inclusion
from .canonical import b64u_decode, canonical_json, hex_decode, sha256
from .cosign import VerifiedCosig, evaluate_threshold
from .combiners import DEFAULT_COMBINER, derive_kek_with_combiner
from .envelope_core import decrypt_chunks, unwrap_dek
from .evidence import validate_chain
from .manifest import manifest_bytes_and_hash, size_matches
from .package import PackageInvalid, parse_package
from .policy_rules import Policy, PolicyError, policy_in_force, profile_allowed
from .profiles import get_profile
from .redaction import recompute_record_root
from .signing import (
    SigComponent,
    compute_fingerprint_hex,
    ctx_addendum,
    ctx_batch_header,
    ctx_cosign,
    ctx_key_entry,
    ctx_manifest,
    ctx_record_header,
    ctx_witness,
    verify_components,
    verify_single,
)

PLAIN_FAIL_REASONS: dict[str, str] = {
    "CHK-01": "The package is damaged",
    "CHK-02": "This document was not addressed to your institution",
    "CHK-03": "The sender has withdrawn this document",
    "CHK-04": "The package does not follow the security policy that applied when it was sent",
    "CHK-05": "The sender's key was not trusted at the time",
    "CHK-06": "The key directory failed its transparency check",
    "CHK-07": "The document could not be decrypted or was modified",
    "CHK-08": "The sender's signature is invalid",
    "CHK-09": "Not enough authorised officers approved this document",
    "CHK-10": "The contents do not match the signed fingerprint",
    "CHK-11": "The structured content proof is invalid",
    "CHK-12": "The long-term archive seal chain is broken",
}

CHECK_NAMES: dict[str, str] = {
    "CHK-01": "structure",
    "CHK-02": "recipient",
    "CHK-03": "document_not_revoked",
    "CHK-04": "policy",
    "CHK-05": "issuer_key_trusted",
    "CHK-06": "key_transparency",
    "CHK-07": "decrypt",
    "CHK-08": "signature",
    "CHK-09": "cosignatures",
    "CHK-10": "hash",
    "CHK-11": "structured_content",
    "CHK-12": "archive",
}


@dataclass(frozen=True)
class CheckResult:
    id: str
    name: str
    status: str  # pass | fail | warn | skipped | not_applicable
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class VerifyContext:
    """Inputs supplied by the service layer to the pure verifier."""

    package_bytes: bytes
    stored_manifest_json: str
    stored_payload_sha256_hex: str
    verifying_institution_id: str
    sender_institution_status: str
    document_status: str
    document_revoked: bool
    sent_at: str
    policies: list[Policy]
    # key_id -> dict with keys: entry (canonical dict), directory_signature_b64u,
    # algorithm, purpose, institution_id, owner_user_id, valid_from, valid_until,
    # public_key_b64u, fingerprint_hex, revoked_effective_at (str | None)
    directory_keys: dict[str, dict[str, Any]]
    admin_public_key: bytes
    # Current key_wrap row for verifying institution (dict with kem_key_ids, kem_algorithms,
    # kem_ciphertexts_b64u, wrap_nonce_b64u, wrapped_dek_b64u, profile_id, generation)
    current_wrap: dict[str, Any] | None
    recipient_kem_secrets: list[bytes]
    # Recipient KEM public keys in wrap component order
    recipient_kem_public_keys: list[bytes]
    admin_algorithm: str = "ML-DSA-65"
    # Optional transparency monitor result {"status": "pass"|"fail"|"warn"|"not_applicable", "detail": str}
    tlog_result: dict[str, str] = field(
        default_factory=lambda: {"status": "not_applicable", "detail": "Transparency check skipped."}
    )
    addenda: list[dict[str, Any]] = field(default_factory=list)
    witness_chain: list[dict[str, Any]] = field(default_factory=list)
    evidence_wrapper: dict[str, Any] | None = None
    evidence_signature_b64u: str | None = None
    seals: list[dict[str, Any]] = field(default_factory=list)
    archive_public_keys: dict[str, tuple[bytes, str, str]] = field(default_factory=dict)
    now_iso: str = ""
    renewal_window_days: int = 90


@dataclass(frozen=True)
class VerifyReport:
    overall: str  # verified | failed
    checks: list[CheckResult]
    plaintext: bytes | None
    timings_ms: dict[str, float]


def _check_key_trusted(
    registry: AlgorithmRegistry,
    key_entry: dict[str, Any] | None,
    expected_alg: str,
    expected_purpose: str,
    expected_inst_id: str,
    admin_pk: bytes,
    at_iso: str,
    *,
    expected_owner_user_id: str | None = None,
    admin_algorithm: str = "ML-DSA-65",
) -> tuple[str, str]:
    """Return ('pass'|'warn'|'fail', detail) for a single directory key entry."""
    if key_entry is None:
        return "fail", "Key not found in directory."
    if key_entry.get("algorithm") != expected_alg:
        return "fail", f"Algorithm mismatch: expected {expected_alg}."
    if key_entry.get("purpose") != expected_purpose:
        return "fail", f"Purpose mismatch: expected {expected_purpose}."
    if key_entry.get("institution_id") != expected_inst_id:
        return "fail", "Key does not belong to the expected institution."
    if expected_owner_user_id is not None and key_entry.get("owner_user_id") != expected_owner_user_id:
        return "fail", "Officer key owner mismatch."
    try:
        pk_bytes = b64u_decode(key_entry["public_key_b64u"])
    except ValueError:
        return "fail", "Invalid public key encoding."
    fp = compute_fingerprint_hex(expected_alg, pk_bytes)
    if fp != key_entry.get("fingerprint_hex"):
        return "fail", "Key fingerprint mismatch."
    dir_sig = key_entry.get("directory_signature_b64u", "")
    entry_obj = key_entry.get("entry")
    if entry_obj is None:
        return "fail", "Missing signed directory entry."
    dir_ok = verify_single(
        registry,
        admin_algorithm,
        admin_pk,
        dir_sig,
        b"key-entry/v2",
        ctx_key_entry(entry_obj["key_id"]),
        canonical_json(entry_obj),
    )
    if not dir_ok:
        return "fail", "Directory signature invalid."
    if not (key_entry["valid_from"] <= at_iso <= key_entry["valid_until"]):
        return "fail", f"Key outside validity window at {at_iso}."
    rev_eff = key_entry.get("revoked_effective_at")
    if rev_eff is not None:
        if rev_eff <= at_iso:
            return "fail", f"Key revoked effective {rev_eff}."
        return "warn", "revoked_after_send"
    return "pass", f"Key {entry_obj['key_id'][:8]} trusted, directory signature valid."


def _build_sig_components(entries: list[dict[str, Any]]) -> list[SigComponent]:
    return [
        SigComponent(
            component_index=int(e["component_index"]),
            algorithm=str(e["algorithm"]),
            key_id=str(e["key_id"]),
            signature_b64u=str(e["signature_b64u"]),
        )
        for e in entries
    ]


def verify_package(registry: AlgorithmRegistry, ctx: VerifyContext) -> VerifyReport:
    """Execute checks CHK-01..CHK-12 fail-closed and return a VerifyReport."""
    checks: list[CheckResult] = []
    timings: dict[str, float] = {}
    plaintext: bytes | None = None

    def skip_rest(from_idx: int, reason: str = "Skipped due to earlier failure.") -> None:
        for i in range(from_idx, 13):
            cid = f"CHK-{i:02d}"
            checks.append(CheckResult(cid, CHECK_NAMES[cid], "skipped", reason))

    # CHK-01: structure
    try:
        pkg = parse_package(ctx.package_bytes)
        manifest = pkg.header["manifest"]
        m_bytes, m_hash_hex = manifest_bytes_and_hash(manifest)
        if m_bytes.decode("utf-8") != ctx.stored_manifest_json:
            checks.append(
                CheckResult("CHK-01", CHECK_NAMES["CHK-01"], "fail", "Header manifest differs from stored manifest.")
            )
            skip_rest(2)
            return VerifyReport("failed", checks, None, timings)
        if pkg.payload_sha256_hex != ctx.stored_payload_sha256_hex:
            checks.append(
                CheckResult("CHK-01", CHECK_NAMES["CHK-01"], "fail", "Payload hash mismatch.")
            )
            skip_rest(2)
            return VerifyReport("failed", checks, None, timings)
        checks.append(CheckResult("CHK-01", CHECK_NAMES["CHK-01"], "pass", "Package parsed; manifest matches."))
    except (PackageInvalid, ValueError) as exc:
        checks.append(CheckResult("CHK-01", CHECK_NAMES["CHK-01"], "fail", str(exc)))
        skip_rest(2)
        return VerifyReport("failed", checks, None, timings)
    except Exception as exc:
        checks.append(CheckResult("CHK-01", CHECK_NAMES["CHK-01"], "fail", f"Parse error: {type(exc).__name__}"))
        skip_rest(2)
        return VerifyReport("failed", checks, None, timings)

    doc_id = manifest["doc_id"]
    sender_id = manifest["sender"]["institution_id"]
    profile_id = int(manifest["profile"]["id"])
    profile = get_profile(profile_id)
    policy_ver = int(manifest["policy_version"])
    manifest_hash = hex_decode(m_hash_hex, 32)

    # CHK-02: recipient (manifest, valid addendum, or sender own copy)
    listed = any(r["institution_id"] == ctx.verifying_institution_id for r in manifest["recipients"])
    is_sender_copy = ctx.verifying_institution_id == sender_id
    via_addendum = False
    if not listed and not is_sender_copy:
        for add in ctx.addenda:
            try:
                body = add["addendum"]
                if body.get("manifest_hash_hex") != m_hash_hex or body.get("doc_id") != doc_id:
                    continue
                if not any(a["institution_id"] == ctx.verifying_institution_id for a in body.get("added", [])):
                    continue
                add_sigs = _build_sig_components(add["signatures"])
                add_pks = [
                    (kid, b64u_decode(ctx.directory_keys[kid]["public_key_b64u"]))
                    for kid in manifest["sender"]["key_ids"]
                ]
                ok, _ = verify_components(
                    registry,
                    profile,
                    add_pks,
                    add_sigs,
                    b"addendum/v2",
                    ctx_addendum(profile_id, doc_id),
                    canonical_json(body),
                )
                if ok:
                    via_addendum = True
                    break
            except Exception:
                continue
    if listed or is_sender_copy or via_addendum:
        detail = "Recipient listed in manifest." if listed else (
            "Sender verifying own copy." if is_sender_copy else "Recipient added via valid signed addendum."
        )
        checks.append(CheckResult("CHK-02", CHECK_NAMES["CHK-02"], "pass", detail))
    else:
        checks.append(CheckResult("CHK-02", CHECK_NAMES["CHK-02"], "fail", "Institution is not an authorized recipient."))

    # CHK-03: document not revoked
    if ctx.document_revoked or ctx.document_status == "REVOKED":
        checks.append(CheckResult("CHK-03", CHECK_NAMES["CHK-03"], "fail", "Document has been revoked by the sender."))
    else:
        checks.append(CheckResult("CHK-03", CHECK_NAMES["CHK-03"], "pass", "Document is not revoked."))

    # CHK-04: policy (R-POL-8)
    try:
        pol = policy_in_force(ctx.policies, ctx.sent_at)
        if policy_ver != pol.version:
            checks.append(
                CheckResult(
                    "CHK-04",
                    CHECK_NAMES["CHK-04"],
                    "fail",
                    f"Manifest claims policy v{policy_ver}, but policy v{pol.version} was in force.",
                )
            )
        elif not profile_allowed(pol, profile_id):
            checks.append(
                CheckResult(
                    "CHK-04",
                    CHECK_NAMES["CHK-04"],
                    "fail",
                    f"Profile {profile.name} is not allowed by policy v{pol.version}.",
                )
            )
        else:
            checks.append(
                CheckResult("CHK-04", CHECK_NAMES["CHK-04"], "pass", f"Complies with policy v{pol.version}.")
            )
    except PolicyError as exc:
        checks.append(CheckResult("CHK-04", CHECK_NAMES["CHK-04"], "fail", exc.message))

    # CHK-05: issuer_key_trusted
    if ctx.sender_institution_status not in ("approved",):
        checks.append(CheckResult("CHK-05", CHECK_NAMES["CHK-05"], "fail", "Sender institution is not approved."))
    else:
        worst = "pass"
        details: list[str] = []
        for i, kid in enumerate(manifest["sender"]["key_ids"]):
            st, det = _check_key_trusted(
                registry,
                ctx.directory_keys.get(kid),
                profile.sig[i],
                "sig",
                sender_id,
                ctx.admin_public_key,
                ctx.sent_at,
                admin_algorithm=ctx.admin_algorithm,
            )
            details.append(det)
            if st == "fail":
                worst = "fail"
                break
            if st == "warn" and worst == "pass":
                worst = "warn"
        checks.append(CheckResult("CHK-05", CHECK_NAMES["CHK-05"], worst, "; ".join(details)))

    # CHK-06: key_transparency
    checks.append(
        CheckResult(
            "CHK-06",
            CHECK_NAMES["CHK-06"],
            ctx.tlog_result.get("status", "not_applicable"),
            ctx.tlog_result.get("detail", ""),
        )
    )

    # CHK-07: decrypt
    decrypt_ok = False
    if ctx.current_wrap is None:
        checks.append(CheckResult("CHK-07", CHECK_NAMES["CHK-07"], "fail", "No key wrap found for verifying institution."))
    else:
        try:
            wrap = ctx.current_wrap
            gen = int(wrap.get("generation", 1))
            if gen < 1:
                raise ValueError(f"invalid wrap generation: {gen}")
            if gen == 1 and not via_addendum:
                pkg_wraps = pkg.header.get("key_wraps") or []
                matching_wrap = next(
                    (
                        pw
                        for pw in pkg_wraps
                        if pw.get("recipient_institution_id") == ctx.verifying_institution_id
                    ),
                    None,
                )
                if matching_wrap is None:
                    raise ValueError("package header missing key_wrap entry for verifying institution")
                for field_name in (
                    "kem_key_ids",
                    "kem_algorithms",
                    "kem_ciphertexts_b64u",
                    "wrap_nonce_b64u",
                    "wrapped_dek_b64u",
                ):
                    if matching_wrap.get(field_name) != wrap.get(field_name):
                        raise ValueError(f"package header key_wrap mismatch on {field_name}")
                if "combiner" in matching_wrap and (matching_wrap.get("combiner") or DEFAULT_COMBINER) != (wrap.get("combiner") or DEFAULT_COMBINER):
                    raise ValueError("package header key_wrap mismatch on combiner")
            wrap_profile = get_profile(int(wrap["profile_id"]))
            wrap_combiner = str(wrap.get("combiner") or DEFAULT_COMBINER)
            shared_secrets: list[bytes] = []
            cts = [b64u_decode(c) for c in wrap["kem_ciphertexts_b64u"]]
            for i, alg in enumerate(wrap_profile.kem):
                kem_alg = registry.get_kem(alg)
                ss = kem_alg.decaps(ctx.recipient_kem_secrets[i], cts[i])
                shared_secrets.append(ss)
            sender_for_kek = ctx.verifying_institution_id if int(wrap.get("generation", 1)) > 1 else sender_id
            kek = derive_kek_with_combiner(
                wrap_combiner,
                shared_secrets,
                wrap_profile.name,
                doc_id,
                sender_for_kek,
                ctx.verifying_institution_id,
                wrap["kem_key_ids"][0],
                cts,
                ctx.recipient_kem_public_keys,
                kem_algs=wrap_profile.kem,
                allow_lab_only=False,
            )
            dek = unwrap_dek(
                kek,
                b64u_decode(wrap["wrapped_dek_b64u"]),
                doc_id,
                ctx.verifying_institution_id,
                b64u_decode(wrap["wrap_nonce_b64u"]),
            )
            nonce_prefix = b64u_decode(manifest["payload"]["nonce_prefix_b64u"])
            expected_cc = int(manifest["payload"]["chunk_count"])
            pt_chunks = list(
                decrypt_chunks(dek, nonce_prefix, doc_id, manifest_hash, pkg.payload, expected_cc)
            )
            plaintext = b"".join(pt_chunks)
            if manifest.get("padding") == "padme":
                from .padme import padme_unframe
                plaintext = padme_unframe(plaintext)

            # Check witness signatures if generation > 1
            if int(wrap.get("generation", 1)) > 1:
                if not ctx.witness_chain:
                    raise ValueError("missing witness signature for migrated wrap")
                for w_sig in ctx.witness_chain:
                    w_body = w_sig["body"]
                    w_prof = get_profile(int(w_body["target_profile_id"]))
                    w_comps = _build_sig_components(w_sig["signatures"])
                    w_pks = [
                        (c.key_id, b64u_decode(ctx.directory_keys[c.key_id]["public_key_b64u"]))
                        for c in w_comps
                    ]
                    ok, reason = verify_components(
                        registry,
                        w_prof,
                        w_pks,
                        w_comps,
                        b"witness/v2",
                        ctx_witness(w_prof.id, doc_id, int(w_body["generation"])),
                        canonical_json(w_body),
                    )
                    if not ok:
                        raise ValueError(f"witness signature invalid: {reason}")
            decrypt_ok = True
            checks.append(
                CheckResult("CHK-07", CHECK_NAMES["CHK-07"], "pass", f"Decrypted {expected_cc} authenticated chunk(s).")
            )
        except InvalidTag:
            checks.append(CheckResult("CHK-07", CHECK_NAMES["CHK-07"], "fail", "AES-GCM authentication tag check failed."))
        except Exception as exc:
            checks.append(CheckResult("CHK-07", CHECK_NAMES["CHK-07"], "fail", f"Decryption failed: {exc}"))

    # CHK-08: signature (origin or batch)
    batch_ok = False
    if manifest.get("batch") is not None:
        bp = pkg.header.get("batch_proof")
        if not bp:
            checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "fail", "Missing batch proof."))
        else:
            try:
                bh = bp["header"]
                bsigs = _build_sig_components(bp["signatures"])
                sender_pks = [
                    (kid, b64u_decode(ctx.directory_keys[kid]["public_key_b64u"]))
                    for kid in manifest["sender"]["key_ids"]
                ]
                sig_ok, reason = verify_components(
                    registry,
                    profile,
                    sender_pks,
                    bsigs,
                    b"batch-header/v2",
                    ctx_batch_header(profile_id, policy_ver, bh["batch_id"]),
                    canonical_json(bh),
                )
                inc_ok = verify_batch_inclusion(
                    m_bytes,
                    bp["salt_b64u"],
                    int(bp["leaf_index"]),
                    int(bh["leaf_count"]),
                    bp["path_hex"],
                    bh["merkle_root_hex"],
                )
                if (
                    bh["batch_id"] == manifest["batch"]["batch_id"]
                    and bh["profile_id"] == profile_id
                    and sig_ok
                    and inc_ok
                ):
                    batch_ok = True
                    checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "pass", "Batch header signature and Merkle proof valid."))
                else:
                    checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "fail", f"Batch verification failed ({reason})."))
            except Exception as exc:
                checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "fail", f"Batch verification error: {exc}"))
    else:
        try:
            origin_sigs = _build_sig_components(pkg.header["signatures"])
            sender_pks = [
                (kid, b64u_decode(ctx.directory_keys[kid]["public_key_b64u"]))
                for kid in manifest["sender"]["key_ids"]
            ]
            ok, reason = verify_components(
                registry,
                profile,
                sender_pks,
                origin_sigs,
                b"manifest/v2",
                ctx_manifest(profile_id, policy_ver, doc_id),
                m_bytes,
            )
            if ok:
                checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "pass", "All origin signature components valid."))
            else:
                checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "fail", f"Origin signature failed: {reason}."))
        except Exception as exc:
            checks.append(CheckResult("CHK-08", CHECK_NAMES["CHK-08"], "fail", f"Signature verification error: {exc}"))

    # CHK-09: cosignatures
    approval = manifest.get("approval")
    if approval is None:
        checks.append(CheckResult("CHK-09", CHECK_NAMES["CHK-09"], "not_applicable", "No approval policy."))
    else:
        try:
            cosig_raw = pkg.header.get("cosignatures", [])
            grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
            for entry in cosig_raw:
                k = (entry["officer_user_id"], entry["officer_role"], entry["approval_policy_id"])
                grouped.setdefault(k, []).append(entry)
            verified_cosigs: list[VerifiedCosig] = []
            irregular = False
            for (uid, role, pid), entries in grouped.items():
                entries.sort(key=lambda e: int(e["component_index"]))
                comps = _build_sig_components(entries)
                if len(comps) != len(profile.sig):
                    irregular = True
                    continue
                keys_ok = True
                pks: list[tuple[str, bytes]] = []
                for i, c in enumerate(comps):
                    ke = ctx.directory_keys.get(c.key_id)
                    st, _ = _check_key_trusted(
                        registry,
                        ke,
                        profile.sig[i],
                        "officer_sig",
                        sender_id,
                        ctx.admin_public_key,
                        ctx.sent_at,
                        expected_owner_user_id=uid,
                    )
                    if st == "fail" or ke is None:
                        keys_ok = False
                        break
                    pks.append((c.key_id, b64u_decode(ke["public_key_b64u"])))
                if not keys_ok:
                    irregular = True
                    continue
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
                    verified_cosigs.append(VerifiedCosig(uid, role, pid))
                else:
                    irregular = True
            res = evaluate_threshold(approval, verified_cosigs)
            bad_reasons = set(res.reasons) & {"duplicate_officer", "role_not_allowed", "wrong_policy"}
            if res.ok and not irregular and not bad_reasons:
                checks.append(
                    CheckResult("CHK-09", CHECK_NAMES["CHK-09"], "pass", f"{res.distinct_roles} of {res.required} distinct roles signed.")
                )
            else:
                checks.append(
                    CheckResult(
                        "CHK-09",
                        CHECK_NAMES["CHK-09"],
                        "fail",
                        f"Co-signatures failed ({res.distinct_roles}/{res.required}, reasons={list(res.reasons)}).",
                    )
                )
        except Exception as exc:
            checks.append(CheckResult("CHK-09", CHECK_NAMES["CHK-09"], "fail", f"Co-signature check error: {exc}"))

    # CHK-10: hash
    if not decrypt_ok or plaintext is None:
        checks.append(CheckResult("CHK-10", CHECK_NAMES["CHK-10"], "skipped", "Skipped because decryption failed."))
    else:
        actual_hash = sha256(plaintext).hex()
        if actual_hash == manifest["sha256_hex"] and size_matches(manifest, len(plaintext)):
            checks.append(CheckResult("CHK-10", CHECK_NAMES["CHK-10"], "pass", "Plaintext SHA-256 and size match manifest."))
        else:
            checks.append(CheckResult("CHK-10", CHECK_NAMES["CHK-10"], "fail", "Plaintext SHA-256 or size does not match manifest."))

    # CHK-11: structured_content
    if manifest.get("batch") is not None:
        bp = pkg.header.get("batch_proof") or {}
        path_len = len(bp.get("path_hex", []))
        checks.append(
            CheckResult(
                "CHK-11",
                CHECK_NAMES["CHK-11"],
                "pass" if batch_ok else "fail",
                f"Batch inclusion proof verified ({path_len} sibling hashes)." if batch_ok else "Batch inclusion proof invalid.",
            )
        )
    elif manifest.get("record") is not None:
        if not decrypt_ok or plaintext is None:
            checks.append(CheckResult("CHK-11", CHECK_NAMES["CHK-11"], "skipped", "Skipped because decryption failed."))
        else:
            try:
                import json

                rec_content = json.loads(plaintext.decode("utf-8"))
                recomp_root = recompute_record_root(rec_content)
                rh = pkg.header["record_header"]
                rh_body = rh["header"]
                rh_sigs = _build_sig_components(rh["signatures"])
                sender_pks = [
                    (kid, b64u_decode(ctx.directory_keys[kid]["public_key_b64u"]))
                    for kid in manifest["sender"]["key_ids"]
                ]
                sig_ok, _ = verify_components(
                    registry,
                    profile,
                    sender_pks,
                    rh_sigs,
                    b"record-header/v2",
                    ctx_record_header(profile_id, doc_id, rh_body["schema_id"]),
                    canonical_json(rh_body),
                )
                if (
                    sig_ok
                    and recomp_root == manifest["record"]["root_hex"]
                    and recomp_root == rh_body["merkle_root_hex"]
                ):
                    checks.append(CheckResult("CHK-11", CHECK_NAMES["CHK-11"], "pass", "Structured record Merkle root and header signature valid."))
                else:
                    checks.append(CheckResult("CHK-11", CHECK_NAMES["CHK-11"], "fail", "Structured record root or signature mismatch."))
            except Exception as exc:
                checks.append(CheckResult("CHK-11", CHECK_NAMES["CHK-11"], "fail", f"Record check error: {exc}"))
    else:
        checks.append(CheckResult("CHK-11", CHECK_NAMES["CHK-11"], "not_applicable", "Plain document."))

    # CHK-12: archive
    if not ctx.seals or ctx.evidence_wrapper is None or ctx.evidence_signature_b64u is None:
        checks.append(CheckResult("CHK-12", CHECK_NAMES["CHK-12"], "not_applicable", "No archival seals."))
    else:
        st, _ = validate_chain(
            registry=registry,
            manifest_hash_hex=m_hash_hex,
            sent_at=ctx.sent_at,
            evidence_wrapper=ctx.evidence_wrapper,
            evidence_signature_b64u=ctx.evidence_signature_b64u,
            admin_public_key=ctx.admin_public_key,
            seals=ctx.seals,
            archive_public_keys=ctx.archive_public_keys,
            now_iso=ctx.now_iso or ctx.sent_at,
            renewal_window_days=ctx.renewal_window_days,
        )
        if st == "chain_broken":
            checks.append(CheckResult("CHK-12", CHECK_NAMES["CHK-12"], "fail", "Archival seal chain is broken."))
        elif st == "renewal_due":
            checks.append(CheckResult("CHK-12", CHECK_NAMES["CHK-12"], "warn", "Archival seal chain valid; renewal due soon."))
        else:
            checks.append(CheckResult("CHK-12", CHECK_NAMES["CHK-12"], "pass", "Archival seal chain valid."))

    overall = "failed" if any(c.status == "fail" for c in checks) else "verified"
    return VerifyReport(overall=overall, checks=checks, plaintext=plaintext if overall == "verified" else None, timings_ms=timings)


def format_summary_sentence(
    overall: str,
    sender_name: str,
    sent_date: str,
    sig_algs: list[str],
    checks: list[CheckResult],
) -> str:
    """Build the exact human-readable summary sentence from section C7."""
    if overall == "verified":
        algs = " + ".join(sig_algs)
        return (
            f"Verified. {sender_name} sent this on {sent_date} UTC. It is signed with {algs}, "
            "the sender's key was approved and not revoked, and the contents match the signed fingerprint."
        )
    first_fail = next((c.id for c in checks if c.status == "fail"), "CHK-01")
    reason = PLAIN_FAIL_REASONS.get(first_fail, "Verification failed")
    return f"NOT VERIFIED. {reason}. Do not rely on this document."
