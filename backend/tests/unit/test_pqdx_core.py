"""Phase 1 unit tests for pqdx_core modules (UT-05..UT-15)."""
import pytest

from pqdx_core.algorithms import (
    AlgorithmUnavailableError,
    EcdsaP256Adapter,
    X25519Adapter,
    build_registry,
)
from pqdx_core.batch import build_batch_proofs, verify_batch_inclusion
from pqdx_core.canonical import b64u_encode, canonical_json, sha256
from pqdx_core.cosign import VerifiedCosig, evaluate_threshold
from pqdx_core.manifest import ManifestInvalid, build_manifest, compute_chunk_count
from pqdx_core.package import PackageInvalid, build_package, parse_package
from pqdx_core.policy_rules import Policy, PolicyError, policy_in_force, profile_allowed, validate_new_policy
from pqdx_core.profiles import PROFILES, enabled_profile_ids, is_profile_enabled, missing_key_coverage
from pqdx_core.redaction import build_record, build_revealed_entries, verify_revealed_entries
from pqdx_core.signing import compute_fingerprint_hex, ctx_manifest, sign_components, verify_components


def test_classical_adapters_and_prestandard_rejection():
    reg = build_registry(require_liboqs=False, verify_baselines=False)
    for bad in ("Kyber768", "Dilithium3", "SPHINCS+-SHA2-128s"):
        with pytest.raises(AlgorithmUnavailableError):
            reg.get_kem(bad)
        with pytest.raises(AlgorithmUnavailableError):
            reg.get_sig(bad)

    kem = X25519Adapter()
    pk, sk = kem.keygen()
    ct, ss1 = kem.encaps(pk)
    ss2 = kem.decaps(sk, ct)
    assert ss1 == ss2 and len(ss1) == 32

    sig = EcdsaP256Adapter()
    spk, ssk = sig.keygen()
    s = sig.sign(ssk, b"hello")
    assert sig.verify(spk, b"hello", s)
    assert not sig.verify(spk, b"hello!", s)
    assert not sig.verify(spk[:10], b"hello", s)


def test_profiles_and_coverage():
    assert set(PROFILES.keys()) == {1, 2, 3, 4, 5, 6, 7}
    ok, _ = is_profile_enabled(1, ["X25519"], ["ECDSA-P256"])
    assert ok
    ok4, reason4 = is_profile_enabled(4, ["X25519"], ["ECDSA-P256"])
    assert not ok4 and reason4 is not None
    assert enabled_profile_ids(["X25519", "ML-KEM-768"], ["ECDSA-P256", "ML-DSA-65"]) == {1, 2, 3}
    gaps = missing_key_coverage(3, ["ECDSA-P256"], ["X25519"])
    assert {"role": "sender", "purpose": "sig", "algorithm": "ML-DSA-65"} in gaps
    assert {"role": "recipient", "purpose": "kem", "algorithm": "ML-KEM-768"} in gaps


def test_manifest_and_package_roundtrip():
    assert compute_chunk_count(0, 262144) == 1
    assert compute_chunk_count(262144, 262144) == 1
    assert compute_chunk_count(262145, 262144) == 2

    m = build_manifest(
        doc_id="00000000-0000-4000-8000-000000000010",
        kind="file",
        document_type="circular",
        title="Test",
        filename="test.txt",
        mime_type="text/plain",
        size_bytes=5,
        sha256_hex=sha256(b"hello").hex(),
        created_at="2026-12-23T09:00:00.000000Z",
        sender_institution_id="inst-a",
        sender_key_ids=["k-sig-1"],
        recipients=[{"institution_id": "inst-b", "kem_key_ids": ["k-kem-1"]}],
        profile_id=1,
        policy_version=1,
        chunk_size=262144,
        nonce_prefix_b64u=b64u_encode(b"\x00\x01\x02\x03"),
    )
    header = {
        "manifest": m,
        "signatures": [],
        "cosignatures": [],
        "key_wraps": [],
        "batch_proof": None,
        "record_header": None,
    }
    pkg_bytes = build_package(profile_id=1, policy_version=1, header=header, payload=b"payload")
    parsed = parse_package(pkg_bytes)
    assert parsed.profile_id == 1
    assert parsed.payload == b"payload"
    assert parsed.header["manifest"] == m

    with pytest.raises(PackageInvalid):
        parse_package(b"BAD" + pkg_bytes[3:])
    with pytest.raises(PackageInvalid):
        parse_package(pkg_bytes[:-1])
    with pytest.raises(ManifestInvalid):
        build_manifest(
            doc_id="d",
            kind="file",
            document_type="memo",
            title="t",
            filename="f.txt",
            mime_type="text/plain",
            size_bytes=1,
            sha256_hex="00" * 32,
            created_at="2026-12-23T09:00:00.000000Z",
            sender_institution_id="a",
            sender_key_ids=["k"],
            recipients=[{"institution_id": "b", "kem_key_ids": ["k2"]}],
            profile_id=1,
            policy_version=1,
            chunk_size=262144,
            nonce_prefix_b64u=b64u_encode(b"\x00\x01\x02\x03"),
        )


def test_composite_signing_domain_separation():
    reg = build_registry(require_liboqs=False, verify_baselines=False)
    pk, sk = reg.get_sig("ECDSA-P256").keygen()
    prof = PROFILES[1]
    ctx1 = ctx_manifest(1, 1, "doc-1")
    ctx2 = ctx_manifest(1, 1, "doc-2")
    comps = sign_components(reg, prof, [("k1", sk)], b"manifest/v2", ctx1, b"msg")
    assert verify_components(reg, prof, [("k1", pk)], comps, b"manifest/v2", ctx1, b"msg") == (True, "ok")
    assert verify_components(reg, prof, [("k1", pk)], comps, b"manifest/v2", ctx2, b"msg") == (False, "signature_invalid:0")
    assert verify_components(reg, prof, [("k1", pk)], comps, b"cosign/v2", ctx1, b"msg") == (False, "signature_invalid:0")
    assert verify_components(reg, prof, [("k1", pk)], [], b"manifest/v2", ctx1, b"msg") == (False, "component_count")
    assert len(compute_fingerprint_hex("ECDSA-P256", pk)) == 64


def test_policy_rules_and_cosign():
    p1 = Policy(1, "2026-01-01T00:00:00.000000Z", (1, 2, 3), 2, 10, False)
    p2 = Policy(2, "2026-06-01T00:00:00.000000Z", (2, 3), 2, 30, False)
    assert policy_in_force([p1, p2], "2026-03-01T00:00:00.000000Z") == p1
    assert policy_in_force([p1, p2], "2026-06-01T00:00:00.000000Z") == p2
    assert profile_allowed(p1, 1) and not profile_allowed(p2, 1)
    assert not validate_new_policy(p1, p2, enabled_profile_ids={1, 2, 3})

    p3_bad = Policy(3, "2026-07-01T00:00:00.000000Z", (1, 2), 2, 10, False)
    with pytest.raises(PolicyError) as ei:
        validate_new_policy(p2, p3_bad, enabled_profile_ids={1, 2, 3})
    assert ei.value.code == "POLICY_LOWERING_FORBIDDEN"
    assert validate_new_policy(
        p2,
        p3_bad,
        enabled_profile_ids={1, 2, 3},
        allow_lowering=True,
        confirm_text="LOWER MINIMUM PROFILE",
    )

    ap = {"policy_id": "pol-1", "threshold_t": 2, "allowed_roles": ["Registrar", "Dean", "Controller"]}
    assert evaluate_threshold(
        ap,
        [VerifiedCosig("u1", "Registrar", "pol-1"), VerifiedCosig("u2", "Registrar", "pol-1")],
    ).ok is False
    assert evaluate_threshold(
        ap,
        [VerifiedCosig("u1", "Registrar", "pol-1"), VerifiedCosig("u2", "Dean", "pol-1")],
    ).ok is True


def test_batch_and_redaction():
    manifests = [canonical_json({"i": i}) for i in range(10)]
    root, proofs = build_batch_proofs(manifests)
    for i, pf in enumerate(proofs):
        assert verify_batch_inclusion(manifests[i], pf["salt_b64u"], pf["leaf_index"], 10, pf["path_hex"], root)
    assert not verify_batch_inclusion(b'{"i":99}', proofs[0]["salt_b64u"], 0, 10, proofs[0]["path_hex"], root)

    header, content = build_record(
        doc_id="d1",
        issuer_institution_id="u1",
        document_type="transcript",
        schema_id="uni.transcript.v1",
        fields=[{"name": "student_name", "value": "Ada"}, {"name": "grade", "value": "A+"}],
        created_at="2026-12-23T09:00:00.000000Z",
        pad_to=4,
    )
    assert header["field_count"] == 4
    revealed, hidden = build_revealed_entries(content, [0])
    assert hidden == 3
    assert verify_revealed_entries(revealed, 4, header["merkle_root_hex"]) == (True, "ok")
    with pytest.raises(ValueError):
        build_revealed_entries(content, [2])  # dummy field rejected
