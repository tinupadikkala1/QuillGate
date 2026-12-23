"""backend/pqdx_core/signing.py - domain-separated composite signing and verification (5.0.4)."""
from dataclasses import dataclass
from typing import Sequence

from .algorithms import AlgorithmRegistry
from .canonical import b64u_decode, b64u_encode, build_signed_message, lp, sha256, u16, u32
from .profiles import Profile


@dataclass(frozen=True)
class SigComponent:
    """Single component signature entry within a composite signature list."""

    component_index: int
    algorithm: str
    key_id: str
    signature_b64u: str


def compute_fingerprint_hex(algorithm: str, public_key: bytes) -> str:
    """Return lowercase SHA-256 hex of lp(algorithm) || public_key (section 5.0.10)."""
    return sha256(lp(algorithm.encode("utf-8")) + public_key).hex()


def format_fingerprint_grouped(fp_hex: str) -> str:
    """Format a 64-char hex fingerprint into 8 groups of 8 chars."""
    return " ".join(fp_hex[i : i + 8] for i in range(0, len(fp_hex), 8))


# Context builders matching the normative table in section 5.0.4.
def ctx_manifest(profile_id: int, policy_version: int, doc_id: str) -> bytes:
    return u16(profile_id) + u32(policy_version) + lp(doc_id.encode("utf-8"))


def ctx_cosign(
    approval_policy_id: str,
    officer_role: str,
    officer_user_id: str,
    profile_id: int,
    doc_id: str,
) -> bytes:
    return (
        lp(approval_policy_id.encode("utf-8"))
        + lp(officer_role.encode("utf-8"))
        + lp(officer_user_id.encode("utf-8"))
        + u16(profile_id)
        + lp(doc_id.encode("utf-8"))
    )


def ctx_receipt(profile_id: int, doc_id: str, recipient_institution_id: str) -> bytes:
    return (
        u16(profile_id)
        + lp(doc_id.encode("utf-8"))
        + lp(recipient_institution_id.encode("utf-8"))
    )


def ctx_batch_header(profile_id: int, policy_version: int, batch_id: str) -> bytes:
    return u16(profile_id) + u32(policy_version) + lp(batch_id.encode("utf-8"))


def ctx_record_header(profile_id: int, doc_id: str, schema_id: str) -> bytes:
    return u16(profile_id) + lp(doc_id.encode("utf-8")) + lp(schema_id.encode("utf-8"))


def ctx_presentation(profile_id: int, doc_id: str, verifier_name: str) -> bytes:
    return u16(profile_id) + lp(doc_id.encode("utf-8")) + lp(verifier_name.encode("utf-8"))


def ctx_witness(target_profile_id: int, doc_id: str, generation: int) -> bytes:
    return u16(target_profile_id) + lp(doc_id.encode("utf-8")) + u32(generation)


def ctx_addendum(profile_id: int, doc_id: str) -> bytes:
    return u16(profile_id) + lp(doc_id.encode("utf-8"))


def ctx_evidence(doc_id: str) -> bytes:
    return lp(doc_id.encode("utf-8"))


def ctx_seal(doc_id: str, seq: int) -> bytes:
    return lp(doc_id.encode("utf-8")) + u32(seq)


def ctx_sth() -> bytes:
    return lp(b"pqdx-tlog")


def ctx_key_entry(key_id: str) -> bytes:
    return lp(key_id.encode("utf-8"))


def ctx_status_list() -> bytes:
    return lp(b"pqdx-status-list")


def ctx_policy(version: int) -> bytes:
    return u32(version)


def ctx_approval_policy(approval_policy_id: str) -> bytes:
    return lp(approval_policy_id.encode("utf-8"))


def ctx_audit_epoch(epoch_no: int) -> bytes:
    return u32(epoch_no)


def ctx_risk_model(version: int) -> bytes:
    return u32(version)


def sign_single(
    registry: AlgorithmRegistry,
    algorithm: str,
    secret_key: bytes,
    label: bytes,
    ctx: bytes,
    message: bytes,
) -> str:
    """Sign a single platform/directory object and return canonical b64u signature."""
    adapter = registry.get_sig(algorithm)
    signed_bytes = build_signed_message(label, ctx, message)
    return b64u_encode(adapter.sign(secret_key, signed_bytes))


def verify_single(
    registry: AlgorithmRegistry,
    algorithm: str,
    public_key: bytes,
    signature_b64u: str,
    label: bytes,
    ctx: bytes,
    message: bytes,
) -> bool:
    """Verify a single canonical b64u signature; never raises, returns False on any error."""
    try:
        adapter = registry.get_sig(algorithm)
        sig_bytes = b64u_decode(signature_b64u)
        signed_bytes = build_signed_message(label, ctx, message)
        return adapter.verify(public_key, signed_bytes, sig_bytes)
    except Exception:
        return False


def sign_components(
    registry: AlgorithmRegistry,
    profile: Profile,
    secret_keys: Sequence[tuple[str, bytes]],
    label: bytes,
    ctx: bytes,
    message: bytes,
) -> list[SigComponent]:
    """Sign the same domain-separated message with every signature component of `profile`."""
    if len(secret_keys) != len(profile.sig):
        raise ValueError(f"expected {len(profile.sig)} secret keys, got {len(secret_keys)}")
    signed_bytes = build_signed_message(label, ctx, message)
    out: list[SigComponent] = []
    for i, alg in enumerate(profile.sig):
        key_id, sk = secret_keys[i]
        adapter = registry.get_sig(alg)
        sig_bytes = adapter.sign(sk, signed_bytes)
        out.append(
            SigComponent(
                component_index=i,
                algorithm=alg,
                key_id=key_id,
                signature_b64u=b64u_encode(sig_bytes),
            )
        )
    return out


def verify_components(
    registry: AlgorithmRegistry,
    profile: Profile,
    public_keys: Sequence[tuple[str, bytes]],
    components: Sequence[SigComponent],
    label: bytes,
    ctx: bytes,
    message: bytes,
) -> tuple[bool, str]:
    """Verify ALL components of a composite signature.

    Returns (ok, reason) where reason is one of:
    'ok', 'component_count', 'component_order', 'algorithm_mismatch',
    'key_mismatch', 'signature_invalid:<i>'.
    """
    if len(components) != len(profile.sig) or len(public_keys) != len(profile.sig):
        return False, "component_count"
    signed_bytes = build_signed_message(label, ctx, message)
    for i, alg in enumerate(profile.sig):
        comp = components[i]
        pk_id, pk_bytes = public_keys[i]
        if comp.component_index != i:
            return False, "component_order"
        if comp.algorithm != alg:
            return False, "algorithm_mismatch"
        if comp.key_id != pk_id:
            return False, "key_mismatch"
        try:
            adapter = registry.get_sig(alg)
            sig_bytes = b64u_decode(comp.signature_b64u)
            if not adapter.verify(pk_bytes, signed_bytes, sig_bytes):
                return False, f"signature_invalid:{i}"
        except Exception:
            return False, f"signature_invalid:{i}"
    return True, "ok"
