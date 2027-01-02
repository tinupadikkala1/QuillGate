"""backend/pqdx_core/receipts.py - signed recipient receipts (A3, receipt/v2), shared by live and offline checks."""
from collections.abc import Mapping, Sequence
from typing import Any

from .algorithms import AlgorithmRegistry
from .canonical import b64u_decode, canonical_json
from .manifest import manifest_bytes_and_hash
from .profiles import get_profile
from .signing import SigComponent, ctx_receipt, verify_components, verify_single

VALID = "valid"
LEGACY = "legacy"  # genuine, but signed before receipts carried every signature of the profile


def check_receipt(
    registry: AlgorithmRegistry,
    manifest: Mapping[str, Any],
    receipt: Mapping[str, Any],
    signatures: Sequence[Mapping[str, Any]],
    keys: Mapping[str, Mapping[str, Any]],
    revoked_at: Mapping[str, str | None],
) -> str:
    """Return VALID, LEGACY, or the reason the receipt is not acceptable for this document."""
    try:
        profile = get_profile(int(manifest["profile"]["id"]))
        doc_id, recipient = manifest["doc_id"], receipt["recipient_institution_id"]
        legacy = "profile_id" not in receipt
        if receipt["doc_id"] != doc_id:
            return "belongs to another document"
        if not legacy and (
            receipt["profile_id"] != profile.id
            or receipt["sender_institution_id"] != manifest["sender"]["institution_id"]
            or receipt["manifest_hash_hex"] != manifest_bytes_and_hash(dict(manifest))[1]
        ):
            return "does not match the signed manifest"
        signed_at = receipt["created_at" if legacy else "signed_at"]
        comps = [
            SigComponent(int(s["component_index"]), s["algorithm"], s["key_id"], s["signature_b64u"]) for s in signatures
        ]
        if len(comps) != (1 if legacy else len(profile.sig)):
            return "wrong number of signatures"
        for i, c in enumerate(comps):
            key = keys.get(c.key_id)
            if key is None or key["purpose"] != "sig" or key["institution_id"] != recipient:
                return "not signed with the recipient's own key"
            if key["algorithm"] != (c.algorithm if legacy else profile.sig[i]):
                return "signed with the wrong algorithm"
            revoked = revoked_at.get(c.key_id)
            if not key["valid_from"] <= signed_at <= key["valid_until"] or (revoked and revoked <= signed_at):
                return "key was not valid when signing"
        pks = [(c.key_id, b64u_decode(keys[c.key_id]["public_key_b64u"])) for c in comps]
        ctx, message = ctx_receipt(profile.id, doc_id, recipient), canonical_json(dict(receipt))
        if legacy:
            c = comps[0]
            ok = verify_single(registry, c.algorithm, pks[0][1], c.signature_b64u, b"receipt/v2", ctx, message)
        else:
            ok, _ = verify_components(registry, profile, pks, comps, b"receipt/v2", ctx, message)
        return (LEGACY if legacy else VALID) if ok else "signature invalid"
    except Exception:
        return "malformed"
