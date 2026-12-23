"""backend/pqdx_core/evidence.py - long-term validity evidence records and seal chain validation (A2)."""
from datetime import datetime, timezone
from typing import Any

from .algorithms import AlgorithmRegistry
from .canonical import canonical_json, sha256
from .signing import ctx_evidence, ctx_seal, verify_single


def _parse_iso(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def snapshot_hash_hex(snapshot: dict[str, Any]) -> str:
    return sha256(canonical_json(snapshot)).hexdigest()


def evidence_hash_hex(record: dict[str, Any]) -> str:
    return sha256(canonical_json(record)).hexdigest()


def seal_hash_hex(seal_body: dict[str, Any]) -> str:
    return sha256(canonical_json(seal_body)).hexdigest()


def validate_chain(
    *,
    registry: AlgorithmRegistry,
    manifest_hash_hex: str,
    sent_at: str,
    evidence_wrapper: dict[str, Any],
    evidence_signature_b64u: str,
    admin_public_key: bytes,
    seals: list[dict[str, Any]],
    archive_public_keys: dict[str, tuple[bytes, str, str]],
    now_iso: str,
    renewal_window_days: int = 90,
) -> tuple[str, list[dict[str, str]]]:
    """Validate evidence record and SLH-DSA archival seal chain (EV-01..03, SL-k-01..04).

    `archive_public_keys`: key_id -> (public_key_bytes, valid_from, valid_until)
    Each item in `seals`: {"seq", "seal", "snapshot", "signature_b64u", "key_id", "algorithm"}
    Returns (status, checks) where status in {'valid','renewal_due','chain_broken','unsealed'}.
    """
    checks: list[dict[str, str]] = []
    record = evidence_wrapper["record"]
    ev_snap = evidence_wrapper["snapshot"]
    doc_id = record["doc_id"]

    # EV-01: evidence signature
    ev_ok = verify_single(
        registry,
        "ML-DSA-65",
        admin_public_key,
        evidence_signature_b64u,
        b"evidence/v2",
        ctx_evidence(doc_id),
        canonical_json(record),
    )
    checks.append(
        {
            "id": "EV-01",
            "status": "pass" if ev_ok else "fail",
            "detail": "Evidence signature valid." if ev_ok else "Evidence signature invalid.",
        }
    )

    # EV-02: manifest hash matches
    mh_ok = record.get("manifest_hash_hex") == manifest_hash_hex
    checks.append(
        {
            "id": "EV-02",
            "status": "pass" if mh_ok else "fail",
            "detail": "Manifest hash matches." if mh_ok else "Manifest hash mismatch.",
        }
    )

    # EV-03: snapshot digest matches and keys valid at sent_at
    snap_ok = snapshot_hash_hex(ev_snap) == record.get("key_status_digest_hex")
    if snap_ok:
        for k in ev_snap.get("keys", []):
            if not (k["valid_from"] <= sent_at <= k["valid_until"]):
                snap_ok = False
                break
            rev = k.get("revoked_effective_at")
            if rev is not None and rev <= sent_at:
                snap_ok = False
                break
    checks.append(
        {
            "id": "EV-03",
            "status": "pass" if snap_ok else "fail",
            "detail": (
                "Key status snapshot valid at sent_at."
                if snap_ok
                else "Key status snapshot invalid or revoked at sent_at."
            ),
        }
    )

    if not seals:
        status = "chain_broken" if any(c["status"] == "fail" for c in checks) else "unsealed"
        return status, checks

    ev_hash = evidence_hash_hex(record)
    prev_seal_hash: str | None = None
    prev_ts: str | None = None
    prev_valid_until: str | None = None

    for idx, item in enumerate(seals, start=1):
        body = item["seal"]
        snap = item["snapshot"]
        seq = body["seq"]
        key_id = item["key_id"]
        alg = item["algorithm"]
        sig_b64u = item["signature_b64u"]

        # SL-k-01: seal signature
        pk_entry = archive_public_keys.get(key_id)
        sig_ok = False
        if pk_entry is not None:
            sig_ok = verify_single(
                registry,
                alg,
                pk_entry[0],
                sig_b64u,
                b"seal/v2",
                ctx_seal(doc_id, seq),
                canonical_json(body),
            )
        checks.append(
            {
                "id": f"SL-{seq}-01",
                "status": "pass" if sig_ok else "fail",
                "detail": "Seal signature valid." if sig_ok else "Seal signature invalid.",
            }
        )

        # SL-k-02: archive key valid at seal timestamp
        key_ok = False
        if pk_entry is not None:
            _, vf, vu = pk_entry
            ts = body["timestamp"]
            key_ok = vf <= ts <= vu
            if key_ok:
                for sk in snap.get("keys", []):
                    if sk.get("key_id") == key_id:
                        rev = sk.get("revoked_effective_at")
                        if rev is not None and rev <= ts:
                            key_ok = False
                            break
        checks.append(
            {
                "id": f"SL-{seq}-02",
                "status": "pass" if key_ok else "fail",
                "detail": "Archive key valid at sealing." if key_ok else "Archive key invalid at sealing.",
            }
        )

        # SL-k-03: snapshot hash
        s_ok = snapshot_hash_hex(snap) == body.get("status_snapshot_hash_hex")
        checks.append(
            {
                "id": f"SL-{seq}-03",
                "status": "pass" if s_ok else "fail",
                "detail": "Seal snapshot hash matches." if s_ok else "Seal snapshot hash mismatch.",
            }
        )

        # SL-k-04: chain linkage and rule S1/S2
        if idx == 1:
            link_ok = (
                seq == 1
                and body.get("prev_seal_hash_hex") is None
                and body.get("evidence_record_hash_hex") == ev_hash
                and body["timestamp"] >= record["timestamp"]
            )
            if link_ok:
                for sk in snap.get("keys", []):
                    if not (sk["valid_from"] <= body["timestamp"] <= sk["valid_until"]):
                        link_ok = False
                        break
                    rev = sk.get("revoked_effective_at")
                    if rev is not None and rev <= body["timestamp"]:
                        link_ok = False
                        break
        else:
            link_ok = (
                body.get("prev_seal_hash_hex") == prev_seal_hash
                and prev_ts is not None
                and body["timestamp"] >= prev_ts
                and prev_valid_until is not None
                and body["timestamp"] <= prev_valid_until
            )
        checks.append(
            {
                "id": f"SL-{seq}-04",
                "status": "pass" if link_ok else "fail",
                "detail": "Seal chain link valid." if link_ok else "Seal chain link broken.",
            }
        )

        prev_seal_hash = seal_hash_hex(body)
        prev_ts = body["timestamp"]
        prev_valid_until = body["key_valid_until"]

    if any(c["status"] == "fail" for c in checks):
        return "chain_broken", checks

    last_vu = _parse_iso(seals[-1]["seal"]["key_valid_until"])
    now = _parse_iso(now_iso)
    days_left = (last_vu - now).days
    if days_left <= renewal_window_days:
        return "renewal_due", checks
    return "valid", checks
