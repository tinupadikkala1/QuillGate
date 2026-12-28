"""backend/app/routers/security_tests.py - C12 security & tamper self-test runner."""
import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, canonical_json, hex_decode
from pqdx_core.envelope_core import decrypt_chunks, derive_kek, encrypt_chunks
from pqdx_core.fuzz_core import flip_bit
from pqdx_core.signing import sign_single, verify_single
from pqdx_core.tlog import build_sth_body
from pqdx_core.merkle import leaf_hash, root_from_leaf_hashes

from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from ..deps import get_db, get_registry, require

router = APIRouter(prefix="/api/v1/security", tags=["security"])


def _run_case(test_id: str, feature: str, name: str, expected: str, fn: Any) -> dict[str, Any]:
    try:
        actual = fn()
        verdict = "PASS" if actual == expected else "FAIL"
    except Exception as exc:
        actual = f"error:{type(exc).__name__}"
        verdict = "FAIL"
    return {
        "test_id": test_id,
        "feature": feature,
        "name": name,
        "expected": expected,
        "actual": actual,
        "verdict": verdict,
    }


def _execute_suite(reg: AlgorithmRegistry) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    # ST-01: AD-28 rejects padded base64url
    def st01() -> str:
        try:
            b64u_decode("YQ==")
            return "accepted"
        except ValueError:
            return "rejected"

    results.append(_run_case("ST-01", "AD-28", "Reject padded base64url encoding", "rejected", st01))

    # ST-02: AD-28 rejects uppercase hex
    def st02() -> str:
        try:
            hex_decode("AA" * 32, 32)
            return "accepted"
        except ValueError:
            return "rejected"

    results.append(_run_case("ST-02", "AD-28", "Reject uppercase hex digest", "rejected", st02))

    # ST-03: Canonical JSON rejects floats
    def st03() -> str:
        try:
            canonical_json({"score": 1.25})
            return "accepted"
        except ValueError:
            return "rejected"

    results.append(_run_case("ST-03", "AD-28", "Reject float in canonical JSON", "rejected", st03))

    # ST-04: AEAD chunk bit-flip detection (FZ-01)
    kem = reg.get_kem("X25519")
    pk_k, sk_k = kem.keygen()
    ct_k, ss1 = kem.encaps(pk_k)
    ss2 = kem.decaps(sk_k, ct_k)
    dek = derive_kek([ss1], "CLASSICAL", "sec-doc", "inst-a", "inst-b", "k-1", [ct_k], [pk_k])
    dek_r = derive_kek([ss2], "CLASSICAL", "sec-doc", "inst-a", "inst-b", "k-1", [ct_k], [pk_k])
    nonce_prefix = b"\x01\x02\x03\x04"
    mhash = b"\x11" * 32
    payload_bytes = b"".join(encrypt_chunks(dek, nonce_prefix, "sec-doc", mhash, [b"chunk-zero", b"chunk-one"]))

    def st04() -> str:
        bad = flip_bit(payload_bytes, 6, 0)
        try:
            list(decrypt_chunks(dek_r, nonce_prefix, "sec-doc", mhash, bad, 2))
            return "accepted"
        except Exception:
            return "rejected"

    results.append(_run_case("ST-04", "FZ-01", "Reject flipped bit in AEAD chunk ciphertext", "rejected", st04))

    # ST-05: AEAD chunk reorder detection (FZ-04)
    def st05() -> str:
        # Rebuild swapped records
        import struct
        (n0,) = struct.unpack(">I", payload_bytes[:4])
        r0 = payload_bytes[: 4 + n0]
        r1 = payload_bytes[4 + n0 :]
        try:
            list(decrypt_chunks(dek_r, nonce_prefix, "sec-doc", mhash, r1 + r0, 2))
            return "accepted"
        except Exception:
            return "rejected"

    results.append(_run_case("ST-05", "FZ-04", "Reject reordered chunks", "rejected", st05))

    # ST-06: AEAD truncation detection (FZ-05)
    def st06() -> str:
        import struct
        (n0,) = struct.unpack(">I", payload_bytes[:4])
        r0 = payload_bytes[: 4 + n0]
        try:
            list(decrypt_chunks(dek_r, nonce_prefix, "sec-doc", mhash, r0, 2))
            return "accepted"
        except Exception:
            return "rejected"

    results.append(_run_case("ST-06", "FZ-05", "Reject truncated chunk stream", "rejected", st06))

    # ST-07: Signature context domain separation
    sig_ad = reg.get_sig("ECDSA-P256")
    spk, ssk = sig_ad.keygen()
    sig_b64 = sign_single(reg, "ECDSA-P256", ssk, b"manifest/v2", b"ctx-a", b"payload")

    def st07() -> str:
        ok = verify_single(reg, "ECDSA-P256", spk, sig_b64, b"manifest/v2", b"ctx-b", b"payload")
        return "accepted" if ok else "rejected"

    results.append(_run_case("ST-07", "FZ-08", "Reject signature under wrong context label", "rejected", st07))

    # ST-08: Tampered manifest bytes rejected (FZ-07)
    def st08() -> str:
        ok = verify_single(reg, "ECDSA-P256", spk, sig_b64, b"manifest/v2", b"ctx-a", b"payload!")
        return "accepted" if ok else "rejected"

    results.append(_run_case("ST-08", "FZ-07", "Reject tampered signed message bytes", "rejected", st08))

    # ST-09: Cross-key substitution rejected (FZ-11)
    other_pk, _ = sig_ad.keygen()

    def st09() -> str:
        ok = verify_single(reg, "ECDSA-P256", other_pk, sig_b64, b"manifest/v2", b"ctx-a", b"payload")
        return "accepted" if ok else "rejected"

    results.append(_run_case("ST-09", "FZ-11", "Reject signature verified with wrong key", "rejected", st09))

    # ST-10: RFC 6962 Merkle leaf tampering alters root
    def st10() -> str:
        lh1 = [leaf_hash(b"a"), leaf_hash(b"b")]
        lh2 = [leaf_hash(b"a"), leaf_hash(b"c")]
        return "rejected" if root_from_leaf_hashes(lh1) != root_from_leaf_hashes(lh2) else "accepted"

    results.append(_run_case("ST-10", "A7", "Merkle root changes when any leaf is tampered", "rejected", st10))

    # ST-11: STH rejects invalid root hex length
    def st11() -> str:
        try:
            build_sth_body(1, "aa" * 16, utc_now_iso())
            return "accepted"
        except ValueError:
            return "rejected"

    results.append(_run_case("ST-11", "A7", "Reject malformed STH root hash length", "rejected", st11))

    # ST-12: Valid AEAD round-trip succeeds
    def st12() -> str:
        pts = list(decrypt_chunks(dek_r, nonce_prefix, "sec-doc", mhash, payload_bytes, 2))
        return "accepted" if b"".join(pts) == b"chunk-zerochunk-one" else "rejected"

    results.append(_run_case("ST-12", "E4", "Valid encrypted chunk round-trip decrypts cleanly", "accepted", st12))

    return results


@router.get("/runs")
async def list_security_runs(
    limit: int = Query(default=20, ge=1, le=100),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    rows = await db.fetch_all(
        "SELECT id, started_at, finished_at, total, passed, failed, report_json "
        "FROM security_test_runs ORDER BY started_at DESC LIMIT ?",
        (limit,),
    )
    items = [
        {
            "id": r["id"],
            "started_at": r["started_at"],
            "finished_at": r["finished_at"],
            "total": int(r["total"]),
            "passed": int(r["passed"]),
            "failed": int(r["failed"]),
            "report": json.loads(r["report_json"]) if r["report_json"] else [],
        }
        for r in rows
    ]
    return {"items": items, "total": len(items)}


@router.post("/run", status_code=201)
async def run_security_tests(
    user: dict[str, Any] = Depends(require("audit.view_all")),
    db: Database = Depends(get_db),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    run_id = new_id()
    started_at = utc_now_iso()
    report = _execute_suite(reg)
    total = len(report)
    passed = sum(1 for r in report if r["verdict"] == "PASS")
    failed = total - passed
    finished_at = utc_now_iso()
    await db.execute(
        "INSERT INTO security_test_runs (id, started_at, finished_at, started_by_user_id, total, passed, failed, report_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, started_at, finished_at, user["id"], total, passed, failed, json.dumps(report)),
    )
    if failed > 0:
        raise ApiError("INTERNAL_ERROR", f"{failed} security self-test(s) failed.")
    return {
        "id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "total": total,
        "passed": passed,
        "failed": failed,
        "report": report,
    }
