"""backend/app/services/cloud_service.py - outage reports and the full directory integrity check (E5)."""
import json
import logging
from typing import Any

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, canonical_json
from pqdx_core.merkle import root_from_leaf_hashes
from pqdx_core.signing import compute_fingerprint_hex, ctx_key_entry, ctx_sth, verify_single
from pqdx_core.tlog import build_sth_body, tlog_leaf_hash

from ..cloud.client import CloudClient
from ..core.clock import utc_now_iso
from ..core.ids import new_id
from ..db.base import Database
from .audit_service import AuditService
from .key_service import build_directory_entry

log = logging.getLogger("quillgate.cloud")


async def report_outage(cloud: CloudClient, db: Database, audit: AuditService) -> None:
    """Record an outage. If the database itself is still down, the next request tries again."""
    try:
        await db.execute(
            "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
            "VALUES (?, NULL, 'critical', 'CLOUD_UNAVAILABLE', ?, '{}', ?)",
            (new_id(), "The cloud service could not be reached.", utc_now_iso()),
        )
        await audit.append("cloud.unavailable", entity_type="cloud")
    except Exception:
        log.warning("cloud outage not recorded yet")
        cloud.outage_pending = True


def _check(cid: str, name: str, problem: str | None, ok_detail: str) -> dict[str, str]:
    return {"id": cid, "name": name, "status": "fail" if problem else "pass", "detail": problem or ok_detail}


async def check_directory(db: Database, reg: AlgorithmRegistry) -> dict[str, str]:
    """Re-verify the administrator's signature over every directory entry."""
    rows = await db.fetch_all("SELECT * FROM keys")
    by_id = {r["id"]: r for r in rows}
    bad: list[str] = []
    for r in rows:
        signer = by_id.get(r["directory_signing_key_id"])
        try:
            ok = (
                signer is not None
                and signer["purpose"] == "admin_sig"
                and compute_fingerprint_hex(r["algorithm"], b64u_decode(r["public_key_b64u"])) == r["fingerprint_hex"]
                and verify_single(
                    reg,
                    signer["algorithm"],
                    b64u_decode(signer["public_key_b64u"]),
                    r["directory_signature_b64u"],
                    b"key-entry/v2",
                    ctx_key_entry(r["id"]),
                    canonical_json(build_directory_entry(r)),
                )
            )
        except ValueError:
            ok = False
        if not ok:
            bad.append(str(r["id"])[:8])
    problem = f"{len(bad)} of {len(rows)} entries failed: {', '.join(bad[:5])}" if bad else None
    if not rows:
        problem = "The key directory is empty."
    return _check("CL-01", "directory_signatures", problem, f"All {len(rows)} directory signatures are valid.")


async def check_transparency(db: Database, reg: AlgorithmRegistry) -> dict[str, str]:
    """Rebuild the log's root from its events and compare it with the latest signed head."""
    rows = await db.fetch_all("SELECT seq, event_json, leaf_hash_hex FROM tlog_entries ORDER BY seq ASC")
    head = await db.fetch_one("SELECT * FROM tlog_sth ORDER BY tree_size DESC LIMIT 1")

    async def problem() -> str | None:
        if head is None:
            return "There is no signed tree head."
        for i, r in enumerate(rows):
            if r["seq"] != i or tlog_leaf_hash(json.loads(r["event_json"])).hex() != r["leaf_hash_hex"]:
                return f"Log entry {i} was changed or is missing."
        if int(head["tree_size"]) != len(rows):
            return f"The signed head covers {head['tree_size']} entries but the log has {len(rows)}."
        if root_from_leaf_hashes([bytes.fromhex(r["leaf_hash_hex"]) for r in rows]).hex() != head["root_hash_hex"]:
            return "The recomputed root differs from the signed head."
        key = await db.fetch_one(
            "SELECT algorithm, public_key_b64u FROM keys WHERE id = ? AND purpose = 'tlog_sig'",
            (head["signing_key_id"],),
        )
        body = build_sth_body(int(head["tree_size"]), head["root_hash_hex"], head["timestamp"])
        if key is None or not verify_single(
            reg,
            key["algorithm"],
            b64u_decode(key["public_key_b64u"]),
            head["signature_b64u"],
            b"sth/v2",
            ctx_sth(),
            canonical_json(body),
        ):
            return "The signature on the tree head is invalid."
        return None

    return _check("CL-02", "transparency_root", await problem(), f"{len(rows)} log entries match the signed head.")


async def check_integrity(db: Database, reg: AlgorithmRegistry, audit: AuditService) -> dict[str, Any]:
    chain = await audit.verify_chain()
    bad = None if chain["ok"] else f"Entry {chain['first_bad_seq']}: {chain['reason']}"
    return {
        "directory_signatures": await check_directory(db, reg),
        "transparency_root": await check_transparency(db, reg),
        "audit_chain": _check("CL-03", "audit_chain", bad, f"All {chain['checked']} audit entries are linked."),
    }
