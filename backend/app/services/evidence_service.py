"""Signed directory and status material shared by every offline-verifiable export (A6, E3)."""
import json
from datetime import timedelta
from typing import Any, Iterable

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import canonical_json
from pqdx_core.receipts import LEGACY, VALID, check_receipt
from pqdx_core.signing import ctx_status_list, sign_single

from ..core.clock import utc_now
from ..core.errors import ApiError
from ..db.base import Database
from .key_service import PLATFORM_INST_ID, build_directory_entry
from .key_vault import KeyVault


async def get_admin_key_row(db: Database) -> dict[str, Any]:
    row = await db.fetch_one(
        "SELECT id, algorithm, public_key_b64u, fingerprint_hex, purpose "
        "FROM keys WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (PLATFORM_INST_ID,),
    )
    if row is None:
        raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
    return row


def anchor_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "key_id": row["id"],
        "purpose": row["purpose"],
        "algorithm": row["algorithm"],
        "public_key_b64u": row["public_key_b64u"],
        "fingerprint_hex": row["fingerprint_hex"],
    }


async def receipt_is_valid(db: Database, reg: AlgorithmRegistry, manifest: dict[str, Any], row: dict[str, Any]) -> bool:
    """Re-check a stored receipt against the document it belongs to."""
    receipt, signatures = json.loads(row["receipt_json"]), json.loads(row["signatures_json"])
    keys: dict[str, dict[str, Any]] = {}
    revoked_at: dict[str, str | None] = {}
    for s in signatures:
        key = await db.fetch_one("SELECT * FROM keys WHERE id = ?", (s["key_id"],))
        if key is not None:
            keys[key["id"]] = key
        rev = await db.fetch_one(
            "SELECT effective_at FROM revocations WHERE entity_type = 'key' AND entity_id = ?", (s["key_id"],)
        )
        revoked_at[s["key_id"]] = rev["effective_at"] if rev else None
    return (
        receipt.get("recipient_institution_id") == row["recipient_institution_id"]
        and receipt.get("verdict") == row["verdict"]
        and check_receipt(reg, manifest, receipt, signatures, keys, revoked_at) in (VALID, LEGACY)
    )


async def build_key_evidence(
    db: Database,
    reg: AlgorithmRegistry,
    vault: KeyVault,
    admin_row: dict[str, Any],
    key_ids: Iterable[str],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return (directory-signed key entries, signed status list) covering `key_ids`."""
    entries: list[dict[str, Any]] = []
    status_keys: list[dict[str, Any]] = []
    for kid in dict.fromkeys(key_ids):
        krow = await db.fetch_one("SELECT * FROM keys WHERE id = ?", (kid,))
        if krow is None:
            continue
        entries.append(
            {
                "entry": build_directory_entry(krow),
                "directory_signature_b64u": krow["directory_signature_b64u"],
            }
        )
        rev_row = await db.fetch_one(
            "SELECT effective_at FROM revocations WHERE entity_type = 'key' AND entity_id = ?",
            (kid,),
        )
        status_keys.append(
            {
                "key_id": krow["id"],
                "status": krow["status"],
                "revoked_effective_at": rev_row["effective_at"] if rev_row else None,
            }
        )

    now_dt = utc_now()
    revoked_rows = await db.fetch_all("SELECT id FROM documents WHERE revoked_at IS NOT NULL")
    body = {
        "issued_at": now_dt.isoformat().replace("+00:00", "Z"),
        "valid_until": (now_dt + timedelta(days=7)).isoformat().replace("+00:00", "Z"),
        "keys": status_keys,
        "revoked_documents": [r["id"] for r in revoked_rows],
    }
    signature = sign_single(
        reg,
        admin_row["algorithm"],
        vault.get_secret("platform", admin_row["id"]),
        b"status-list/v2",
        ctx_status_list(),
        canonical_json(body),
    )
    return entries, {"list": body, "signature_b64u": signature}
