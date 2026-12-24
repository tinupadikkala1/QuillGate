"""backend/app/services/audit_epoch_service.py - epoch-sealed Merkle audit log (feature A9)."""
import asyncio
import json
import time
from typing import Any

from pqdx_core.audit_epoch import (
    SEAL_LABEL,
    ZERO_HASH_HEX,
    build_seal_body,
    make_event_proof,
    seal_ctx,
    verify_epoch_entries,
    verify_seal_chain,
)
from pqdx_core.canonical import b64u_decode, canonical_json
from pqdx_core.signing import sign_single, verify_single

from ..config import Settings
from ..core.clock import utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database
from .audit_service import AuditService
from .key_service import PLATFORM_INST_ID
from .key_vault import KeyVault

DOC_PROOF_EVENTS = frozenset(
    {
        "document.sent",
        "document.delivered",
        "document.accepted",
        "document.rejected",
        "document.revoked",
        "receipt.signed",
    }
)


def _row_to_entry(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": int(row["seq"]),
        "id": row["id"],
        "ts": row["ts"],
        "actor_user_id": row["actor_user_id"],
        "actor_institution_id": row["actor_institution_id"],
        "event_type": row["event_type"],
        "entity_type": row["entity_type"],
        "entity_id": row["entity_id"],
        "payload": json.loads(row["payload_json"]),
        "prev_hash_hex": row["prev_hash_hex"],
        "entry_hash_hex": row["entry_hash_hex"],
    }


class AuditEpochService:
    """Seals contiguous ranges of audit_log into signed Merkle epochs (A9)."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        registry: Any,
        vault: KeyVault,
        audit: AuditService,
    ) -> None:
        self.db = db
        self.settings = settings
        self.registry = registry
        self.vault = vault
        self.audit = audit
        self.epoch_lock = asyncio.Lock()

    async def _get_admin_key(self) -> dict[str, Any]:
        row = await self.db.fetch_one(
            "SELECT id, algorithm, public_key_b64u FROM keys "
            "WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
            "ORDER BY created_at DESC LIMIT 1",
            (PLATFORM_INST_ID,),
        )
        if row is None:
            raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
        return row

    async def status(self) -> dict[str, Any]:
        last_epoch = await self.db.fetch_one(
            "SELECT epoch_no, last_seq, sealed_at FROM audit_epochs ORDER BY epoch_no DESC LIMIT 1"
        )
        last_audit = await self.db.fetch_one("SELECT MAX(seq) AS max_seq FROM audit_log")
        sealed_to = int(last_epoch["last_seq"]) if last_epoch else 0
        max_seq = int((last_audit or {}).get("max_seq") or 0)
        pending = max(0, max_seq - sealed_to)
        oldest_pending: str | None = None
        if pending > 0:
            row = await self.db.fetch_one(
                "SELECT ts FROM audit_log WHERE seq = ?", (sealed_to + 1,)
            )
            oldest_pending = str(row["ts"]) if row else None
        return {
            "sealed_epochs": int(last_epoch["epoch_no"]) if last_epoch else 0,
            "sealed_through_seq": sealed_to,
            "pending_entries": pending,
            "oldest_pending_at": oldest_pending,
            "last_sealed_at": str(last_epoch["sealed_at"]) if last_epoch else None,
            "last_chain_check_ok": True,
        }

    def _shape_epoch(self, row: dict[str, Any], admin_key: dict[str, Any]) -> dict[str, Any]:
        seal_body = json.loads(row["seal_json"])
        admin_pk = b64u_decode(admin_key["public_key_b64u"])
        sig_ok = verify_single(
            self.registry,
            admin_key["algorithm"],
            admin_pk,
            row["signature_b64u"],
            SEAL_LABEL,
            seal_ctx(int(row["epoch_no"])),
            canonical_json(seal_body),
        )
        return {
            "epoch_no": int(row["epoch_no"]),
            "first_seq": int(row["first_seq"]),
            "last_seq": int(row["last_seq"]),
            "leaf_count": int(row["leaf_count"]),
            "merkle_root_hex": row["merkle_root_hex"],
            "prev_epoch_root_hex": row["prev_epoch_root_hex"],
            "chain_head_hex": row["chain_head_hex"],
            "sealed_at": row["sealed_at"],
            "trigger": row["trigger"],
            "signing_key_id": row["signing_key_id"],
            "signature_b64u": row["signature_b64u"],
            "signature_valid": sig_ok,
        }

    async def list_epochs(self, limit: int = 25, offset: int = 0) -> dict[str, Any]:
        admin_key = await self._get_admin_key()
        total_row = await self.db.fetch_one("SELECT COUNT(*) AS c FROM audit_epochs")
        rows = await self.db.fetch_all(
            "SELECT * FROM audit_epochs ORDER BY epoch_no DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return {
            "items": [self._shape_epoch(r, admin_key) for r in rows],
            "total": int((total_row or {})["c"]),
            "limit": limit,
            "offset": offset,
        }

    async def seal(self, trigger: str = "manual") -> dict[str, Any]:
        """Seal pending audit entries into one or more signed Merkle epochs."""
        admin_key = await self._get_admin_key()
        admin_sk = self.vault.get_secret("platform", admin_key["id"])
        sealed_out: list[dict[str, Any]] = []

        async with self.epoch_lock:
            while True:
                async with self.audit.lock:
                    last_audit = await self.db.fetch_one("SELECT MAX(seq) AS max_seq FROM audit_log")
                    last_epoch = await self.db.fetch_one(
                        "SELECT epoch_no, last_seq, merkle_root_hex, chain_head_hex "
                        "FROM audit_epochs ORDER BY epoch_no DESC LIMIT 1"
                    )
                max_seq = int((last_audit or {}).get("max_seq") or 0)
                sealed_to = int(last_epoch["last_seq"]) if last_epoch else 0
                if max_seq <= sealed_to:
                    if not sealed_out:
                        raise ApiError("NOTHING_TO_SEAL", "No unsealed audit entries are pending.")
                    break

                first_seq = sealed_to + 1
                last_seq = min(max_seq, first_seq + self.settings.audit_epoch_max_events - 1)
                rows = await self.db.fetch_all(
                    "SELECT * FROM audit_log WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
                    (first_seq, last_seq),
                )
                entries = [_row_to_entry(r) for r in rows]
                epoch_no = (int(last_epoch["epoch_no"]) if last_epoch else 0) + 1
                prev_root = str(last_epoch["merkle_root_hex"]) if last_epoch else ZERO_HASH_HEX
                prev_head = str(last_epoch["chain_head_hex"]) if last_epoch else None
                now = utc_now_iso()

                body = build_seal_body(
                    epoch_no=epoch_no,
                    first_seq=first_seq,
                    entry_hashes_hex=[e["entry_hash_hex"] for e in entries],
                    prev_epoch_root_hex=prev_root,
                    sealed_at=now,
                )
                # Integrity gate: refuse to seal tampered rows
                ok, reason = verify_epoch_entries(body, entries, prev_head)
                if not ok:
                    await self.db.execute(
                        "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
                        "VALUES (?, NULL, 'critical', 'AUDIT_CHAIN_BROKEN', ?, ?, ?)",
                        (
                            new_id(),
                            f"Refused to seal epoch #{epoch_no}: {reason}.",
                            json.dumps({"reason": reason, "epoch_no": epoch_no}),
                            now,
                        ),
                    )
                    raise ApiError(
                        "AUDIT_CHAIN_INVALID",
                        "Cannot seal audit epoch because stored audit rows failed verification.",
                        {"reason": reason, "first_bad_seq": first_seq},
                    )

                sig = sign_single(
                    self.registry,
                    admin_key["algorithm"],
                    admin_sk,
                    SEAL_LABEL,
                    seal_ctx(epoch_no),
                    canonical_json(body),
                )
                seal_json = canonical_json(body).decode("utf-8")
                await self.db.execute(
                    "INSERT INTO audit_epochs (epoch_no, first_seq, last_seq, leaf_count, merkle_root_hex, "
                    "prev_epoch_root_hex, chain_head_hex, seal_json, signature_b64u, signing_key_id, trigger, sealed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        epoch_no,
                        first_seq,
                        last_seq,
                        body["leaf_count"],
                        body["merkle_root_hex"],
                        prev_root,
                        body["chain_head_hex"],
                        seal_json,
                        sig,
                        admin_key["id"],
                        trigger,
                        now,
                    ),
                )
                saved = await self.db.fetch_one(
                    "SELECT * FROM audit_epochs WHERE epoch_no = ?", (epoch_no,)
                )
                assert saved is not None
                sealed_out.append(self._shape_epoch(saved, admin_key))

                # Append announcement event (lands in the NEXT epoch)
                await self.audit.append(
                    "audit.epoch_sealed",
                    entity_type="audit_epoch",
                    entity_id=str(epoch_no),
                    payload={
                        "epoch_no": epoch_no,
                        "first_seq": first_seq,
                        "last_seq": last_seq,
                        "trigger": trigger,
                    },
                )
                # Only loop on catch-up when there were more entries BEFORE the announcement
                if max_seq <= last_seq or trigger == "worker":
                    break

        st = await self.status()
        return {"sealed": sealed_out, "pending_entries": st["pending_entries"]}

    async def get_proof_for_seq(self, seq: int) -> dict[str, Any]:
        epoch = await self.db.fetch_one(
            "SELECT * FROM audit_epochs WHERE first_seq <= ? AND last_seq >= ? LIMIT 1",
            (seq, seq),
        )
        if epoch is None:
            exists = await self.db.fetch_one("SELECT seq FROM audit_log WHERE seq = ?", (seq,))
            if exists is None:
                raise ApiError("NOT_FOUND", "Audit entry not found.")
            raise ApiError("EVENT_NOT_SEALED", "This audit entry is not yet inside a sealed epoch.")

        rows = await self.db.fetch_all(
            "SELECT * FROM audit_log WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
            (int(epoch["first_seq"]), int(epoch["last_seq"])),
        )
        entries = [_row_to_entry(r) for r in rows]
        seal_body = json.loads(epoch["seal_json"])
        target = next((e for e in entries if e["seq"] == seq), None)
        if target is None:
            raise ApiError("AUDIT_CHAIN_INVALID", "Sealed audit row is missing from database.")
        proof = make_event_proof(seal_body, [e["entry_hash_hex"] for e in entries], seq)
        return {
            "event": target,
            "seal": seal_body,
            "seal_signature_b64u": epoch["signature_b64u"],
            "seal_signing_key_id": epoch["signing_key_id"],
            "proof": proof,
        }

    async def verify_all_epochs(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        admin_key = await self._get_admin_key()
        admin_pk = b64u_decode(admin_key["public_key_b64u"])
        epochs = await self.db.fetch_all("SELECT * FROM audit_epochs ORDER BY epoch_no ASC")
        if not epochs:
            return {
                "ok": True,
                "epochs_checked": 0,
                "entries_checked": 0,
                "first_bad_epoch": None,
                "reason": None,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        seal_bodies = [json.loads(ep["seal_json"]) for ep in epochs]
        chain_ok, chain_reason = verify_seal_chain(seal_bodies)
        if not chain_ok:
            return {
                "ok": False,
                "epochs_checked": len(epochs),
                "entries_checked": 0,
                "first_bad_epoch": int(epochs[0]["epoch_no"]),
                "reason": chain_reason,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
            }

        prev_head: str | None = None
        total_entries = 0
        for ep, body in zip(epochs, seal_bodies):
            ep_no = int(ep["epoch_no"])
            sig_ok = verify_single(
                self.registry,
                admin_key["algorithm"],
                admin_pk,
                ep["signature_b64u"],
                SEAL_LABEL,
                seal_ctx(ep_no),
                canonical_json(body),
            )
            if not sig_ok:
                return {
                    "ok": False,
                    "epochs_checked": ep_no,
                    "entries_checked": total_entries,
                    "first_bad_epoch": ep_no,
                    "reason": "signature_invalid",
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
            rows = await self.db.fetch_all(
                "SELECT * FROM audit_log WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
                (int(ep["first_seq"]), int(ep["last_seq"])),
            )
            entries = [_row_to_entry(r) for r in rows]
            ok, reason = verify_epoch_entries(body, entries, prev_head)
            if not ok:
                return {
                    "ok": False,
                    "epochs_checked": ep_no,
                    "entries_checked": total_entries,
                    "first_bad_epoch": ep_no,
                    "reason": reason,
                    "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                }
            total_entries += len(entries)
            prev_head = body["chain_head_hex"]

        return {
            "ok": True,
            "epochs_checked": len(epochs),
            "entries_checked": total_entries,
            "first_bad_epoch": None,
            "reason": None,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
