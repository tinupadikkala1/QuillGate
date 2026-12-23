"""backend/app/services/audit_service.py - hash-chained tamper-evident audit log (5.0.14)."""
import asyncio
import json
from typing import Any

from pqdx_core.audit_epoch import ZERO_HASH_HEX, entry_hash_hex

from ..core.clock import utc_now_iso
from ..core.ids import new_id
from ..db.base import Database


class AuditService:
    """Serialized append and integrity verification for the C9 hash-chained audit log."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.lock = asyncio.Lock()

    async def append(
        self,
        event_type: str,
        *,
        actor_user_id: str | None = None,
        actor_institution_id: str | None = None,
        entity_type: str | None = None,
        entity_id: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a single audit entry under the lock with unique-seq retry."""
        payload_obj = payload or {}
        payload_json = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"))
        async with self.lock:
            for _attempt in range(5):
                last = await self.db.fetch_one(
                    "SELECT seq, entry_hash_hex FROM audit_log ORDER BY seq DESC LIMIT 1"
                )
                seq = 1 if last is None else int(last["seq"]) + 1
                prev_hash = ZERO_HASH_HEX if last is None else str(last["entry_hash_hex"])
                entry_id = new_id()
                ts = utc_now_iso()
                entry = {
                    "seq": seq,
                    "id": entry_id,
                    "ts": ts,
                    "actor_user_id": actor_user_id,
                    "actor_institution_id": actor_institution_id,
                    "event_type": event_type,
                    "entity_type": entity_type,
                    "entity_id": entity_id,
                    "payload": payload_obj,
                    "prev_hash_hex": prev_hash,
                }
                eh = entry_hash_hex(entry)
                try:
                    await self.db.execute(
                        "INSERT INTO audit_log (seq, id, ts, actor_user_id, actor_institution_id, "
                        "event_type, entity_type, entity_id, payload_json, prev_hash_hex, entry_hash_hex) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            seq,
                            entry_id,
                            ts,
                            actor_user_id,
                            actor_institution_id,
                            event_type,
                            entity_type,
                            entity_id,
                            payload_json,
                            prev_hash,
                            eh,
                        ),
                    )
                    entry["entry_hash_hex"] = eh
                    return entry
                except Exception as exc:
                    if "UNIQUE" in str(exc).upper():
                        continue
                    raise
            raise RuntimeError("failed to append audit entry after 5 retries")

    async def verify_chain(
        self, from_seq: int = 1, to_seq: int | None = None
    ) -> dict[str, Any]:
        """Verify hash integrity and links across [from_seq, to_seq]."""
        if to_seq is None:
            rows = await self.db.fetch_all(
                "SELECT seq, id, ts, actor_user_id, actor_institution_id, event_type, "
                "entity_type, entity_id, payload_json, prev_hash_hex, entry_hash_hex "
                "FROM audit_log WHERE seq >= ? ORDER BY seq ASC",
                (from_seq,),
            )
        else:
            rows = await self.db.fetch_all(
                "SELECT seq, id, ts, actor_user_id, actor_institution_id, event_type, "
                "entity_type, entity_id, payload_json, prev_hash_hex, entry_hash_hex "
                "FROM audit_log WHERE seq >= ? AND seq <= ? ORDER BY seq ASC",
                (from_seq, to_seq),
            )

        if not rows:
            return {"ok": True, "checked": 0, "first_bad_seq": None, "reason": None}

        if from_seq == 1:
            expected_prev = ZERO_HASH_HEX
        else:
            prev_row = await self.db.fetch_one(
                "SELECT entry_hash_hex FROM audit_log WHERE seq = ?", (from_seq - 1,)
            )
            expected_prev = ZERO_HASH_HEX if prev_row is None else str(prev_row["entry_hash_hex"])

        expected_seq = int(rows[0]["seq"])
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return {
                    "ok": False,
                    "checked": expected_seq - int(rows[0]["seq"]),
                    "first_bad_seq": expected_seq,
                    "reason": "seq_gap",
                }
            if row["prev_hash_hex"] != expected_prev:
                return {
                    "ok": False,
                    "checked": seq - int(rows[0]["seq"]) + 1,
                    "first_bad_seq": seq,
                    "reason": "prev_hash_mismatch",
                }
            entry = {
                "seq": seq,
                "id": row["id"],
                "ts": row["ts"],
                "actor_user_id": row["actor_user_id"],
                "actor_institution_id": row["actor_institution_id"],
                "event_type": row["event_type"],
                "entity_type": row["entity_type"],
                "entity_id": row["entity_id"],
                "payload": json.loads(row["payload_json"]),
                "prev_hash_hex": row["prev_hash_hex"],
            }
            if entry_hash_hex(entry) != row["entry_hash_hex"]:
                return {
                    "ok": False,
                    "checked": seq - int(rows[0]["seq"]) + 1,
                    "first_bad_seq": seq,
                    "reason": "entry_hash_mismatch",
                }
            expected_prev = str(row["entry_hash_hex"])
            expected_seq += 1

        return {"ok": True, "checked": len(rows), "first_bad_seq": None, "reason": None}
