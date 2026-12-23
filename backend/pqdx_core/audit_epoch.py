"""backend/pqdx_core/audit_epoch.py - epoch seals over the audit log (feature A9).
Pure functions: no database, no clock, no keys. The signature over a seal is produced elsewhere with
sign_components(..., label=SEAL_LABEL, ctx=seal_ctx(epoch_no), message=canonical_json(seal_body))."""
import hashlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .canonical import canonical_json, hex_decode, u32, u64
from .merkle import audit_path, leaf_hash, root_from_leaf_hashes, verify_inclusion

ZERO_HASH_HEX = "0" * 64
SEAL_VERSION = 2
SEAL_LABEL = b"audit-epoch/v2"
LEAF_DOMAIN = b"audit-leaf/v2\x00"
# The exact fields hashed by the C9 hash chain (section 5.0.14), in the object that is canonicalised.
ENTRY_FIELDS = ("seq", "id", "ts", "actor_user_id", "actor_institution_id", "event_type",
                "entity_type", "entity_id", "payload", "prev_hash_hex")
SEAL_FIELDS = ("v", "epoch_no", "first_seq", "last_seq", "leaf_count", "merkle_root_hex",
               "prev_epoch_root_hex", "chain_head_hex", "sealed_at")


def seal_ctx(epoch_no: int) -> bytes:
    """`ctx` bytes for the signature of a seal (label table, section 5.0.4)."""
    return u32(epoch_no)


def entry_hash_hex(entry: Dict[str, Any]) -> str:
    """Recomputes the chain hash of one audit entry. `entry["payload"]` is the PARSED payload object."""
    return hashlib.sha256(canonical_json({k: entry[k] for k in ENTRY_FIELDS})).hexdigest()


def leaf_entry(seq: int, entry_hash: str) -> bytes:
    """Bytes that become one Merkle leaf: domain tag || u64(seq) || 32-byte entry hash."""
    return LEAF_DOMAIN + u64(seq) + hex_decode(entry_hash, 32)


def leaf_hashes(first_seq: int, entry_hashes_hex: Sequence[str]) -> List[bytes]:
    return [leaf_hash(leaf_entry(first_seq + i, h)) for i, h in enumerate(entry_hashes_hex)]


def build_seal_body(*, epoch_no: int, first_seq: int, entry_hashes_hex: Sequence[str],
                    prev_epoch_root_hex: str, sealed_at: str) -> Dict[str, Any]:
    """The object that is signed. `entry_hashes_hex` are the chain hashes of entries first_seq..last_seq, in order."""
    if epoch_no < 1 or first_seq < 1:
        raise ValueError("epoch_no and first_seq start at 1")
    if not entry_hashes_hex:
        raise ValueError("an epoch needs at least one entry")
    hex_decode(prev_epoch_root_hex, 32)
    root = root_from_leaf_hashes(leaf_hashes(first_seq, entry_hashes_hex))
    return {
        "v": SEAL_VERSION, "epoch_no": epoch_no, "first_seq": first_seq,
        "last_seq": first_seq + len(entry_hashes_hex) - 1, "leaf_count": len(entry_hashes_hex),
        "merkle_root_hex": root.hex(), "prev_epoch_root_hex": prev_epoch_root_hex,
        "chain_head_hex": entry_hashes_hex[-1], "sealed_at": sealed_at,
    }


def _seal_shape_ok(seal: Any) -> bool:
    if not isinstance(seal, dict) or set(seal.keys()) != set(SEAL_FIELDS) or seal["v"] != SEAL_VERSION:
        return False
    ints = ("epoch_no", "first_seq", "last_seq", "leaf_count")
    if any(not isinstance(seal[k], int) or isinstance(seal[k], bool) or seal[k] < 1 for k in ints):
        return False
    if seal["last_seq"] - seal["first_seq"] + 1 != seal["leaf_count"]:
        return False
    try:
        for k in ("merkle_root_hex", "prev_epoch_root_hex", "chain_head_hex"):
            hex_decode(seal[k], 32)
    except ValueError:
        return False
    return isinstance(seal["sealed_at"], str)


def make_event_proof(seal: Dict[str, Any], entry_hashes_hex: Sequence[str], seq: int) -> Dict[str, Any]:
    """Inclusion proof of audit entry `seq` inside the sealed epoch. Raises ValueError if the data do not match the seal."""
    if not _seal_shape_ok(seal):
        raise ValueError("malformed seal")
    if not seal["first_seq"] <= seq <= seal["last_seq"]:
        raise ValueError("seq is not inside this epoch")
    lh = leaf_hashes(seal["first_seq"], entry_hashes_hex)
    if len(lh) != seal["leaf_count"] or root_from_leaf_hashes(lh).hex() != seal["merkle_root_hex"]:
        raise ValueError("epoch entries do not match the seal")
    index = seq - seal["first_seq"]
    return {"leaf_index": index, "leaf_count": len(lh), "path_hex": [h.hex() for h in audit_path(index, lh)]}


def verify_event_proof(event: Dict[str, Any], seal: Dict[str, Any], proof: Dict[str, Any]) -> Tuple[bool, str]:
    """Checks that `event` (an audit entry incl. `entry_hash_hex`, payload parsed) is inside the epoch described by `seal`.
    The seal SIGNATURE is verified by the caller. Returns (ok, reason); reason is one of
    ok, seal_malformed, entry_hash_mismatch, seq_out_of_range, leaf_index_mismatch, leaf_count_mismatch, path_invalid, inclusion_failed."""
    if not _seal_shape_ok(seal):
        return False, "seal_malformed"
    try:
        if entry_hash_hex(event) != event["entry_hash_hex"]:
            return False, "entry_hash_mismatch"
        hex_decode(event["entry_hash_hex"], 32)
    except (KeyError, ValueError, TypeError):
        return False, "entry_hash_mismatch"
    seq = event["seq"]
    if not isinstance(seq, int) or not seal["first_seq"] <= seq <= seal["last_seq"]:
        return False, "seq_out_of_range"
    try:
        index, count, path_hex = proof["leaf_index"], proof["leaf_count"], proof["path_hex"]
        if index != seq - seal["first_seq"]:
            return False, "leaf_index_mismatch"
        if count != seal["leaf_count"]:
            return False, "leaf_count_mismatch"
        path = [hex_decode(p, 32) for p in path_hex]
    except (KeyError, TypeError, ValueError):
        return False, "path_invalid"
    leaf = leaf_hash(leaf_entry(seq, event["entry_hash_hex"]))
    if not verify_inclusion(leaf, index, count, path, hex_decode(seal["merkle_root_hex"], 32)):
        return False, "inclusion_failed"
    return True, "ok"


def verify_seal_chain(seals: Sequence[Dict[str, Any]]) -> Tuple[bool, str]:
    """Seals in ascending epoch order. Reasons: ok, empty, seal_malformed, genesis_invalid, epoch_gap, seq_gap, root_link_broken."""
    if not seals:
        return False, "empty"
    for s in seals:
        if not _seal_shape_ok(s):
            return False, "seal_malformed"
    first = seals[0]
    if first["epoch_no"] == 1 and (first["first_seq"] != 1 or first["prev_epoch_root_hex"] != ZERO_HASH_HEX):
        return False, "genesis_invalid"
    for prev, cur in zip(seals, seals[1:]):
        if cur["epoch_no"] != prev["epoch_no"] + 1:
            return False, "epoch_gap"
        if cur["first_seq"] != prev["last_seq"] + 1:
            return False, "seq_gap"
        if cur["prev_epoch_root_hex"] != prev["merkle_root_hex"]:
            return False, "root_link_broken"
    return True, "ok"


def check_seal_progress(stored: Optional[Dict[str, Any]], new: Dict[str, Any]) -> str:
    """Institution-monitor decision when a new latest seal is seen: first_contact, same, advanced, rollback or fork.
    `advanced` still requires verify_seal_chain([stored, ..., new]) by the caller."""
    if stored is None:
        return "first_contact"
    if new["epoch_no"] < stored["epoch_no"]:
        return "rollback"
    if new["epoch_no"] == stored["epoch_no"]:
        return "same" if new["merkle_root_hex"] == stored["merkle_root_hex"] else "fork"
    return "advanced"


def verify_epoch_entries(seal: Dict[str, Any], entries: Sequence[Dict[str, Any]],
                         prev_chain_head_hex: Optional[str]) -> Tuple[bool, str]:
    """Server-side check of one epoch against the stored audit rows (entries ascending, payload parsed, each with entry_hash_hex).
    Reasons: ok, seal_malformed, entry_count, entry_hash_mismatch, chain_link_broken, root_mismatch, head_mismatch."""
    if not _seal_shape_ok(seal):
        return False, "seal_malformed"
    if len(entries) != seal["leaf_count"] or entries[0]["seq"] != seal["first_seq"]:
        return False, "entry_count"
    expected_prev = prev_chain_head_hex if prev_chain_head_hex is not None else ZERO_HASH_HEX
    for i, e in enumerate(entries):
        if e["seq"] != seal["first_seq"] + i or entry_hash_hex(e) != e["entry_hash_hex"]:
            return False, "entry_hash_mismatch"
        if e["prev_hash_hex"] != expected_prev:
            return False, "chain_link_broken"
        expected_prev = e["entry_hash_hex"]
    if expected_prev != seal["chain_head_hex"]:
        return False, "head_mismatch"
    root = root_from_leaf_hashes(leaf_hashes(seal["first_seq"], [e["entry_hash_hex"] for e in entries]))
    if root.hex() != seal["merkle_root_hex"]:
        return False, "root_mismatch"
    return True, "ok"


# ---------- benchmark / test helpers (A9 benchmark, category 'audit_epoch') ----------

def synthetic_log(n: int, start_seq: int = 1, prev_hash_hex: str = ZERO_HASH_HEX) -> List[Dict[str, Any]]:
    """A correctly chained in-memory log of n entries. Used only by tests and the benchmark; never touches real data."""
    entries: List[Dict[str, Any]] = []
    prev = prev_hash_hex
    for i in range(n):
        seq = start_seq + i
        e: Dict[str, Any] = {
            "seq": seq, "id": f"synthetic-{seq}", "ts": "2026-01-01T00:00:00.000000Z", "actor_user_id": None,
            "actor_institution_id": None, "event_type": "document.sent", "entity_type": "document",
            "entity_id": f"doc-{seq}", "payload": {"n": seq}, "prev_hash_hex": prev,
        }
        e["entry_hash_hex"] = entry_hash_hex(e)
        entries.append(e)
        prev = e["entry_hash_hex"]
    return entries


def verify_linear_chain(entries: Sequence[Dict[str, Any]], prev_hash_hex: str = ZERO_HASH_HEX) -> Tuple[bool, Optional[int]]:
    """The O(N) baseline of C9: recompute every hash and link. `prev_hash_hex` is the hash that must precede entries[0]
    (all zeros for a whole log). Returns (ok, first_bad_seq)."""
    prev = prev_hash_hex
    for e in entries:
        if e["prev_hash_hex"] != prev or entry_hash_hex(e) != e["entry_hash_hex"]:
            return False, e["seq"]
        prev = e["entry_hash_hex"]
    return True, None
