"""backend/pqdx_core/c2sp_witness.py - C2SP tlog-witness checkpoint note adapter & anti-equivocation rules (R7).

References:
  - C2SP tlog-witness & tlog-proof specifications.
  - IETF RFC 9162 (Certificate Transparency v2.0).
  - Cheval, Moreira & Ryan, "Automatic Verification of Transparency Protocols", IEEE EuroS&P 2023.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass

from .canonical import hex_decode
from .tlog import check_consistency_proof


@dataclass(frozen=True)
class CheckpointNote:
    origin: str
    tree_size: int
    root_hex: str


def format_checkpoint_note(origin: str, tree_size: int, root_hex: str) -> str:
    """Format a canonical C2SP-style unsigned checkpoint body (3 lines + trailing newline)."""
    if not origin or "\n" in origin:
        raise ValueError("origin must be a single non-empty line")
    if tree_size < 0:
        raise ValueError("tree_size must be non-negative")
    root_bytes = hex_decode(root_hex, 32)
    root_b64 = base64.b64encode(root_bytes).decode("ascii")
    return f"{origin}\n{tree_size}\n{root_b64}\n"


def parse_checkpoint_note(note: str) -> CheckpointNote:
    """Parse a C2SP-style checkpoint note (accepts optional trailing signature lines starting with '— ')."""
    lines = note.splitlines()
    if len(lines) < 3:
        raise ValueError("checkpoint note requires at least 3 lines")
    origin = lines[0].strip()
    if not origin:
        raise ValueError("empty origin")
    try:
        tree_size = int(lines[1].strip())
    except ValueError as exc:
        raise ValueError("invalid tree_size") from exc
    if tree_size < 0:
        raise ValueError("negative tree_size")
    try:
        root_bytes = base64.b64decode(lines[2].strip(), validate=True)
    except Exception as exc:
        raise ValueError("invalid base64 root hash") from exc
    if len(root_bytes) != 32:
        raise ValueError("root hash must be 32 bytes")
    return CheckpointNote(origin=origin, tree_size=tree_size, root_hex=root_bytes.hex())


def verify_witness_transition(
    prev_size: int | None,
    prev_root_hex: str | None,
    new_size: int,
    new_root_hex: str,
    consistency_path_hex: list[str] | None = None,
) -> tuple[bool, str]:
    """Accept a new head only if the log did not shrink, fork, or rewrite what was seen before."""
    if new_size < 0:
        return False, "negative_tree_size"
    if prev_size is None or prev_root_hex is None:
        return True, "initial_checkpoint"
    if new_size < prev_size:
        return False, f"rollback_detected:{new_size}<{prev_size}"
    if new_size == prev_size:
        if new_root_hex.lower() != prev_root_hex.lower():
            return False, "split_view_fork_detected"
        return True, "idempotent_same_head"
    if prev_size > 0 and not check_consistency_proof(
        prev_size, new_size, prev_root_hex.lower(), new_root_hex.lower(), consistency_path_hex or []
    ):
        return False, "not_an_extension_of_previous_head"
    return True, "append_only_verified"
