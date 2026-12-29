"""Verify monotonicity and non-equivocation of a fetched QuillGate C2SP checkpoint."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def verify_and_record(note_path: Path, state_path: Path, history_path: Path) -> str:
    raw = json.loads(note_path.read_text(encoding="utf-8"))
    origin = str(raw.get("origin") or "quillgate.local/pqdx/tlog/v2")
    new_size = int(raw["tree_size"])
    new_root = str(raw["root_hex"]).lower()

    if new_size < 0:
        raise ValueError(f"Invalid negative tree_size: {new_size}")
    if len(new_root) != 64 or any(c not in "0123456789abcdef" for c in new_root):
        raise ValueError(f"Invalid root_hex (expected 64 lowercase hex chars): {new_root}")

    if state_path.exists():
        prev = json.loads(state_path.read_text(encoding="utf-8"))
        prev_size = int(prev["tree_size"])
        prev_root = str(prev["root_hex"]).lower()
        if new_size < prev_size:
            raise ValueError(f"ABORT: rollback detected ({new_size} < {prev_size})")
        if new_size == prev_size and new_root != prev_root:
            raise ValueError(
                f"ABORT: split-view fork detected at tree_size={new_size} ({new_root} != {prev_root})"
            )
        if new_size == prev_size and new_root == prev_root:
            return "idempotent"

    state = {
        "origin": origin,
        "tree_size": new_size,
        "root_hex": new_root,
        "witnessed_at": datetime.now(timezone.utc).isoformat(),
    }
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    with history_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(state) + "\n")
    return "appended"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify QuillGate C2SP witness checkpoint.")
    parser.add_argument("--note", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--history", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        outcome = verify_and_record(args.note, args.state, args.history)
    except Exception as exc:  # noqa: BLE001
        print(str(exc), file=sys.stderr)
        return 1
    print(f"OK: {outcome}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
