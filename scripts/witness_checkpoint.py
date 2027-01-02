"""Independent witness for the QuillGate transparency log (R7).

Standard library only, so it can run in a separate repository without QuillGate's code.
It remembers the last log head it saw and accepts a new one only with an RFC 6962 proof
that the log grew from it. Any rollback, fork or rewritten history stops with exit code 1.

The head's own ML-DSA signature is not checked here (that needs liboqs); `GET /tlog/verify` does that.

Usage: python3 witness_checkpoint.py --url https://HOST/api/v1/tlog/witness/checkpoint --dir witness_log
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

CHECKPOINT_SUFFIX = "/witness/checkpoint"


class WitnessAlarm(Exception):
    """The log did something an append-only log must never do."""


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha3_256(b"\x01" + left + right).digest()


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, proof: list[bytes]) -> bool:
    """RFC 9162 section 2.1.4.2, for 0 < first < second."""
    if not 0 < first < second or not proof:
        return False
    path = ([first_root] if first & (first - 1) == 0 else []) + proof
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            while not fn & 1 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = _node(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and fr == first_root and sr == second_root


def _hash(value: Any) -> bytes:
    raw = bytes.fromhex(str(value))
    if len(raw) != 32:
        raise ValueError("expected a 32-byte hash")
    return raw


def witness(checkpoint: dict[str, Any], folder: Path, fetch_proof: Callable[[int, int], list[str]]) -> str:
    """Check `checkpoint` against the last recorded head, then record it."""
    size, root = int(checkpoint["tree_size"]), _hash(checkpoint["root_hex"])
    state_file = folder / "state.json"
    prev = json.loads(state_file.read_text(encoding="utf-8")) if state_file.exists() else None
    proof: list[str] = []
    outcome = "first checkpoint"
    if prev is not None:
        prev_size, prev_root = int(prev["tree_size"]), _hash(prev["root_hex"])
        if size < prev_size:
            raise WitnessAlarm(f"rollback: the log shrank from {prev_size} to {size} entries")
        if size == prev_size:
            if root != prev_root:
                raise WitnessAlarm(f"fork: two different roots for {size} entries")
            return "no new entries"
        if prev_size > 0:
            proof = list(fetch_proof(prev_size, size))
            if not verify_consistency(prev_size, size, prev_root, root, [_hash(p) for p in proof]):
                raise WitnessAlarm(f"no valid proof that {size} entries extend the {prev_size} seen before")
        outcome = f"grew from {prev_size} to {size} entries"

    state = {
        "origin": str(checkpoint.get("origin", "")),
        "tree_size": size,
        "root_hex": root.hex(),
        "witnessed_at": datetime.now(timezone.utc).isoformat(),
    }
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "history.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({**state, "consistency_path_hex": proof}) + "\n")
    tmp = folder / "state.json.tmp"
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    tmp.replace(state_file)
    return outcome


def _get_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=30) as res:  # noqa: S310 - scheme checked in main()
        data: dict[str, Any] = json.loads(res.read(1_000_000))
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description="Witness a QuillGate transparency log checkpoint.")
    ap.add_argument("--url", default=os.environ.get("CHECKPOINT_URL", ""))
    ap.add_argument("--dir", type=Path, default=Path("witness_log"))
    args = ap.parse_args()
    url = args.url.rstrip("/")
    if not url.startswith(("https://", "http://")) or not url.endswith(CHECKPOINT_SUFFIX):
        print(f"The URL must be http(s) and end in {CHECKPOINT_SUFFIX}", file=sys.stderr)
        return 2
    proof_url = url[: -len(CHECKPOINT_SUFFIX)] + "/consistency?first={}&second={}"
    try:
        outcome = witness(_get_json(url), args.dir, lambda a, b: _get_json(proof_url.format(a, b))["path_hex"])
    except WitnessAlarm as exc:
        print(f"ALARM: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Could not witness the log: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {outcome}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
