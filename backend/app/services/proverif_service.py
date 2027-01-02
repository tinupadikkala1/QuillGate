"""backend/app/services/proverif_service.py - Allowlisted ProVerif runner & output parser (R4).

Fails closed with PROVERIF_NOT_INSTALLED (503) if the `proverif` binary is absent.
Never executes arbitrary user-supplied files or shell commands.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from ..core.errors import ApiError

MODELS_DIR = Path(__file__).resolve().parents[3] / "formal" / "proverif"

MODEL_CATALOG: dict[str, dict[str, Any]] = {
    "01_envelope_kek": {
        "id": "01_envelope_kek",
        "filename": "01_envelope_kek.pv",
        "title": "Hybrid KEM Envelope & DEK Secrecy",
        "linked_feature": "R1 / envelope_core.py",
        "is_mutant": False,
        "expected_holds": True,
        "description": "Proves DEK and payload secrecy with the classical secret leaked, and that a recipient only accepts what the sender sent.",
    },
    "01_envelope_kek__mutant": {
        "id": "01_envelope_kek__mutant",
        "filename": "01_envelope_kek__mutant.pv",
        "title": "Mutant: Dropped PQ Secret",
        "linked_feature": "R1 negative control",
        "is_mutant": True,
        "expected_holds": False,
        "description": "Deliberately omits ss_pq from the KDF; ProVerif must break secrecy and recipient agreement.",
    },
    "02_cosign_chk09": {
        "id": "02_cosign_chk09",
        "filename": "02_cosign_chk09.pv",
        "title": "Officer Co-Sign Domain Separation (CHK-09)",
        "linked_feature": "A3 / cosign/v2",
        "is_mutant": False,
        "expected_holds": True,
        "description": "Proves officer co-signatures cannot be replayed across documents or policies.",
    },
    "02_cosign_chk09__mutant": {
        "id": "02_cosign_chk09__mutant",
        "filename": "02_cosign_chk09__mutant.pv",
        "title": "Mutant: Missing doc_id in cosign/v2",
        "linked_feature": "A3 negative control",
        "is_mutant": True,
        "expected_holds": False,
        "description": "Omits doc_id from signed payload; ProVerif must find a cross-doc replay trace.",
    },
    "03_tlog_equivocation": {
        "id": "03_tlog_equivocation",
        "filename": "03_tlog_equivocation.pv",
        "title": "TLog Witness Non-Equivocation",
        "linked_feature": "A7 / R7",
        "is_mutant": False,
        "expected_holds": True,
        "description": "Proves an honest witness never co-signs two conflicting roots for the same tree size.",
    },
    "03_tlog_equivocation__mutant": {
        "id": "03_tlog_equivocation__mutant",
        "filename": "03_tlog_equivocation__mutant.pv",
        "title": "Mutant: Unchecked Witness Co-Sign",
        "linked_feature": "A7 negative control",
        "is_mutant": True,
        "expected_holds": False,
        "description": "Removes seen_heads check; ProVerif must detect split-view equivocation.",
    },
    "04_migration_downgrade": {
        "id": "04_migration_downgrade",
        "filename": "04_migration_downgrade.pv",
        "title": "Migration Witness Chain Integrity",
        "linked_feature": "A4 / witness/v2",
        "is_mutant": False,
        "expected_holds": True,
        "description": "Proves migrated wraps are accepted only with a valid witness signature.",
    },
    "04_migration_downgrade__mutant": {
        "id": "04_migration_downgrade__mutant",
        "filename": "04_migration_downgrade__mutant.pv",
        "title": "Mutant: Skipped Witness Check",
        "linked_feature": "A4 negative control",
        "is_mutant": True,
        "expected_holds": False,
        "description": "Skips witness verification; ProVerif must find a forged migration acceptance.",
    },
}

_RESULT_RE = re.compile(r"^RESULT\s+(.+?)\s+is\s+(true|false|cannot be proved)\.?$", re.MULTILINE)


def proverif_binary() -> str | None:
    return shutil.which("proverif")


def list_models() -> list[dict[str, Any]]:
    return [dict(v) for v in MODEL_CATALOG.values()]


def read_model_source(model_id: str) -> dict[str, Any]:
    meta = MODEL_CATALOG.get(model_id)
    if meta is None:
        raise ApiError("NOT_FOUND", f"Unknown formal model: {model_id}")
    path = (MODELS_DIR / meta["filename"]).resolve()
    if MODELS_DIR.resolve() not in path.parents or not path.exists():
        raise ApiError("NOT_FOUND", f"Model file missing: {meta['filename']}")
    return {**meta, "source": path.read_text(encoding="utf-8")}


def parse_proverif_output(stdout: str) -> list[dict[str, str]]:
    """Parse RESULT lines from ProVerif stdout."""
    findings: list[dict[str, str]] = []
    for m in _RESULT_RE.finditer(stdout):
        query, outcome = m.group(1).strip(), m.group(2).strip()
        # "not event(X) is false" means X can happen: the sanity check that a proof about X is not vacuous
        kind = "reachability" if query.startswith("not event(") else "property"
        findings.append({"query": query, "outcome": outcome, "kind": kind})
    return findings


def results_match(expected_holds: bool, parsed: list[dict[str, str]]) -> bool:
    """Base models: every property holds and is shown not to be vacuous. Mutants: a property is broken."""
    props = [p["outcome"] for p in parsed if p["kind"] == "property"]
    if not expected_holds:
        return "false" in props
    reach = [p["outcome"] for p in parsed if p["kind"] == "reachability"]
    return bool(props) and bool(reach) and all(o == "true" for o in props) and all(o == "false" for o in reach)


def run_model(model_id: str, timeout_s: int = 60) -> dict[str, Any]:
    meta = MODEL_CATALOG.get(model_id)
    if meta is None:
        raise ApiError("NOT_FOUND", f"Unknown formal model: {model_id}")
    binary = proverif_binary()
    if binary is None:
        raise ApiError(
            "PROVERIF_NOT_INSTALLED",
            "ProVerif binary is not installed on this host. Install via 'sudo apt install proverif' to run live symbolic proofs.",
        )
    path = (MODELS_DIR / meta["filename"]).resolve()
    if MODELS_DIR.resolve() not in path.parents or not path.exists():
        raise ApiError("NOT_FOUND", f"Model file missing: {meta['filename']}")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [binary, str(path)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ApiError("INTERNAL_ERROR", f"ProVerif timed out after {timeout_s}s for {model_id}") from exc
    elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
    parsed = parse_proverif_output(proc.stdout)
    matched_expected = results_match(meta["expected_holds"], parsed)
    return {
        "model_id": model_id,
        "title": meta["title"],
        "is_mutant": meta["is_mutant"],
        "expected_holds": meta["expected_holds"],
        "matched_expected": matched_expected,
        "elapsed_ms": elapsed_ms,
        "return_code": proc.returncode,
        "results": parsed,
        "trace_excerpt": proc.stdout[-2000:],
    }
