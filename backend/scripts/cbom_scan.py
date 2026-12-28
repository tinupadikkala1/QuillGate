"""backend/scripts/cbom_scan.py - AST/regex PQC readiness scanner emitting CycloneDX 1.6 CBOM findings (R2).

CLI usage:
    python backend/scripts/cbom_scan.py path/to/repo
"""
from __future__ import annotations

import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RULES: list[tuple[str, re.Pattern[str], str, str, str]] = [
    ("RSA", re.compile(r"\b(RSA|rsa\.generate_private_key|PKCS1v15|OAEP)\b"), "CRITICAL", "ML-KEM-768 / ML-DSA-65", "HNDL_IMMEDIATE"),
    ("ECDSA", re.compile(r"\b(ECDSA|SECP256R1|SECP256K1|prime256v1)\b"), "HIGH", "ML-DSA-65 (or Hybrid ECDSA+ML-DSA)", "HNDL_HIGH"),
    ("ECDH/X25519", re.compile(r"\b(ECDH|X25519|DiffieHellman|DHParameters)\b"), "HIGH", "ML-KEM-768 (or Hybrid X25519+ML-KEM-768)", "HNDL_IMMEDIATE"),
    ("DSA", re.compile(r"\b(DSA|dsa\.generate_private_key)\b"), "CRITICAL", "ML-DSA-65 / SLH-DSA-SHA2-128s", "MIGRATE_NOW"),
    ("MD5", re.compile(r"\b(hashlib\.md5|MD5|md5\s*\()", re.IGNORECASE), "CRITICAL", "SHA-256 / SHA3-256", "BROKEN_CLASSICALLY"),
    ("SHA-1", re.compile(r"\b(hashlib\.sha1|SHA1|sha1\s*\()", re.IGNORECASE), "HIGH", "SHA-256 / SHA3-256", "BROKEN_CLASSICALLY"),
    ("AES-128", re.compile(r"\b(AES-128|AES128|aes-128-)", re.IGNORECASE), "MODERATE", "AES-256-GCM (Grover margin)", "UPGRADE_RECOMMENDED"),
]

SCAN_EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".jsx", ".toml", ".yaml", ".yml", ".json", ".conf", ".env"}


def scan_source_text(filename: str, text: str) -> dict[str, Any]:
    """Scan in-memory source text (<= 1 MB) for quantum-vulnerable cryptographic references."""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for alg, pat, risk, replacement, priority in RULES:
            if pat.search(line):
                key = (lineno, alg)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "file": filename,
                    "line": lineno,
                    "algorithm": alg,
                    "risk": risk,
                    "replacement": replacement,
                    "hndl_priority": priority,
                    "excerpt": stripped[:140],
                })
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["risk"]] = counts.get(f["risk"], 0) + 1
    unique_algs = sorted({f["algorithm"] for f in findings})
    cbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "tools": {"components": [{"type": "application", "name": "QuillGate cbom_scan", "version": "1.1.0"}]},
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": f"scan:{alg}",
                "name": alg,
                "cryptoProperties": {"assetType": "algorithm"},
                "properties": [{"name": "pqdx:quantum_safe", "value": "false"}],
            }
            for alg in unique_algs
        ],
    }
    return {
        "filename": filename,
        "finding_count": len(findings),
        "risk_counts": counts,
        "findings": findings,
        "cyclonedx_cbom": cbom,
    }


def scan_path(root: Path) -> dict[str, Any]:
    all_findings: list[dict[str, Any]] = []
    files_scanned = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in SCAN_EXTENSIONS:
            continue
        if any(part in {".git", ".venv", "node_modules", "__pycache__", "dist"} for part in p.parts):
            continue
        if p.stat().st_size > 1_048_576:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        res = scan_source_text(str(p.relative_to(root)), text)
        all_findings.extend(res["findings"])
    return {
        "root": str(root),
        "files_scanned": files_scanned,
        "finding_count": len(all_findings),
        "findings": all_findings,
    }


def main(argv: list[str]) -> int:
    target = Path(argv[1]) if len(argv) > 1 else Path(".")
    report = scan_path(target.resolve())
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
