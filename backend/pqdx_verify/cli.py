"""backend/pqdx_verify/cli.py - offline verification CLI (section E3).

Depends ONLY on pqdx_core (no FastAPI, no database, no network).
Exit codes: 0 = verified, 1 = verification failed, 2 = usage or format error.
"""
import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pqdx_core.algorithms import build_registry
from pqdx_core.bundle import (
    verify_audit_proof_checks,
    verify_disclosure_bundle,
    verify_offline_bundle,
)
from pqdx_core.canonical import b64u_decode
from pqdx_core.fuzz_core import build_matrix, report_hash_hex
from pqdx_core.signing import compute_fingerprint_hex


def _load_json(path: str) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object")
    return data


def _print_checks(verdict: str, checks: list[Any], as_json: bool, extra: dict[str, Any] | None = None) -> int:
    if as_json:
        payload: dict[str, Any] = {
            "verdict": verdict,
            "checks": [c.to_dict() for c in checks],
        }
        if extra:
            payload.update(extra)
        print(json.dumps(payload, indent=2))
    else:
        for c in checks:
            print(f"{c.status.upper():<5} {c.id:<6} {c.name:<24} {c.detail}")
        print(f"\nVerdict: {verdict}")
    return 0 if verdict == "VERIFIED" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqdx-verify", description="PQDX offline verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify an offline bundle (pqdx-bundle/1)")
    p_ver.add_argument("bundle")
    p_ver.add_argument("--trust-anchor", required=True)
    p_ver.add_argument("--file")
    p_ver.add_argument("--at")
    p_ver.add_argument("--require-receipt", action="store_true")
    p_ver.add_argument("--json", action="store_true")

    p_disc = sub.add_parser("disclosure", help="Verify a redacted disclosure bundle (pqdx-disclosure/1)")
    p_disc.add_argument("bundle")
    p_disc.add_argument("--trust-anchor", required=True)
    p_disc.add_argument("--json", action="store_true")

    p_ap = sub.add_parser("audit-proof", help="Verify an audit epoch inclusion proof (A9)")
    p_ap.add_argument("proof")
    p_ap.add_argument("--trust-anchor", required=True)
    p_ap.add_argument("--json", action="store_true")

    p_fuzz = sub.add_parser("fuzz-report", help="Verify integrity of a fuzz report JSON (A11)")
    p_fuzz.add_argument("report")
    p_fuzz.add_argument("--json", action="store_true")

    p_show = sub.add_parser("show", help="Print a readable summary of a bundle (verifies nothing)")
    p_show.add_argument("bundle")

    p_fp = sub.add_parser("fingerprint", help="Compute fingerprint of a public key")
    p_fp.add_argument("key")
    p_fp.add_argument("--algorithm", required=True)

    args = parser.parse_args(argv)

    try:
        if args.cmd == "fingerprint":
            p = Path(args.key)
            raw = p.read_bytes() if p.exists() else b64u_decode(args.key)
            print(compute_fingerprint_hex(args.algorithm, raw))
            return 0

        if args.cmd == "show":
            bundle = _load_json(args.bundle)
            doc = bundle.get("document", {})
            manifest = doc.get("manifest", {})
            print(f"Format:   {bundle.get('format')}")
            print(f"Doc ID:   {manifest.get('doc_id')}")
            print(f"Title:    {manifest.get('title')}")
            print(f"Profile:  {manifest.get('profile', {}).get('name')}")
            print(f"Sent at:  {doc.get('sent_at')}")
            print(f"Created:  {bundle.get('created_at')}")
            print("(Summary only — nothing was verified.)")
            return 0

        if args.cmd == "fuzz-report":
            report = _load_json(args.report)
            expected_hash = report.get("report_sha256_hex")
            actual_hash = report_hash_hex(report)
            hash_ok = expected_hash == actual_hash
            matrix = report.get("matrix", {})
            stored_permille = matrix.get("summary", {}).get("compliance_permille")
            cells_flat = []
            for op, by_p in matrix.get("cells", {}).items():
                for pid, info in by_p.items():
                    cells_flat.append(
                        {
                            "operator_id": op,
                            "profile_id": int(pid),
                            "verdict": info["verdict"],
                            "mutants": info["mutants"],
                            "accepted_mutants": info["accepted_mutants"],
                        }
                    )
            recomputed = build_matrix(cells_flat)
            matrix_ok = recomputed["summary"]["compliance_permille"] == stored_permille
            ok = hash_ok and matrix_ok
            if args.json:
                print(
                    json.dumps(
                        {
                            "ok": ok,
                            "hash_ok": hash_ok,
                            "matrix_ok": matrix_ok,
                            "report_sha256_hex": actual_hash,
                        },
                        indent=2,
                    )
                )
            else:
                print(f"Hash valid:   {hash_ok}")
                print(f"Matrix valid: {matrix_ok}")
                print(f"Report hash:  {actual_hash}")
            return 0 if ok else 1

        registry = build_registry(require_liboqs=True, verify_baselines=True)
        anchor = _load_json(args.trust_anchor)

        if args.cmd == "verify":
            bundle = _load_json(args.bundle)
            file_bytes = Path(args.file).read_bytes() if args.file else None
            verdict, checks, issued_at = verify_offline_bundle(
                registry,
                bundle,
                anchor,
                file_bytes=file_bytes,
                at_iso=args.at,
                require_receipt=args.require_receipt,
            )
            return _print_checks(
                verdict, checks, args.json, {"status_list_issued_at": issued_at}
            )

        if args.cmd == "disclosure":
            bundle = _load_json(args.bundle)
            verdict, checks, summary = verify_disclosure_bundle(registry, bundle, anchor)
            return _print_checks(verdict, checks, args.json, {"summary": summary})

        if args.cmd == "audit-proof":
            proof = _load_json(args.proof)
            admin_pk = b64u_decode(anchor["public_key_b64u"])
            verdict, checks = verify_audit_proof_checks(
                registry,
                proof,
                trusted_admin_fingerprint_hex=anchor["fingerprint_hex"],
                admin_public_key_bytes=admin_pk,
                admin_key_id=anchor["key_id"],
            )
            return _print_checks(verdict, checks, args.json)

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
