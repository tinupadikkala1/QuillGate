"""Internal static hygiene audit for QuillGate (NOT a third-party audit)."""
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = [ROOT / "app", ROOT / "pqdx_core"]

FORBIDDEN_IMPORTS = {
    "kyber_py",
    "dilithium_py",
    "sphincs",
    "sqlalchemy",
    "sqlmodel",
    "peewee",
    "tortoise",
    "django",
}
DANGEROUS_PATTERNS = [
    ("eval_call", re.compile(r"\beval\s*\(")),
    ("exec_call", re.compile(r"\bexec\s*\(")),
    ("pickle_load", re.compile(r"\bpickle\.loads?\s*\(")),
    ("yaml_unsafe_load", re.compile(r"\byaml\.load\s*\(")),
    ("subprocess_shell_true", re.compile(r"shell\s*=\s*True")),
]


def run_audit() -> dict[str, object]:
    findings: list[dict[str, object]] = []
    files_scanned = 0

    for scan_dir in SCAN_DIRS:
        for py in sorted(scan_dir.rglob("*.py")):
            files_scanned += 1
            text = py.read_text(encoding="utf-8")
            rel = str(py.relative_to(ROOT))
            tree = ast.parse(text, filename=rel)

            # 1. Forbidden crypto & ORM imports
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_IMPORTS:
                            findings.append(
                                {
                                    "rule": "forbidden_import",
                                    "file": rel,
                                    "line": node.lineno,
                                    "detail": alias.name,
                                }
                            )
                elif (
                    isinstance(node, ast.ImportFrom)
                    and node.module
                    and node.module.split(".")[0] in FORBIDDEN_IMPORTS
                ):
                    findings.append(
                        {
                            "rule": "forbidden_import",
                            "file": rel,
                            "line": node.lineno,
                            "detail": node.module,
                        }
                    )

            # 2. Dangerous call patterns
            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                for rule, pat in DANGEROUS_PATTERNS:
                    if pat.search(line):
                        findings.append(
                            {
                                "rule": rule,
                                "file": rel,
                                "line": line_no,
                                "detail": stripped[:100],
                            }
                        )

            # 3. Review db.execute / fetch_one / fetch_all f-strings for SQL hygiene
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("execute", "fetch_one", "fetch_all")
                    and node.args
                    and isinstance(node.args[0], ast.JoinedStr)
                ):
                    src_seg = ast.get_source_segment(text, node.args[0]) or ""
                    if any(tok in src_seg for tok in ("WHERE ", "VALUES ", "SET ")):
                        findings.append(
                            {
                                "rule": "sql_fstring_review",
                                "file": rel,
                                "line": node.lineno,
                                "detail": src_seg[:120],
                            }
                        )

    # 4. Verify 0o600 enforcement exists in key_service, key_vault, and document_service
    key_svc_txt = (ROOT / "app/services/key_service.py").read_text(encoding="utf-8")
    key_vault_txt = (ROOT / "app/services/key_vault.py").read_text(encoding="utf-8")
    doc_svc_txt = (ROOT / "app/services/document_service.py").read_text(encoding="utf-8")
    perm_checks = {
        "key_service_0600": "0o600" in key_svc_txt,
        "key_vault_mode_check": "0o077" in key_vault_txt,
        "document_service_0600": "0o600" in doc_svc_txt,
    }
    for name, ok in perm_checks.items():
        if not ok:
            findings.append(
                {
                    "rule": "file_permissions_guard",
                    "file": name,
                    "line": 0,
                    "detail": "missing permission guard",
                }
            )

    blocking = [f for f in findings if f["rule"] != "sql_fstring_review"]
    return {
        "files_scanned": files_scanned,
        "blocking_findings": blocking,
        "review_notes": [f for f in findings if f["rule"] == "sql_fstring_review"],
        "permission_checks": perm_checks,
        "passed": len(blocking) == 0,
    }


if __name__ == "__main__":
    res = run_audit()
    print(json.dumps(res, indent=2))
    sys.exit(0 if res["passed"] else 1)
