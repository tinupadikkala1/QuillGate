"""Every error code raised in the backend must be registered, or the real message is lost to a 500."""
import ast
from pathlib import Path

from app.core.errors import ERROR_STATUS

BACKEND = Path(__file__).resolve().parents[2]


def test_every_raised_error_code_is_registered() -> None:
    missing: list[str] = []
    for src in (BACKEND / "app").rglob("*.py"):
        for node in ast.walk(ast.parse(src.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "ApiError"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value not in ERROR_STATUS
            ):
                missing.append(f"{src.name}:{node.lineno} {node.args[0].value}")
    assert missing == []
