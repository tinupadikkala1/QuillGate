"""backend/app/core/logging.py - JSON logging with secret redaction (section 7.2 rule 9)."""
import json
import logging
import re
from typing import Any

from .clock import utc_now_iso

_SECRET_KEY_RE = re.compile(
    r"(?i)(password|passphrase|secret|token|authorization|cookie|private)"
)


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if _SECRET_KEY_RE.search(str(k)) else _redact(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    if isinstance(obj, str) and len(obj) > 512:
        return obj[:512] + "…"
    return obj


class JsonFormatter(logging.Formatter):
    """Emit structured JSON logs with recursive secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": utc_now_iso(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage()[:512],
        }
        extra_data = getattr(record, "extra_data", None)
        if isinstance(extra_data, dict):
            payload["data"] = _redact(extra_data)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root.handlers = [handler]
    # One line per cloud request would bury everything else
    logging.getLogger("httpx").setLevel(logging.WARNING)
