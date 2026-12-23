"""backend/app/core/clock.py - injectable UTC clock (AD-12)."""
from datetime import datetime, timezone

_frozen_now: datetime | None = None


def set_frozen_time(dt: datetime | None) -> None:
    """Freeze or unfreeze time (for tests only)."""
    global _frozen_now
    if dt is not None and dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    _frozen_now = dt


def utc_now() -> datetime:
    """Return current UTC datetime."""
    if _frozen_now is not None:
        return _frozen_now
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return UTC ISO-8601 timestamp with microseconds and trailing Z (AD-12)."""
    return utc_now().strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def format_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with microseconds and trailing Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(ts: str) -> datetime:
    """Parse an AD-12 UTC ISO-8601 timestamp."""
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
