"""backend/app/core/ids.py - UUID v4 identifier generator."""
import uuid


def new_id() -> str:
    """Return a new UUID-v4 string with hyphens."""
    return str(uuid.uuid4())
