"""backend/app/db/migrator.py - ordered immutable SQL migration runner (section 4.3)."""
import hashlib
from pathlib import Path

from ..core.clock import utc_now_iso
from .base import Database, Stmt

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def _split_sql_statements(sql: str) -> list[str]:
    """Split SQL text into statements on semicolons outside string literals and comments."""
    stmts: list[str] = []
    buf: list[str] = []
    in_single = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Skip -- line comments outside single-quoted string literals
        if not in_single and ch == "-" and i + 1 < n and sql[i + 1] == "-":
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if ch == "'":
            buf.append(ch)
            # Handle escaped '' inside string literals
            if in_single and i + 1 < n and sql[i + 1] == "'":
                buf.append("'")
                i += 2
                continue
            in_single = not in_single
            i += 1
            continue
        if ch == ";" and not in_single:
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


async def run_migrations(db: Database, migrations_dir: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending NNNN_*.sql files atomically and verify checksums of applied ones."""
    await db.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version TEXT PRIMARY KEY, checksum_hex TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )
    applied_rows = await db.fetch_all("SELECT version, checksum_hex FROM schema_migrations")
    applied = {r["version"]: r["checksum_hex"] for r in applied_rows}

    newly_applied: list[str] = []
    for sql_file in sorted(migrations_dir.glob("*.sql")):
        version = sql_file.stem
        raw = sql_file.read_bytes()
        checksum = hashlib.sha256(raw).hexdigest()
        if version in applied:
            if applied[version] != checksum:
                raise RuntimeError(f"MIGRATION_CHECKSUM_MISMATCH for {version}")
            continue
        stmts = [Stmt(s) for s in _split_sql_statements(raw.decode("utf-8"))]
        stmts.append(
            Stmt(
                "INSERT INTO schema_migrations (version, checksum_hex, applied_at) VALUES (?, ?, ?)",
                (version, checksum, utc_now_iso()),
            )
        )
        await db.batch(stmts)
        newly_applied.append(version)
    return newly_applied
