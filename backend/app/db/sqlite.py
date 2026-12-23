"""backend/app/db/sqlite.py - aiosqlite implementation of the SQL-only Database protocol."""
from pathlib import Path
from typing import Any, Sequence

import aiosqlite

from .base import Stmt


class SqliteDatabase:
    """Single-process SQLite database adapter with WAL mode and enforced foreign keys."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        self._conn: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.path, isolation_level=None)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            await self._conn.execute("PRAGMA journal_mode = WAL")
            await self._conn.execute("PRAGMA synchronous = NORMAL")

    def _require_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("SqliteDatabase is not connected")
        return self._conn

    async def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        conn = self._require_conn()
        async with conn.execute(sql, tuple(params)) as cur:
            row = await cur.fetchone()
            return dict(row) if row is not None else None

    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        conn = self._require_conn()
        async with conn.execute(sql, tuple(params)) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        conn = self._require_conn()
        cur = await conn.execute(sql, tuple(params))
        return int(cur.rowcount or 0)

    async def batch(self, statements: Sequence[Stmt]) -> None:
        conn = self._require_conn()
        await conn.execute("BEGIN IMMEDIATE")
        try:
            for st in statements:
                await conn.execute(st.sql, st.params)
            await conn.execute("COMMIT")
        except Exception:
            await conn.execute("ROLLBACK")
            raise

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
