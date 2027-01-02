"""backend/app/db/d1.py - Cloudflare D1 implementation of the Database protocol, through the Worker."""
import uuid
from typing import Any, Sequence

from ..cloud.client import CloudClient
from .base import Stmt

MAX_BATCH_STATEMENTS = 1000
MAX_SAFE_INTEGER = 2**53 - 1


class D1Error(Exception):
    """D1 refused a statement; the message names the failed constraint, as SQLite's does."""


def _param(value: Any) -> Any:
    """D1 receives parameters as JSON, so only values that survive the trip exactly are allowed."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int) and abs(value) > MAX_SAFE_INTEGER:
        raise ValueError("integer is too large for D1")
    if value is None or isinstance(value, (int, float, str)):
        return value
    raise TypeError(f"unsupported D1 parameter type: {type(value).__name__}")


def _stmt(sql: str, params: Sequence[Any]) -> dict[str, Any]:
    return {"sql": sql, "params": [_param(p) for p in params]}


class D1Database:
    """Every batch is one D1 transaction. Writes carry an op_id, so a retry cannot apply them twice."""

    def __init__(self, client: CloudClient) -> None:
        self._client = client

    async def connect(self) -> None:
        """Check the link and the token, and prepare the table that makes retries safe."""
        await self._query(
            "CREATE TABLE IF NOT EXISTS cloud_ops (op_id TEXT PRIMARY KEY, at TEXT NOT NULL)", (), "run"
        )
        await self._query("DELETE FROM cloud_ops WHERE at < datetime('now', '-1 day')", (), "run")

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        res = await self._client.request("POST", path, json=body)
        data: dict[str, Any] = res.json() if "json" in res.headers.get("content-type", "") else {}
        if res.status_code != 200:
            raise D1Error(data.get("message") or data.get("error") or f"HTTP {res.status_code}")
        return data

    async def _query(self, sql: str, params: Sequence[Any], mode: str) -> dict[str, Any]:
        return await self._post("/d1/query", {**_stmt(sql, params), "mode": mode})

    async def _write(self, statements: Sequence[Stmt]) -> list[dict[str, Any]]:
        body = {"op_id": str(uuid.uuid4()), "statements": [_stmt(s.sql, s.params) for s in statements]}
        results: list[dict[str, Any]] = (await self._post("/d1/batch", body))["results"]
        return results

    async def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        row: dict[str, Any] | None = (await self._query(sql, params, "first"))["row"]
        return row

    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = (await self._query(sql, params, "all"))["results"]
        return rows

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Affected rows. Reports 0 if the write was applied but its first answer was lost."""
        return int((await self._write([Stmt(sql, tuple(params))]))[0]["changes"])

    async def batch(self, statements: Sequence[Stmt]) -> None:
        if not statements:
            return
        if len(statements) > MAX_BATCH_STATEMENTS:
            raise ValueError(f"batch exceeds {MAX_BATCH_STATEMENTS} statements")
        await self._write(statements)

    async def close(self) -> None:
        await self._client.close()
