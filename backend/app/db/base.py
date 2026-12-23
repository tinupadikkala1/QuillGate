"""backend/app/db/base.py - asynchronous SQL-only Database protocol (section 4.4)."""
from dataclasses import dataclass
from typing import Any, Protocol, Sequence


@dataclass(frozen=True)
class Stmt:
    sql: str
    params: tuple[Any, ...] = ()


class Database(Protocol):
    async def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None: ...
    async def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]: ...
    async def execute(self, sql: str, params: Sequence[Any] = ()) -> int: ...
    async def batch(self, statements: Sequence[Stmt]) -> None: ...
    async def close(self) -> None: ...
