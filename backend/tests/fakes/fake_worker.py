"""A stand-in for cloud/worker/src/index.ts: the same HTTP contract on SQLite and a temp folder.

Set QUILLGATE_TEST_WORKER_URL and QUILLGATE_TEST_WORKER_TOKEN to run the same tests against the
real Worker code in Cloudflare's local simulator instead (see cloud/worker/README.md).
"""
import contextlib
import hmac
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

TOKEN = "fake-worker-token-0123456789-0123456789"
KEY_RE = re.compile(r"packages/[0-9a-f-]{36}/[0-9a-f-]{36}((-g|\.gen)[0-9]+)?\.pqdx")
SQL_START = re.compile(r"\s*(select|insert|update|delete|create|with)\b", re.I)
SQL_FORBIDDEN = re.compile(r"\b(drop|attach|pragma|alter|vacuum)\b", re.I)
SQL_ADD_COLUMN = re.compile(r"\s*ALTER\s+TABLE\s+\w+\s+ADD\s+COLUMN\s+[^;]+", re.I)
MAX_OBJECT = 30 * 1024 * 1024


def _bind(params: list[Any]) -> list[Any]:
    # D1 binds every JavaScript number as a float; copying that catches code relying on integers.
    return [float(p) if isinstance(p, (int, float)) else p for p in params]


class FakeWorker:
    """`fail_next` answers the next n requests with 503; `drop_next` does the work, then answers 503."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.db = sqlite3.connect(root / "d1.sqlite3", isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.fail_next = 0
        self.drop_next = 0
        self.app = FastAPI()
        self.app.add_api_route("/{path:path}", self.handle, methods=["GET", "POST", "PUT", "HEAD", "DELETE"])

    def _run(self, st: dict[str, Any]) -> sqlite3.Cursor:
        return self.db.execute(st["sql"], _bind(st.get("params") or []))

    def _sql_ok(self, st: dict[str, Any]) -> bool:
        sql = st.get("sql")
        return isinstance(sql, str) and bool(
            SQL_ADD_COLUMN.fullmatch(sql) or (SQL_START.match(sql) and not SQL_FORBIDDEN.search(sql))
        )

    def _batch(self, body: dict[str, Any]) -> Response:
        stmts, op = body.get("statements"), body.get("op_id")
        if not isinstance(stmts, list) or not 1 <= len(stmts) <= 1000:
            return JSONResponse({"error": "bad_batch"}, 400)
        if not all(self._sql_ok(s) for s in stmts):
            return JSONResponse({"error": "bad_sql"}, 400)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if op is not None:
                self.db.execute("INSERT INTO cloud_ops (op_id, at) VALUES (?, datetime('now'))", (op,))
            results = [{"changes": max(self._run(s).rowcount, 0)} for s in stmts]
            self.db.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            self.db.execute("ROLLBACK")
            if "cloud_ops.op_id" in str(exc):
                return JSONResponse({"ok": True, "replayed": True, "results": [{"changes": 0} for _ in stmts]})
            return JSONResponse({"error": "constraint", "message": f"D1_ERROR: {exc}"}, 409)
        except sqlite3.Error:
            self.db.execute("ROLLBACK")
            return JSONResponse({"error": "internal"}, 500)
        return JSONResponse({"ok": True, "results": results})

    def _query(self, body: dict[str, Any]) -> Response:
        if not self._sql_ok(body):
            return JSONResponse({"error": "bad_sql"}, 400)
        try:
            cur = self._run(body)
        except sqlite3.Error:
            return JSONResponse({"error": "internal"}, 500)
        mode = body.get("mode", "all")
        if mode == "run":
            return JSONResponse({"changes": max(cur.rowcount, 0)})
        rows = [dict(r) for r in cur.fetchall()]
        return JSONResponse({"row": rows[0] if rows else None} if mode == "first" else {"results": rows})

    def _object(self, req: Request, key: str, data: bytes) -> Response:
        if not KEY_RE.fullmatch(key):
            return JSONResponse({"error": "bad_key"}, 400)
        target = self.root / key
        if req.method == "PUT":
            if not 0 < len(data) <= MAX_OBJECT:
                return JSONResponse({"error": "bad_length"}, 400)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            return JSONResponse({"ok": True, "size": len(data)})
        if req.method == "DELETE":
            target.unlink(missing_ok=True)
            return JSONResponse({"ok": True})
        if not target.exists():
            return JSONResponse({"error": "not_found"}, 404)
        blob = target.read_bytes()
        if req.method == "HEAD":
            return Response(headers={"x-object-size": str(len(blob))})
        rng = re.fullmatch(r"bytes=(\d+)-(\d+)", req.headers.get("range", ""))
        if rng:
            return Response(blob[int(rng[1]) : int(rng[2]) + 1], 206)
        return Response(blob)

    async def handle(self, req: Request, path: str) -> Response:
        if self.fail_next > 0:
            self.fail_next -= 1
            return Response(status_code=503)
        if req.method == "GET" and path == "health":
            return JSONResponse({"ok": True})
        given = req.headers.get("authorization", "").removeprefix("Bearer ")
        if not hmac.compare_digest(given, TOKEN):
            return JSONResponse({"error": "unauthorized"}, 401)
        if req.method == "POST" and path in ("d1/query", "d1/batch"):
            body = await req.json()
            res = self._batch(body) if path == "d1/batch" else self._query(body)
        elif path.startswith("r2/"):
            res = self._object(req, path[3:], await req.body())
        else:
            res = JSONResponse({"error": "not_found"}, 404)
        if self.drop_next > 0:
            self.drop_next -= 1
            return Response(status_code=503)
        return res


@contextlib.contextmanager
def serve(worker: FakeWorker) -> Iterator[str]:
    """Run the fake on a free port in a thread, so the app talks to it over real HTTP."""
    server = uvicorn.Server(uvicorn.Config(worker.app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("fake worker did not start")
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)
        worker.db.close()
