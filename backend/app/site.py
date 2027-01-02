"""backend/app/site.py - serve the built website from the same address as the API."""
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from .core.errors import ApiError

SITE_CSP = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def add_site(app: FastAPI, dist: Path) -> None:
    """Add after every API route: unknown paths get index.html, because the website does its own routing."""
    root = dist.resolve()
    index = root / "index.html"
    if not index.is_file():
        raise ValueError(f"FRONTEND_DIST_DIR has no index.html: {root}")

    @app.get("/{path:path}", include_in_schema=False)
    async def site(path: str) -> FileResponse:
        if path == "api" or path.startswith("api/"):
            raise ApiError("NOT_FOUND", "Not found.")
        target = (root / path).resolve()
        if root in target.parents and target.is_file():
            # Built files have a fingerprint in their name, so they never change
            cache = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"
            return FileResponse(target, headers={"Cache-Control": cache})
        if path.startswith("assets/"):
            raise ApiError("NOT_FOUND", "Not found.")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})
