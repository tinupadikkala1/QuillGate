"""backend/app/storage/r2.py - Cloudflare R2 ObjectStorage, through the Worker. Encrypted packages only."""
import tempfile
from typing import AsyncIterator

import httpx

from ..cloud.client import CloudClient, CloudUnavailable

SPOOL_BYTES = 8 * 1024 * 1024


class R2Storage:
    """Stores encrypted packages in R2. Missing objects raise FileNotFoundError, like LocalStorage."""

    def __init__(self, client: CloudClient) -> None:
        self._client = client

    async def _call(self, method: str, key: str, **kwargs: object) -> httpx.Response:
        res = await self._client.request(method, f"/r2/{key}", **kwargs)
        if res.status_code == 404:
            raise FileNotFoundError(key)
        if res.status_code == 400:
            raise ValueError("invalid storage key path")
        if res.status_code == 501:
            raise CloudUnavailable("Cloud package storage (R2) is not set up. Use STORAGE_BACKEND=local.")
        if res.status_code not in (200, 206):
            raise RuntimeError(f"R2 {method} failed: HTTP {res.status_code}")
        return res

    async def put(self, key: str, data: bytes) -> None:
        res = await self._call("PUT", key, content=data)
        if res.json().get("size") != len(data):
            raise RuntimeError("R2 stored a different number of bytes than were sent")

    async def put_stream(self, key: str, chunks: AsyncIterator[bytes]) -> int:
        # R2 needs the length up front, and a retry needs the bytes again; large streams spill to disk.
        with tempfile.SpooledTemporaryFile(max_size=SPOOL_BYTES) as spool:
            async for chunk in chunks:
                spool.write(chunk)
            total = spool.tell()
            spool.seek(0)
            await self.put(key, spool.read())
        return total

    async def get(self, key: str) -> bytes:
        return (await self._call("GET", key)).content

    async def get_stream(self, key: str, block_size: int = 65536) -> AsyncIterator[bytes]:
        offset, total = 0, await self.size(key)
        while offset < total:
            block = await self.get_range(key, offset, min(block_size, total - offset))
            if not block:
                raise RuntimeError("R2 object ended early")
            yield block
            offset += len(block)

    async def get_range(self, key: str, start: int, length: int) -> bytes:
        if length <= 0:
            return b""
        return (await self._call("GET", key, headers={"Range": f"bytes={start}-{start + length - 1}"})).content

    async def exists(self, key: str) -> bool:
        try:
            await self._call("HEAD", key)
        except FileNotFoundError:
            return False
        return True

    async def delete(self, key: str) -> None:
        await self._call("DELETE", key)

    async def size(self, key: str) -> int:
        return int((await self._call("HEAD", key)).headers["x-object-size"])
