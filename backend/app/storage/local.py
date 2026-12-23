"""backend/app/storage/local.py - local filesystem ObjectStorage implementation."""
import asyncio
from pathlib import Path
from typing import AsyncIterator


class LocalStorage:
    """Stores immutable encrypted package blobs under a local root directory."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, key: str) -> Path:
        target = (self.root / key).resolve()
        if self.root not in target.parents:
            raise ValueError("invalid storage key path")
        return target

    async def put(self, key: str, data: bytes) -> None:
        target = self._resolve(key)

        def _write() -> None:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(target.suffix + ".tmp")
            tmp.write_bytes(data)
            tmp.replace(target)

        await asyncio.to_thread(_write)

    async def put_stream(self, key: str, chunks: AsyncIterator[bytes]) -> int:
        target = self._resolve(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        total = 0
        with tmp.open("wb") as fh:
            async for chunk in chunks:
                fh.write(chunk)
                total += len(chunk)
        tmp.replace(target)
        return total

    async def get_stream(self, key: str, block_size: int = 65536) -> AsyncIterator[bytes]:
        target = self._resolve(key)
        with target.open("rb") as fh:
            while True:
                data = await asyncio.to_thread(fh.read, block_size)
                if not data:
                    break
                yield data

    async def get(self, key: str) -> bytes:
        target = self._resolve(key)
        return await asyncio.to_thread(target.read_bytes)

    async def get_range(self, key: str, start: int, length: int) -> bytes:
        target = self._resolve(key)

        def _read() -> bytes:
            with target.open("rb") as fh:
                fh.seek(start)
                return fh.read(length)

        return await asyncio.to_thread(_read)

    async def exists(self, key: str) -> bool:
        return self._resolve(key).exists()

    async def delete(self, key: str) -> None:
        target = self._resolve(key)
        if target.exists():
            await asyncio.to_thread(target.unlink)

    async def size(self, key: str) -> int:
        return self._resolve(key).stat().st_size
