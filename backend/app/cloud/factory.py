"""backend/app/cloud/factory.py - choose the database and package storage from the settings."""
from dataclasses import dataclass

from ..config import Settings
from ..core.errors import ApiError
from ..db.base import Database
from ..db.d1 import D1Database
from ..db.sqlite import SqliteDatabase
from ..storage.base import ObjectStorage
from ..storage.local import LocalStorage
from ..storage.r2 import R2Storage
from .client import CloudClient, CloudUnavailable


@dataclass
class Backends:
    db: Database
    storage: ObjectStorage
    cloud: CloudClient | None

    async def close(self) -> None:
        await self.db.close()
        if self.cloud is not None:
            await self.cloud.close()


async def open_backends(cfg: Settings) -> Backends:
    """Connect to what DB_BACKEND and STORAGE_BACKEND name; stop with a clear message if it is unreachable."""
    cloud: CloudClient | None = None
    if cfg.uses_cloud:
        cloud = CloudClient(
            cfg.cloud_worker_url,
            cfg.cloud_worker_token,
            timeout=cfg.cloud_request_timeout_seconds,
            max_retries=cfg.cloud_max_retries,
        )
    try:
        if cloud is not None:
            await cloud.health_ms()
        db: Database
        if cloud is not None and cfg.db_backend == "d1":
            d1 = D1Database(cloud)
            await d1.connect()
            db = d1
        else:
            sqlite = SqliteDatabase(cfg.sqlite_path)
            await sqlite.connect()
            db = sqlite
    except CloudUnavailable as exc:
        assert cloud is not None
        await cloud.close()
        raise RuntimeError(f"Cannot reach the Cloudflare Worker at CLOUD_WORKER_URL. {exc.message}") from exc
    except ApiError as exc:
        assert cloud is not None
        await cloud.close()
        raise RuntimeError("The Cloudflare Worker rejected CLOUD_WORKER_TOKEN.") from exc
    storage: ObjectStorage
    if cloud is not None and cfg.storage_backend == "r2":
        storage = R2Storage(cloud)
    else:
        storage = LocalStorage(cfg.local_storage_dir)
    return Backends(db, storage, cloud)
