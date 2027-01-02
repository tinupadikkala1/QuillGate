"""Keep tests away from a real database, even in a shell where the cloud settings are active."""
import os

for _name in ("DB_BACKEND", "STORAGE_BACKEND", "CLOUD_WORKER_URL", "CLOUD_WORKER_TOKEN"):
    # An empty URL or token also overrides a .env file
    os.environ[_name] = {"DB_BACKEND": "sqlite", "STORAGE_BACKEND": "local"}.get(_name, "")
