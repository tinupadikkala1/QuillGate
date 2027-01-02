"""backend/app/config.py - pydantic-settings configuration with section 3.1 validation."""
import re
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # General
    app_env: Literal["dev", "test", "demo"] = "dev"
    demo_mode: bool = True
    log_level: str = "INFO"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    frontend_origin: str = "http://localhost:5173"

    # Secrets (bootstrap)
    secret_key: str = "change-me-with-64-random-hex-chars"
    platform_admin_email: str = "admin@pqdx.local"
    platform_admin_password: str = "ChangeMe-Admin-2026!"
    platform_key_passphrase: str = "change-me-platform-key-passphrase"

    # Auth
    access_token_ttl_minutes: int = 15
    refresh_token_ttl_days: int = 7
    password_min_length: int = 12
    login_max_failures: int = 5
    login_lock_minutes: int = 15
    rate_limit_login_per_min: int = 10
    rate_limit_default_per_min: int = 120
    rate_limit_heavy_per_min: int = 10

    # One public address for the website and the API (`make share`, hosting)
    frontend_dist_dir: Path | None = None
    client_ip_header: str = ""  # set only when every request comes through a proxy that writes it

    # Storage and database
    db_backend: Literal["sqlite", "d1"] = "sqlite"
    sqlite_path: Path = Path("./data/pqdx.sqlite3")
    storage_backend: Literal["local", "r2"] = "local"
    local_storage_dir: Path = Path("./data/packages")
    draft_storage_dir: Path = Path("./data/drafts")
    draft_ttl_hours: int = 24
    bundle_storage_dir: Path = Path("./data/bundles")
    keystore_dir: Path = Path("./keystore")

    # Cryptography
    key_unlock_ttl_seconds: int = 900
    key_default_validity_days: int = 365
    archive_key_validity_days: int = 1825
    chunk_size_bytes: int = 262144
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 1
    status_list_validity_hours: int = 24
    seal_renewal_window_days: int = 90
    maintenance_interval_seconds: int = 0
    tlog_witness_enabled: bool = False

    # Documents
    max_upload_bytes: int = 1048576
    allowed_extensions: str = "pdf,txt,png,jpg,jpeg,json,csv"
    allowed_mime_types: str = (
        "application/pdf,text/plain,image/png,image/jpeg,application/json,text/csv"
    )
    max_recipients_per_document: int = 20
    max_batch_documents: int = 200
    max_batch_total_bytes: int = 26214400
    max_record_fields: int = 64
    manifest_max_age_hours: int = 72

    # Benchmarks
    bench_default_runs: int = 30
    bench_default_sizes: str = "102400,1048576"
    audit_bench_sizes: str = "1000,5000,10000,50000"

    # Audit epochs, risk engine and assurance lab (A9, A10, A11)
    audit_epoch_max_events: int = 100
    audit_epoch_max_minutes: int = 10
    audit_proof_max_events: int = 10
    risk_enforcement: Literal["enforce", "advise", "off"] = "enforce"
    fuzz_random_mutants: int = 200
    fuzz_max_seconds: int = 120
    fuzz_default_seed: int = 20261223

    # Cloud extension E5
    cloud_worker_url: str = ""
    cloud_worker_token: str = ""
    cloud_request_timeout_seconds: int = 15
    cloud_max_retries: int = 3

    @property
    def uses_cloud(self) -> bool:
        return self.db_backend == "d1" or self.storage_backend == "r2"

    def allowed_ext_list(self) -> list[str]:
        return [e.strip().lower() for e in self.allowed_extensions.split(",") if e.strip()]

    def allowed_mime_list(self) -> list[str]:
        return [m.strip().lower() for m in self.allowed_mime_types.split(",") if m.strip()]

    def bench_sizes_list(self) -> list[int]:
        return [int(x.strip()) for x in self.bench_default_sizes.split(",") if x.strip()]

    def audit_bench_sizes_list(self) -> list[int]:
        return [int(x.strip()) for x in self.audit_bench_sizes.split(",") if x.strip()]

    def validate_startup(self) -> None:
        """Validate critical invariants from section 3.1; raises ValueError naming variable."""
        if self.app_env != "test" and (
            len(self.secret_key.encode("utf-8")) < 32
            or self.secret_key == "change-me-with-64-random-hex-chars"
        ):
            raise ValueError("SECRET_KEY must be >= 32 bytes and not the example default")
        if self.uses_cloud:
            if not self.cloud_worker_url or not self.cloud_worker_token:
                raise ValueError(
                    "CLOUD_WORKER_URL and CLOUD_WORKER_TOKEN are required for cloud backends"
                )
            # The token opens the whole database, so it may only travel encrypted or stay on this computer
            if not re.match(r"https://|http://(localhost|127\.0\.0\.1)(:|/|$)", self.cloud_worker_url.strip()):
                raise ValueError("CLOUD_WORKER_URL must start with https://")
            if len(self.cloud_worker_token.strip()) < 32:
                raise ValueError("CLOUD_WORKER_TOKEN must be at least 32 characters")
        if not (1 <= self.max_upload_bytes <= 104_857_600):
            raise ValueError("MAX_UPLOAD_BYTES must be between 1 and 104857600")
        if self.storage_backend == "r2" and self.max_upload_bytes > 26_214_400:
            raise ValueError("MAX_UPLOAD_BYTES must be <= 26214400 when STORAGE_BACKEND=r2")
        if not (4096 <= self.chunk_size_bytes <= 8_388_608):
            raise ValueError("CHUNK_SIZE_BYTES must be between 4096 and 8388608")
        if not (1 <= self.audit_epoch_max_events <= 10_000):
            raise ValueError("AUDIT_EPOCH_MAX_EVENTS must be between 1 and 10000")
        if not (0 <= self.audit_epoch_max_minutes <= 1440):
            raise ValueError("AUDIT_EPOCH_MAX_MINUTES must be between 0 and 1440")
        if not (1 <= self.audit_proof_max_events <= 50):
            raise ValueError("AUDIT_PROOF_MAX_EVENTS must be between 1 and 50")
        if not (1 <= self.fuzz_random_mutants <= 2000):
            raise ValueError("FUZZ_RANDOM_MUTANTS must be between 1 and 2000")
        if not (10 <= self.fuzz_max_seconds <= 1800):
            raise ValueError("FUZZ_MAX_SECONDS must be between 10 and 1800")
        for sz in self.audit_bench_sizes_list():
            if not (100 <= sz <= 200_000):
                raise ValueError("AUDIT_BENCH_SIZES values must be between 100 and 200000")
