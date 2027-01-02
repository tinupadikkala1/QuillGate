"""backend/app/main.py - FastAPI application factory and lifespan (section 3.2)."""
import asyncio
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pqdx_core.algorithms import build_registry
from pqdx_core.fuzz_core import OPERATORS
from pqdx_core.profiles import HYBRID_EXPERIMENTAL_NOTE, PROFILES, is_profile_enabled
from pqdx_core.risk import DEFAULT_MODEL, assess
from pqdx_core.scoring import (
    WEIGHT_PRESETS,
    pareto_front,
    score_profiles,
    static_metrics,
    static_size_bytes,
)

from .cloud.client import CloudClient
from .cloud.factory import open_backends
from .config import Settings
from .core.clock import utc_now_iso
from .core.errors import ApiError, api_error_handler
from .core.ids import new_id
from .core.logging import configure_logging
from .core.ratelimit import SlidingWindowLimiter
from .db.base import Database
from .db.migrator import run_migrations
from .site import SITE_CSP, add_site
from .services.cloud_service import report_outage
from .services.audit_service import AuditService
from .services.key_vault import KeyVault

APP_VERSION = "1.1.0"


def create_app(settings: Settings | None = None, *, require_liboqs: bool | None = None) -> FastAPI:
    cfg = settings or Settings()
    configure_logging(cfg.log_level)

    use_liboqs = (cfg.app_env != "test") if require_liboqs is None else require_liboqs

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        cfg.validate_startup()
        for d in (cfg.keystore_dir, cfg.local_storage_dir, cfg.draft_storage_dir, cfg.bundle_storage_dir):
            d.mkdir(parents=True, exist_ok=True)

        registry = build_registry(require_liboqs=use_liboqs, verify_baselines=use_liboqs)
        backends = await open_backends(cfg)
        db, storage = backends.db, backends.storage
        await run_migrations(db)
        vault = KeyVault(cfg.keystore_dir, ttl_seconds=cfg.key_unlock_ttl_seconds)
        audit = AuditService(db)
        limiter = SlidingWindowLimiter()

        app.state.settings = cfg
        app.state.registry = registry
        app.state.db = db
        app.state.cloud = backends.cloud
        app.state.storage = storage
        app.state.vault = vault
        app.state.audit = audit
        app.state.limiter = limiter

        # Unlock platform keys into memory (never expire)
        from .routers import auth as auth_router
        from .routers import institutions as institutions_router
        from .routers import keys as keys_router
        from .routers import users as users_router
        from .services.key_service import PLATFORM_INST_ID

        plat_keys = await db.fetch_all(
            "SELECT id, key_file_path FROM keys WHERE institution_id = ? AND status = 'active'",
            (PLATFORM_INST_ID,),
        )
        for pk_row in plat_keys:
            try:
                vault.unlock_file(
                    scope="platform",
                    key_id=pk_row["id"],
                    rel_path=pk_row["key_file_path"],
                    passphrase=cfg.platform_key_passphrase,
                    expires=False,
                )
            except Exception:
                pass

        # Avoid unused import warnings
        _ = (auth_router, institutions_router, keys_router, users_router)

        app.state.startup_time = utc_now_iso()
        maint_task: asyncio.Task[None] | None = None
        if cfg.maintenance_interval_seconds > 0:
            from .services.maintenance_worker import run_maintenance_loop

            maint_task = asyncio.create_task(
                run_maintenance_loop(db, cfg, registry, vault, audit, cfg.maintenance_interval_seconds)
            )
        try:
            yield
        finally:
            if maint_task is not None:
                maint_task.cancel()
                try:
                    await maint_task
                except asyncio.CancelledError:
                    pass
            await backends.close()

    from .routers import audit as audit_router
    from .routers import auth as auth_router
    from .routers import cloud as cloud_router
    from .routers import dashboard as dashboard_router
    from .routers import documents as documents_router
    from .routers import institutions as institutions_router
    from .routers import keys as keys_router
    from .routers import policy as policy_router
    from .routers import benchmarks as benchmarks_router
    from .routers import security_tests as security_tests_router
    from .routers import advanced as advanced_router
    from .routers import combiners as combiners_router
    from .routers import formal as formal_router
    from .routers import fuzz as fuzz_router
    from .routers import privacy_lab as privacy_lab_router
    from .routers import recovery as recovery_router
    from .routers import risk_ext as risk_ext_router
    from .routers import tlog as tlog_router
    from .routers import users as users_router
    from .routers import verify as verify_router

    app = FastAPI(title="PQDX / QuillGate API", version=APP_VERSION, lifespan=lifespan)
    app.add_exception_handler(ApiError, api_error_handler)  # type: ignore[arg-type]
    app.include_router(auth_router.router)
    app.include_router(institutions_router.router)
    app.include_router(users_router.router)
    app.include_router(keys_router.router)
    app.include_router(documents_router.router)
    app.include_router(audit_router.router)
    app.include_router(dashboard_router.router)
    app.include_router(verify_router.router)
    app.include_router(policy_router.router)
    app.include_router(tlog_router.router)
    app.include_router(benchmarks_router.router)
    app.include_router(security_tests_router.router)
    app.include_router(advanced_router.router)
    app.include_router(combiners_router.router)
    app.include_router(formal_router.router)
    app.include_router(privacy_lab_router.router)
    app.include_router(recovery_router.router)
    app.include_router(risk_ext_router.router)
    app.include_router(fuzz_router.router)
    app.include_router(cloud_router.router)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[cfg.frontend_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
        expose_headers=["X-Request-Id", "Content-Disposition", "Retry-After", "X-Duplicate-Of"],
        max_age=600,
    )

    background: set[asyncio.Task[None]] = set()

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        req_id = request.headers.get("X-Request-Id") or new_id()
        request.state.request_id = req_id
        response: Response = await call_next(request)
        cloud: CloudClient | None = getattr(request.app.state, "cloud", None)
        if cloud is not None and cloud.take_outage_report():
            task = asyncio.create_task(report_outage(cloud, request.app.state.db, request.app.state.audit))
            background.add(task)
            task.add_done_callback(background.discard)
        response.headers["X-Request-Id"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if cfg.frontend_dist_dir is not None and not request.url.path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = SITE_CSP
        else:
            response.headers["Cache-Control"] = "no-store"
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    # --- Public endpoints (section 6.3.11) ---
    @app.get("/api/v1/public/health")
    async def public_health(request: Request) -> JSONResponse:
        db: Database = request.app.state.db
        try:
            await db.fetch_one("SELECT 1 AS ok")
        except Exception:
            return JSONResponse(status_code=503, content={"status": "error", "time": utc_now_iso()})
        return JSONResponse(content={"status": "ok", "time": utc_now_iso()})

    @app.get("/api/v1/public/config")
    async def public_config(request: Request) -> dict[str, Any]:
        c: Settings = request.app.state.settings
        return {
            "max_upload_bytes": c.max_upload_bytes,
            "chunk_size_bytes": c.chunk_size_bytes,
            "allowed_extensions": c.allowed_ext_list(),
            "demo_mode": c.demo_mode,
            "app_version": APP_VERSION,
        }

    # --- Policy profiles & Risk/Assurance preview endpoints (for rich UI right away) ---
    @app.get("/api/v1/policy/profiles")
    async def list_profiles(request: Request) -> list[dict[str, Any]]:
        reg = request.app.state.registry
        ek = reg.enabled_kem_names()
        es = reg.enabled_sig_names()
        out: list[dict[str, Any]] = []
        for pid, p in sorted(PROFILES.items()):
            enabled, reason = is_profile_enabled(pid, ek, es)
            out.append(
                {
                    "id": p.id,
                    "name": p.name,
                    "rank": p.rank,
                    "kem": list(p.kem),
                    "sig": list(p.sig),
                    "category": p.category,
                    "enabled": enabled,
                    "disabled_reason": reason,
                    "allowed_by_policy": enabled,
                    "estimated_overhead_bytes": static_size_bytes(pid),
                    "note": HYBRID_EXPERIMENTAL_NOTE if pid == 3 else None,
                }
            )
        return out

    @app.post("/api/v1/risk/assess")
    async def risk_assess(payload: dict[str, Any], request: Request) -> dict[str, Any]:
        reg = request.app.state.registry
        enabled_ids = [
            pid
            for pid in sorted(PROFILES)
            if is_profile_enabled(pid, reg.enabled_kem_names(), reg.enabled_sig_names())[0]
        ]
        try:
            return assess(
                DEFAULT_MODEL,
                document_type=str(payload.get("document_type", "circular")),
                shelf_life_years=payload.get("shelf_life_years"),
                urgency=str(payload.get("urgency", "normal")),
                size_bytes=int(payload.get("size_bytes", 102400)),
                allowed_profile_ids=enabled_ids,
                enabled_profile_ids=enabled_ids,
            )
        except ValueError as exc:
            raise ApiError("VALIDATION_ERROR", str(exc)) from exc

    @app.get("/api/v1/assurance/index")
    async def deployment_index(
        request: Request,
        preset: str = "balanced",
        context: str = "local",
    ) -> dict[str, Any]:
        if preset not in WEIGHT_PRESETS:
            raise ApiError("VALIDATION_ERROR", f"Unknown preset: {preset}")
        reg = request.app.state.registry
        enabled_ids = [
            pid
            for pid in sorted(PROFILES)
            if is_profile_enabled(pid, reg.enabled_kem_names(), reg.enabled_sig_names())[0]
        ]
        metrics = {pid: static_metrics(pid) for pid in enabled_ids}
        weights = WEIGHT_PRESETS[preset]
        ranked = score_profiles(metrics, weights)
        front = pareto_front(metrics)
        ranking_out = [
            {
                "rank": idx + 1,
                "profile_id": r["profile_id"],
                "profile_name": PROFILES[r["profile_id"]].name,
                "score": r["score"],
                "norm": r["norm"],
                "metrics": r["metrics"],
                "on_pareto": r["profile_id"] in front,
                "policy_status": "allowed",
                "metric_source": "static",
            }
            for idx, r in enumerate(ranked)
        ]
        top_name = ranking_out[0]["profile_name"] if ranking_out else "None"
        return {
            "source": "static",
            "run_id": None,
            "context": context,
            "preset": preset,
            "weights": weights,
            "size_bytes": 102400,
            "ranking": ranking_out,
            "pareto_front": front,
            "notes": [
                f"Top profile under preset '{preset}': {top_name} (typical static estimates; run a benchmark to use measured figures)."
            ],
        }

    @app.get("/api/v1/assurance/fuzz/operators")
    async def fuzz_operators() -> list[dict[str, Any]]:
        return list(OPERATORS)

    if cfg.frontend_dist_dir is not None:
        add_site(app, cfg.frontend_dist_dir)
    return app
