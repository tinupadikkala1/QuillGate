"""backend/app/routers/auth.py - auth and institution registration routes (6.3.1)."""
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from ..config import Settings
from ..core.errors import ApiError
from ..core.ratelimit import SlidingWindowLimiter
from ..deps import get_audit, get_db, get_session_user, get_settings, get_vault
from ..services.auth_service import AuthService, shape_user_out

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

EmailAddress = Annotated[str, Field(min_length=5, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")]


class Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterInstitutionRequest(Base):
    name: str = Field(min_length=3, max_length=120)
    slug: str | None = None
    institution_type: Literal["college", "university", "hospital", "government", "other"]
    contact_email: EmailAddress
    admin_display_name: str = Field(min_length=2, max_length=80)
    admin_email: EmailAddress
    admin_password: str = Field(min_length=12, max_length=128)


class LoginRequest(Base):
    email: EmailAddress
    password: str


class ChangePasswordRequest(Base):
    current_password: str
    new_password: str = Field(min_length=12, max_length=128)


def client_ip(request: Request) -> str | None:
    """The visitor's address; behind a proxy, the one the proxy reports."""
    cfg: Settings = request.app.state.settings
    if cfg.client_ip_header and (reported := request.headers.get(cfg.client_ip_header)):
        return reported[:64]
    return request.client.host if request.client else None


def _check_login_rate(request: Request) -> None:
    limiter: SlidingWindowLimiter = request.app.state.limiter
    cfg: Settings = request.app.state.settings
    ip = client_ip(request) or "unknown"
    res = limiter.check("login", ip, cfg.rate_limit_login_per_min)
    if not res.allowed:
        raise ApiError(
            "RATE_LIMITED",
            "Too many requests. Try again shortly.",
            headers={"Retry-After": str(res.retry_after)},
        )


def _set_refresh_cookie(response: Response, request: Request, raw_refresh: str, cfg: Settings) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("X-Forwarded-Proto") == "https"
    response.set_cookie(
        key="pqdx_refresh",
        value=raw_refresh,
        httponly=True,
        samesite="strict",
        secure=is_https,
        path="/api/v1/auth",
        max_age=cfg.refresh_token_ttl_days * 86400,
    )


@router.post("/register-institution", status_code=201)
async def register_institution(
    body: RegisterInstitutionRequest,
    request: Request,
    db: Any = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    audit: Any = Depends(get_audit),
) -> dict[str, Any]:
    _check_login_rate(request)
    svc = AuthService(db, cfg, audit)
    return await svc.register_institution(
        name=body.name,
        slug=body.slug,
        institution_type=body.institution_type,
        contact_email=str(body.contact_email),
        admin_display_name=body.admin_display_name,
        admin_email=str(body.admin_email),
        admin_password=body.admin_password,
    )


@router.post("/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Any = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    audit: Any = Depends(get_audit),
) -> dict[str, Any]:
    _check_login_rate(request)
    svc = AuthService(db, cfg, audit)
    token_resp, raw_refresh = await svc.login(
        email=str(body.email),
        password=body.password,
        user_agent=request.headers.get("User-Agent"),
        ip_address=client_ip(request),
    )
    _set_refresh_cookie(response, request, raw_refresh, cfg)
    return token_resp


@router.post("/refresh")
async def refresh(
    request: Request,
    response: Response,
    db: Any = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    audit: Any = Depends(get_audit),
) -> dict[str, Any]:
    if request.headers.get("X-Requested-With") != "pqdx":
        raise ApiError("FORBIDDEN", "Missing CSRF header.")
    raw = request.cookies.get("pqdx_refresh")
    if not raw:
        raise ApiError("UNAUTHENTICATED", "No refresh cookie present.")
    svc = AuthService(db, cfg, audit)
    token_resp, new_raw = await svc.refresh(raw)
    _set_refresh_cookie(response, request, new_raw, cfg)
    return token_resp


@router.post("/logout", status_code=204)
async def logout(
    response: Response,
    user: dict[str, Any] = Depends(get_session_user),
    db: Any = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    audit: Any = Depends(get_audit),
    vault: Any = Depends(get_vault),
) -> None:
    svc = AuthService(db, cfg, audit)
    await svc.logout(user["session_id"], user["id"], user["institution_id"])
    vault.lock(user["id"], None)
    response.delete_cookie("pqdx_refresh", path="/api/v1/auth")


@router.get("/me")
async def me(user: dict[str, Any] = Depends(get_session_user)) -> dict[str, Any]:
    return shape_user_out(user)


@router.post("/change-password", status_code=204)
async def change_password(
    body: ChangePasswordRequest,
    user: dict[str, Any] = Depends(get_session_user),
    db: Any = Depends(get_db),
    cfg: Settings = Depends(get_settings),
    audit: Any = Depends(get_audit),
) -> None:
    svc = AuthService(db, cfg, audit)
    await svc.change_password(
        user_id=user["id"],
        inst_id=user["institution_id"],
        email=user["email"],
        session_id=user["session_id"],
        current_password=body.current_password,
        new_password=body.new_password,
    )
