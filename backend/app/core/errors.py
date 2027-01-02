"""backend/app/core/errors.py - error registry, ApiError, and FastAPI handlers (5.0.13)."""
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

ERROR_STATUS: dict[str, int] = {
    "BAD_REQUEST": 400,
    "VALIDATION_ERROR": 422,
    "UNAUTHENTICATED": 401,
    "INVALID_CREDENTIALS": 401,
    "ACCOUNT_LOCKED": 423,
    "FORBIDDEN": 403,
    "FORBIDDEN_CROSS_INSTITUTION": 403,
    "INSTITUTION_NOT_APPROVED": 403,
    "SEND_NOT_PERMITTED": 403,
    "NOT_FOUND": 404,
    "CONFLICT": 409,
    "INVALID_STATE": 409,
    "KEY_LOCKED": 409,
    "INVALID_PASSPHRASE": 403,
    "KEY_UNLOCK_THROTTLED": 429,
    "KEYFILE_PERMISSIONS": 500,
    "KEY_NOT_USABLE": 409,
    "NO_SIGNING_KEY": 409,
    "NO_RECIPIENT_KEY": 409,
    "KEY_COVERAGE_MISSING": 409,
    "STANDBY_KEYS_MISSING": 409,
    "PROFILE_NOT_AVAILABLE": 409,
    "POLICY_PROFILE_NOT_ALLOWED": 409,
    "POLICY_CHANGED": 409,
    "POLICY_VERSION_ORDER": 409,
    "POLICY_LOWERING_FORBIDDEN": 409,
    "POLICY_CONFIRMATION_REQUIRED": 422,
    "EMERGENCY_NOT_READY": 409,
    "MANIFEST_STALE": 409,
    "APPROVALS_INCOMPLETE": 409,
    "APPROVAL_NOT_ALLOWED": 403,
    "FILE_TOO_LARGE": 413,
    "FILE_TYPE_NOT_ALLOWED": 415,
    "FILE_EMPTY": 422,
    "TOO_MANY_RECIPIENTS": 422,
    "BATCH_TOO_LARGE": 413,
    "BATCH_FEATURE_CONFLICT": 422,
    "RECORD_INVALID": 422,
    "PACKAGE_INVALID": 422,
    "PACKAGE_REPLAY": 409,
    "DOCUMENT_REVOKED": 409,
    "VERIFICATION_REQUIRED": 409,
    "ARCHIVE_UNAVAILABLE": 409,
    "SEAL_CHAIN_INVALID": 409,
    "MIGRATION_NOT_ALLOWED": 409,
    "TLOG_VERIFICATION_FAILED": 409,
    "NOTHING_TO_SEAL": 409,
    "EVENT_NOT_SEALED": 409,
    "AUDIT_CHAIN_INVALID": 409,
    "RISK_POLICY_VIOLATION": 409,
    "RISK_NO_COMPLIANT_PROFILE": 409,
    "RISK_MODEL_INVALID": 422,
    "DEMO_MODE_DISABLED": 404,
    "RATE_LIMITED": 429,
    "INVALID_COMBINER": 409,
    "PROVERIF_NOT_INSTALLED": 503,
    "ANCHOR_UNREACHABLE": 503,
    "TLOG_FORK_DETECTED": 409,
    "CLOUD_UNAVAILABLE": 503,
    "INTERNAL_ERROR": 500,
}


class ApiError(Exception):
    """Structured application error rendered using the section 5.0.13 envelope."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        details: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        if code not in ERROR_STATUS:
            raise ValueError(f"unknown error code: {code}")
        self.code = code
        self.status_code = ERROR_STATUS[code]
        self.message = message or code.replace("_", " ").capitalize()
        self.details = details or {}
        self.headers = headers or {}
        super().__init__(self.message)


class KeyLockedError(ApiError):
    """Raised when a required secret key is not unlocked in KeyVault."""

    def __init__(self, key_ids: list[str]) -> None:
        super().__init__(
            "KEY_LOCKED",
            "Unlock your key to continue.",
            details={"key_ids": key_ids},
        )


def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
    """FastAPI exception handler for ApiError."""
    req_id = getattr(request.state, "request_id", "")
    body = {
        "error": {
            "code": exc.code,
            "message": exc.message,
            "details": exc.details,
            "request_id": req_id,
        }
    }
    headers = {"X-Request-Id": req_id, **exc.headers}
    return JSONResponse(status_code=exc.status_code, content=body, headers=headers)
