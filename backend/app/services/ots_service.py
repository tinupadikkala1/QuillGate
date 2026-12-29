"""backend/app/services/ots_service.py - Lightweight OpenTimestamps calendar client (R7).

Submits raw 32-byte SHA-256 digests to free public OpenTimestamps calendar servers
(Bitcoin proof-of-work anchoring; Shor-resistant existence-before-time proofs).
Fails closed with ANCHOR_UNREACHABLE (503) when offline or unreachable.
"""
from __future__ import annotations

import httpx

from pqdx_core.canonical import b64u_encode, hex_decode

from ..core.errors import ApiError

DEFAULT_OTS_CALENDAR = "https://a.pool.opentimestamps.org/digest"


async def submit_digest_to_ots(
    digest_hex: str,
    *,
    calendar_url: str = DEFAULT_OTS_CALENDAR,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_s: float = 8.0,
) -> dict[str, str]:
    digest_bytes = hex_decode(digest_hex, 32)
    try:
        async with httpx.AsyncClient(transport=transport, timeout=timeout_s) as client:
            resp = await client.post(
                calendar_url,
                content=digest_bytes,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/vnd.opentimestamps.v1"},
            )
    except httpx.HTTPError as exc:
        raise ApiError("ANCHOR_UNREACHABLE", f"OpenTimestamps calendar unreachable: {exc}") from exc
    if resp.status_code != 200 or not resp.content:
        raise ApiError(
            "ANCHOR_UNREACHABLE",
            f"OpenTimestamps calendar returned HTTP {resp.status_code}.",
        )
    return {
        "provider": "ots",
        "calendar_url": calendar_url,
        "receipt_b64u": b64u_encode(resp.content),
        "status": "pending",
    }
