"""backend/app/routers/privacy_lab.py - Padmé Length-Hiding Preview & Metadata Leakage Evaluator endpoints (R3)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from pqdx_core.padme import evaluate_padding_leakage, preview_padme

from ..deps import get_current_user

router = APIRouter(prefix="/api/v1/privacy", tags=["privacy"])


class PadmePreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_bytes: int = Field(ge=0, le=10_485_760)


class PadmeEvalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    samples_per_type: int = Field(default=60, ge=10, le=500)
    seed: int = Field(default=42, ge=0, le=1_000_000)


@router.post("/padme/preview")
async def padme_preview_endpoint(
    body: PadmePreviewIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, int]:
    return preview_padme(body.raw_bytes)


@router.post("/padme/evaluate")
async def padme_evaluate_endpoint(
    body: PadmeEvalIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return evaluate_padding_leakage(samples_per_type=body.samples_per_type, seed=body.seed)
