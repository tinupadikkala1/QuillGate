"""backend/app/routers/formal.py - Formal Protocol Verification (ProVerif) endpoints (R4)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from ..deps import get_current_user
from ..services.proverif_service import list_models, proverif_binary, read_model_source, run_model

router = APIRouter(prefix="/api/v1/assurance/formal", tags=["assurance"])


class RunFormalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model_id: str


@router.get("/models")
async def get_formal_models(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    binary = proverif_binary()
    return {
        "proverif_installed": binary is not None,
        "binary_path": binary,
        "models": list_models(),
    }


@router.get("/source/{model_id}")
async def get_formal_source(
    model_id: str,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return read_model_source(model_id)


@router.post("/run")
async def run_formal_model(
    body: RunFormalIn,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return run_model(body.model_id)
