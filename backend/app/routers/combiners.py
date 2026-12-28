"""backend/app/routers/combiners.py - Hybrid KEM Combiner Lab & Attack Simulator endpoints (R1)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.combiners import DEFAULT_COMBINER, benchmark_combiners, list_combiners
from pqdx_core.profiles import get_profile, is_profile_enabled

from ..deps import get_current_user, get_registry
from ..core.errors import ApiError

router = APIRouter(prefix="/api/v1/combiners", tags=["combiners"])


class SimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile_id: int = Field(default=3, ge=1, le=7)
    iterations: int = Field(default=100, ge=10, le=1000)


@router.get("")
async def get_combiners(
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    return {
        "default_combiner": DEFAULT_COMBINER,
        "items": list_combiners(),
    }


@router.post("/simulate")
async def simulate_combiners(
    body: SimulateRequest,
    user: dict[str, Any] = Depends(get_current_user),
    reg: AlgorithmRegistry = Depends(get_registry),
) -> dict[str, Any]:
    ek, es = reg.enabled_kem_names(), reg.enabled_sig_names()
    enabled, reason = is_profile_enabled(body.profile_id, ek, es)
    if not enabled:
        raise ApiError("PROFILE_NOT_AVAILABLE", f"Profile {body.profile_id} unavailable: {reason}")
    profile = get_profile(body.profile_id)
    shared_secrets: list[bytes] = []
    ciphertexts: list[bytes] = []
    public_keys: list[bytes] = []
    for alg in profile.kem:
        kem = reg.get_kem(alg)
        pk, _sk = kem.keygen()
        ct, ss = kem.encaps(pk)
        public_keys.append(pk)
        ciphertexts.append(ct)
        shared_secrets.append(ss)
    results = benchmark_combiners(
        profile.name,
        profile.kem,
        shared_secrets,
        ciphertexts,
        public_keys,
        iterations=body.iterations,
    )
    return {
        "profile_id": body.profile_id,
        "profile_name": profile.name,
        "kem_algorithms": list(profile.kem),
        "total_kem_ct_bytes": sum(len(c) for c in ciphertexts),
        "total_kem_pk_bytes": sum(len(p) for p in public_keys),
        "iterations": body.iterations,
        "results": results,
    }
