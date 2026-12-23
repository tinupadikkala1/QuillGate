"""backend/pqdx_core/policy_rules.py - in-force policy selection and downgrade rules (5.0.11)."""
from dataclasses import dataclass

from .profiles import PROFILES


class PolicyError(Exception):
    """Raised when a policy transition or usage violates R-POL-1..8."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


@dataclass(frozen=True)
class Policy:
    """Immutable representation of a versioned crypto policy."""

    version: int
    effective_from: str
    allowed_profile_ids: tuple[int, ...]
    default_profile_id: int
    min_rank: int
    emergency_mode: bool


def policy_in_force(policies: list[Policy], at_iso: str) -> Policy:
    """Return the policy with the greatest version whose effective_from <= at_iso."""
    eligible = [p for p in policies if p.effective_from <= at_iso]
    if not eligible:
        raise PolicyError("POLICY_PROFILE_NOT_ALLOWED", f"no policy in force at {at_iso}")
    return max(eligible, key=lambda p: p.version)


def profile_allowed(policy: Policy, profile_id: int) -> bool:
    """Check whether `profile_id` is permitted by `policy`."""
    if profile_id not in PROFILES:
        return False
    return profile_id in policy.allowed_profile_ids and PROFILES[profile_id].rank >= policy.min_rank


def validate_new_policy(
    prev: Policy,
    new: Policy,
    *,
    enabled_profile_ids: set[int],
    allow_lowering: bool = False,
    confirm_text: str | None = None,
) -> bool:
    """Validate a new policy version against R-POL-1..R-POL-6.

    Returns True if this transition lowered min_rank (sets lowered_min_rank=1).
    """
    if new.version != prev.version + 1:
        raise PolicyError(
            "POLICY_VERSION_ORDER",
            f"expected version {prev.version + 1}, got {new.version}",
        )
    if not new.allowed_profile_ids:
        raise PolicyError("POLICY_PROFILE_NOT_ALLOWED", "allowed_profile_ids must be non-empty")
    for pid in new.allowed_profile_ids:
        if pid not in PROFILES or pid not in enabled_profile_ids:
            raise PolicyError("POLICY_PROFILE_NOT_ALLOWED", f"profile {pid} is not enabled")
        if PROFILES[pid].rank < new.min_rank:
            raise PolicyError(
                "POLICY_PROFILE_NOT_ALLOWED",
                f"profile {pid} rank {PROFILES[pid].rank} < min_rank {new.min_rank}",
            )
    if new.default_profile_id not in new.allowed_profile_ids:
        raise PolicyError(
            "POLICY_PROFILE_NOT_ALLOWED",
            "default_profile_id must be in allowed_profile_ids",
        )
    if new.emergency_mode:
        if 4 not in enabled_profile_ids:
            raise PolicyError("EMERGENCY_NOT_READY", "profile 4 (NONLATTICE) is not enabled")
        expected_allowed = (4, 5) if 5 in enabled_profile_ids else (4,)
        if tuple(sorted(set(new.allowed_profile_ids))) != expected_allowed:
            raise PolicyError(
                "POLICY_PROFILE_NOT_ALLOWED",
                f"emergency mode requires allowed={list(expected_allowed)}",
            )
        if new.min_rank != 50 or new.default_profile_id not in expected_allowed:
            raise PolicyError(
                "POLICY_PROFILE_NOT_ALLOWED",
                "emergency mode requires min_rank=50 and default in allowed",
            )
        if not prev.emergency_mode and confirm_text != "ACTIVATE LATTICE EMERGENCY MODE":
            raise PolicyError(
                "POLICY_CONFIRMATION_REQUIRED",
                "confirmation text must equal 'ACTIVATE LATTICE EMERGENCY MODE'",
            )

    lowered = new.min_rank < prev.min_rank
    if lowered and (not allow_lowering or confirm_text != "LOWER MINIMUM PROFILE"):
        raise PolicyError(
            "POLICY_LOWERING_FORBIDDEN",
            "lowering min_rank requires allow_lowering=True and confirm_text='LOWER MINIMUM PROFILE'",
        )
    return lowered
