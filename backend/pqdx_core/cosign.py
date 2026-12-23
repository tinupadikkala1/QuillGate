"""backend/pqdx_core/cosign.py - t-of-n institutional co-signing threshold evaluation (A3)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class VerifiedCosig:
    officer_user_id: str
    officer_role: str
    approval_policy_id: str


@dataclass(frozen=True)
class ThresholdResult:
    ok: bool
    distinct_roles: int
    required: int
    reasons: tuple[str, ...]  # duplicate_officer, role_not_allowed, wrong_policy, threshold_not_met


def evaluate_threshold(approval: dict[str, object], cosigs: list[VerifiedCosig]) -> ThresholdResult:
    """Evaluate whether verified officer cosignatures meet the t-of-n distinct-role rule.

    Each officer and each role counts at most once. Any duplicate_officer, wrong_policy,
    or role_not_allowed is recorded in reasons.
    """
    reasons: list[str] = []
    seen_officers: set[str] = set()
    roles: set[str] = set()
    allowed_raw = approval["allowed_roles"]
    required = int(approval["threshold_t"])  # type: ignore[call-overload]
    allowed = set(allowed_raw)  # type: ignore[arg-type]
    policy_id = approval["policy_id"]
    for c in cosigs:
        if c.officer_user_id in seen_officers:
            reasons.append("duplicate_officer")
            continue
        seen_officers.add(c.officer_user_id)
        if c.approval_policy_id != policy_id:
            reasons.append("wrong_policy")
            continue
        if c.officer_role not in allowed:
            reasons.append("role_not_allowed")
            continue
        roles.add(c.officer_role)
    ok = len(roles) >= required
    if not ok:
        reasons.append("threshold_not_met")
    return ThresholdResult(ok, len(roles), required, tuple(dict.fromkeys(reasons)))
