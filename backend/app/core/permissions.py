"""backend/app/core/permissions.py - RBAC permission codes and role matrix (section 1.3)."""

ALL_PERMISSIONS: frozenset[str] = frozenset(
    {
        "institution.register",
        "institution.review",
        "institution.view_all",
        "send_permission.manage",
        "user.manage_own",
        "user.manage_all",
        "key.view_directory",
        "key.manage_own",
        "key.unlock_own",
        "key.admin",
        "doc.upload",
        "doc.send",
        "doc.view_box",
        "doc.recipient_actions",
        "doc.revoke",
        "approval.policy_manage",
        "approval.sign",
        "receipt.sign",
        "policy.view",
        "policy.manage",
        "archive.view",
        "archive.seal",
        "bundle.export",
        "migration.run",
        "batch.issue",
        "record.issue",
        "disclosure.export",
        "tlog.view",
        "tlog.monitor",
        "tlog.attack_sim",
        "audit.view_own",
        "audit.view_all",
        "audit.verify",
        "audit.seal",
        "benchmark.view",
        "benchmark.run",
        "securitytest.run",
        "risk.view",
        "risk.manage",
        "cbom.export",
        "alerts.view_own",
        "admin.demo_tools",
    }
)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "platform_admin": frozenset(
        {
            "institution.review",
            "institution.view_all",
            "send_permission.manage",
            "user.manage_own",
            "user.manage_all",
            "key.view_directory",
            "key.manage_own",
            "key.unlock_own",
            "key.admin",
            "doc.view_box",
            "doc.revoke",
            "policy.view",
            "policy.manage",
            "archive.view",
            "archive.seal",
            "bundle.export",
            "tlog.view",
            "tlog.monitor",
            "tlog.attack_sim",
            "audit.view_own",
            "audit.view_all",
            "audit.verify",
            "audit.seal",
            "benchmark.view",
            "benchmark.run",
            "securitytest.run",
            "risk.view",
            "risk.manage",
            "cbom.export",
            "alerts.view_own",
            "admin.demo_tools",
        }
    ),
    "inst_admin": frozenset(
        {
            "user.manage_own",
            "key.view_directory",
            "key.manage_own",
            "key.unlock_own",
            "doc.upload",
            "doc.send",
            "doc.view_box",
            "doc.recipient_actions",
            "doc.revoke",
            "approval.policy_manage",
            "receipt.sign",
            "policy.view",
            "archive.view",
            "archive.seal",
            "bundle.export",
            "migration.run",
            "batch.issue",
            "record.issue",
            "disclosure.export",
            "tlog.view",
            "tlog.monitor",
            "audit.view_own",
            "audit.verify",
            "benchmark.view",
            "risk.view",
            "cbom.export",
            "alerts.view_own",
        }
    ),
    "officer": frozenset(
        {
            "key.view_directory",
            "key.unlock_own",
            "doc.view_box",
            "approval.sign",
            "policy.view",
            "archive.view",
            "tlog.view",
            "benchmark.view",
            "risk.view",
            "alerts.view_own",
        }
    ),
    "staff": frozenset(
        {
            "key.view_directory",
            "key.unlock_own",
            "doc.upload",
            "doc.send",
            "doc.view_box",
            "doc.recipient_actions",
            "doc.revoke",
            "receipt.sign",
            "policy.view",
            "archive.view",
            "bundle.export",
            "batch.issue",
            "record.issue",
            "disclosure.export",
            "tlog.view",
            "benchmark.view",
            "risk.view",
            "alerts.view_own",
        }
    ),
    "auditor": frozenset(
        {
            "key.view_directory",
            "doc.view_box",
            "policy.view",
            "archive.view",
            "bundle.export",
            "tlog.view",
            "tlog.monitor",
            "audit.view_own",
            "audit.verify",
            "benchmark.view",
            "risk.view",
            "cbom.export",
            "alerts.view_own",
        }
    ),
}


def has_permission(role: str, permission: str) -> bool:
    """Return True if `role` holds `permission`; raises ValueError on unknown permission."""
    if permission not in ALL_PERMISSIONS:
        raise ValueError(f"unknown permission: {permission}")
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def permissions_for_role(role: str) -> list[str]:
    """Return sorted list of permission codes granted to `role`."""
    return sorted(ROLE_PERMISSIONS.get(role, frozenset()))
