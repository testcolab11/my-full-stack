"""
Role-Based Access Control (RBAC) system.

Implements the clearance-based security model defined in rules_Copilot.txt.
"""

import enum
from typing import Optional

from sqlmodel import Session

from app.models import User


class ClearanceLevel(int, enum.Enum):
    """Classification levels for data access."""
    UNCLASSIFIED = 1
    RESTRICTED = 2
    CONFIDENTIAL = 3
    SECRET = 4
    TOP_SECRET = 5


class Role(str, enum.Enum):
    """User roles with access control."""
    ADMIN = "admin"
    COMMANDER = "commander"
    ANALYST = "analyst"
    OPERATOR = "operator"
    TRAINING = "training"
    VIEW_ONLY = "view_only"


class Permission(str, enum.Enum):
    """Action permissions."""
    CHAT = "chat"
    DOC_QA = "doc_qa"
    REPORTS = "reports"
    TASKS = "tasks"
    ADMIN = "admin"


# RBAC Access Matrix
# Based on rules_Copilot.txt security model
RBAC_MATRIX = {
    Role.ADMIN: {
        Permission.CHAT: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
            ClearanceLevel.TOP_SECRET,
        ],
        Permission.DOC_QA: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
            ClearanceLevel.TOP_SECRET,
        ],
        Permission.REPORTS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
            ClearanceLevel.TOP_SECRET,
        ],
        Permission.TASKS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
            ClearanceLevel.TOP_SECRET,
        ],
        Permission.ADMIN: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
            ClearanceLevel.TOP_SECRET,
        ],
    },
    Role.COMMANDER: {
        Permission.CHAT: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
        ],
        Permission.DOC_QA: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
        ],
        Permission.REPORTS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
        ],
        Permission.TASKS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
            ClearanceLevel.SECRET,
        ],
    },
    Role.ANALYST: {
        Permission.CHAT: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
        ],
        Permission.DOC_QA: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
        ],
        Permission.REPORTS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
        ],
        Permission.TASKS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
            ClearanceLevel.CONFIDENTIAL,
        ],  # Limited/Filtered
    },
    Role.OPERATOR: {
        Permission.CHAT: [ClearanceLevel.UNCLASSIFIED, ClearanceLevel.RESTRICTED],
        Permission.DOC_QA: [ClearanceLevel.UNCLASSIFIED, ClearanceLevel.RESTRICTED],
        # Operators are not allowed to generate reports per policy
        Permission.TASKS: [ClearanceLevel.UNCLASSIFIED, ClearanceLevel.RESTRICTED],
    },
    Role.TRAINING: {
        Permission.CHAT: [ClearanceLevel.UNCLASSIFIED, ClearanceLevel.RESTRICTED],
        Permission.DOC_QA: [ClearanceLevel.UNCLASSIFIED, ClearanceLevel.RESTRICTED],
        # Training role cannot generate reports
        Permission.TASKS: [
            ClearanceLevel.UNCLASSIFIED,
            ClearanceLevel.RESTRICTED,
        ],  # Limited/Filtered
    },
    Role.VIEW_ONLY: {
        Permission.CHAT: [ClearanceLevel.UNCLASSIFIED],
        Permission.DOC_QA: [ClearanceLevel.UNCLASSIFIED],
    },
}


def has_permission(
    user_role: Role,
    user_clearance: ClearanceLevel,
    permission: Permission,
    data_clearance: ClearanceLevel,
) -> bool:
    """
    Check if a user has permission to access data.

    RULES:
    - Clearance ALWAYS overrides role
    - No upward access ever

    Args:
        user_role: The user's role
        user_clearance: The user's clearance level
        permission: The action permission being requested
        data_clearance: The classification of the data being accessed

    Returns:
        True if the user has permission, False otherwise
    """
    # Clearance ALWAYS overrides role
    if user_clearance < data_clearance:
        return False

    # Check role-based permission
    if user_role not in RBAC_MATRIX:
        return False

    role_permissions = RBAC_MATRIX[user_role]
    if permission not in role_permissions:
        return False

    allowed_clearances = role_permissions[permission]
    return data_clearance in allowed_clearances


def redact_sensitive_data(
    data: dict, user_clearance: ClearanceLevel, field_clearance_map: dict
) -> dict:
    """
    Auto-redact data based on user clearance level.

    Args:
        data: The data to redact
        user_clearance: The user's clearance level
        field_clearance_map: Map of field names to their clearance requirements

    Returns:
        Redacted data dictionary
    """
    redacted = {}
    for field, value in data.items():
        required_clearance = field_clearance_map.get(field, ClearanceLevel.UNCLASSIFIED)
        if user_clearance >= required_clearance:
            redacted[field] = value
        else:
            redacted[field] = f"[REDACTED - CLEARANCE {required_clearance.name} REQUIRED]"
    return redacted
