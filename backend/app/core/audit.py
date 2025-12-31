"""
Audit Logging System - Comprehensive tracking of all sensitive operations.

Implements immutable audit trails for compliance and security monitoring.
"""

import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from sqlmodel import Column, Field, Session, SQLModel, create_engine, select


class AuditEventType(str, Enum):
    """Types of events to audit."""
    LOGIN_ATTEMPT = "login_attempt"
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    LOGOUT = "logout"
    TOKEN_REFRESH = "token_refresh"
    PASSWORD_CHANGE = "password_change"
    USER_CREATED = "user_created"
    USER_UPDATED = "user_updated"
    USER_DELETED = "user_deleted"
    ROLE_CHANGED = "role_changed"
    CLEARANCE_CHANGED = "clearance_changed"
    AI_CHAT = "ai_chat"
    AI_DOCUMENT_QA = "ai_document_qa"
    AI_REPORT_GENERATED = "ai_report_generated"
    DOCUMENT_ACCESSED = "document_accessed"
    DOCUMENT_UPLOADED = "document_uploaded"
    DATA_EXPORT = "data_export"
    RBAC_CHECK_FAILED = "rbac_check_failed"
    CLEARANCE_CHECK_FAILED = "clearance_check_failed"
    UNAUTHORIZED_ACCESS_ATTEMPT = "unauthorized_access_attempt"
    ADMIN_ACTION = "admin_action"
    SECURITY_INCIDENT = "security_incident"


class AuditLog(SQLModel, table=True):
    """Immutable audit log entry (append-only)."""
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: AuditEventType
    user_id: Optional[uuid.UUID] = Field(default=None, index=True)
    user_email: Optional[str] = Field(default=None, index=True)
    user_role: Optional[str] = None
    user_clearance: Optional[int] = None
    
    # Event details
    action: str = Field(index=True)  # e.g., "ai_chat", "document_access"
    resource_type: Optional[str] = None  # e.g., "document", "user", "report"
    resource_id: Optional[str] = None
    
    # RBAC context
    required_role: Optional[str] = None
    required_clearance: Optional[int] = None
    access_granted: bool
    
    # Request context
    request_method: Optional[str] = None
    request_path: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    
    # Response/Outcome
    status_code: Optional[int] = None
    error_message: Optional[str] = None
    
    # AI-specific fields
    ai_intent: Optional[str] = None
    ai_prompt_hash: Optional[str] = None  # Don't store actual prompts for privacy
    ai_policy_check_result: Optional[bool] = None
    
    # Additional context
    details: Optional[str] = None  # JSON string for additional context
    trace_id: str = Field(default_factory=lambda: str(uuid.uuid4()), index=True)
    
    # Immutability marker
    is_redacted: bool = False
    redaction_reason: Optional[str] = None


class AuditLogger:
    """Central audit logging service."""
    
    def __init__(self, session: Session):
        self.session = session
    
    def log_login_attempt(
        self,
        email: str,
        success: bool,
        ip_address: Optional[str] = None,
        error_message: Optional[str] = None,
    ) -> AuditLog:
        """Log login attempt."""
        event_type = AuditEventType.LOGIN_SUCCESS if success else AuditEventType.LOGIN_FAILURE
        
        audit_entry = AuditLog(
            event_type=event_type,
            user_email=email,
            action="user_login",
            access_granted=success,
            ip_address=ip_address,
            status_code=200 if success else 401,
            error_message=error_message,
        )
        self.session.add(audit_entry)
        self.session.commit()
        return audit_entry
    
    def log_token_refresh(
        self,
        user_id: uuid.UUID,
        user_email: str,
        ip_address: Optional[str] = None,
    ) -> AuditLog:
        """Log token refresh event."""
        audit_entry = AuditLog(
            event_type=AuditEventType.TOKEN_REFRESH,
            user_id=user_id,
            user_email=user_email,
            action="token_refresh",
            access_granted=True,
            ip_address=ip_address,
            status_code=200,
        )
        self.session.add(audit_entry)
        self.session.commit()
        return audit_entry
    
    def log_ai_operation(
        self,
        user_id: uuid.UUID,
        user_email: str,
        user_role: str,
        user_clearance: int,
        ai_intent: str,
        prompt_hash: str,
        policy_check_passed: bool,
        required_clearance: int,
        error_message: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> AuditLog:
        """Log AI orchestrator operation."""
        audit_entry = AuditLog(
            event_type=AuditEventType.AI_CHAT,
            user_id=user_id,
            user_email=user_email,
            user_role=user_role,
            user_clearance=user_clearance,
            action="ai_operation",
            resource_type="ai_request",
            ai_intent=ai_intent,
            ai_prompt_hash=prompt_hash,
            ai_policy_check_result=policy_check_passed,
            required_clearance=required_clearance,
            access_granted=policy_check_passed,
            error_message=error_message,
            ip_address=ip_address,
            status_code=200 if policy_check_passed else 403,
        )
        self.session.add(audit_entry)
        self.session.commit()
        return audit_entry
    
    def log_document_access(
        self,
        user_id: uuid.UUID,
        user_email: str,
        user_role: str,
        user_clearance: int,
        document_id: str,
        document_clearance: int,
        access_granted: bool,
        ip_address: Optional[str] = None,
    ) -> AuditLog:
        """Log document access attempt."""
        audit_entry = AuditLog(
            event_type=AuditEventType.DOCUMENT_ACCESSED,
            user_id=user_id,
            user_email=user_email,
            user_role=user_role,
            user_clearance=user_clearance,
            action="document_access",
            resource_type="document",
            resource_id=document_id,
            required_clearance=document_clearance,
            access_granted=access_granted,
            ip_address=ip_address,
            status_code=200 if access_granted else 403,
        )
        self.session.add(audit_entry)
        self.session.commit()
        return audit_entry
    
    def log_rbac_failure(
        self,
        user_id: Optional[uuid.UUID],
        user_email: Optional[str],
        user_role: Optional[str],
        user_clearance: Optional[int],
        required_role: Optional[str],
        required_clearance: Optional[int],
        action: str,
        ip_address: Optional[str] = None,
    ) -> AuditLog:
        """Log RBAC check failure."""
        audit_entry = AuditLog(
            event_type=AuditEventType.RBAC_CHECK_FAILED,
            user_id=user_id,
            user_email=user_email,
            user_role=user_role,
            user_clearance=user_clearance,
            action=action,
            required_role=required_role,
            required_clearance=required_clearance,
            access_granted=False,
            ip_address=ip_address,
            status_code=403,
            error_message="RBAC check failed",
        )
        self.session.add(audit_entry)
        self.session.commit()
        return audit_entry
    
    def log_security_incident(
        self,
        user_id: Optional[uuid.UUID],
        user_email: Optional[str],
        incident_type: str,
        details: dict,
        ip_address: Optional[str] = None,
    ) -> AuditLog:
        """Log security incident."""
        audit_entry = AuditLog(
            event_type=AuditEventType.SECURITY_INCIDENT,
            user_id=user_id,
            user_email=user_email,
            action=incident_type,
            access_granted=False,
            ip_address=ip_address,
            status_code=403,
            details=json.dumps(details),
        )
        self.session.add(audit_entry)
        self.session.commit()
        return audit_entry
    
    def get_audit_logs(
        self,
        user_id: Optional[uuid.UUID] = None,
        event_type: Optional[AuditEventType] = None,
        days_back: int = 30,
        limit: int = 100,
    ) -> list[AuditLog]:
        """Query audit logs (ADMIN only in production)."""
        statement = select(AuditLog)
        
        if user_id:
            statement = statement.where(AuditLog.user_id == user_id)
        
        if event_type:
            statement = statement.where(AuditLog.event_type == event_type)
        
        # Filter by date
        from datetime import timedelta
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=days_back)
        statement = statement.where(AuditLog.timestamp >= cutoff_date)
        
        statement = statement.order_by(AuditLog.timestamp.desc()).limit(limit)
        
        return self.session.exec(statement).all()
