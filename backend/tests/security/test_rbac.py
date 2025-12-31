"""
RBAC and Security Tests - Comprehensive test suite for access control.

Tests role-based access control, clearance enforcement, and policy checks.
"""

import pytest
import uuid
from datetime import datetime, timedelta, timezone

from app.core.rbac import (
    ClearanceLevel,
    Permission,
    Role,
    has_permission,
    redact_sensitive_data,
)
from app.services.ai_orchestrator import (
    AIOrchestrator,
    AIRequest,
    IntentType,
)


class TestRBACSystem:
    """Test RBAC enforcement."""
    
    def test_admin_has_all_permissions(self):
        """Admin should have access to all clearance levels."""
        assert has_permission(
            Role.ADMIN,
            ClearanceLevel.TOP_SECRET,
            Permission.CHAT,
            ClearanceLevel.TOP_SECRET,
        )
        assert has_permission(
            Role.ADMIN,
            ClearanceLevel.TOP_SECRET,
            Permission.REPORTS,
            ClearanceLevel.TOP_SECRET,
        )
    
    def test_commander_limited_to_secret(self):
        """Commander should not access TOP_SECRET."""
        assert has_permission(
            Role.COMMANDER,
            ClearanceLevel.SECRET,
            Permission.CHAT,
            ClearanceLevel.SECRET,
        )
        assert not has_permission(
            Role.COMMANDER,
            ClearanceLevel.SECRET,
            Permission.CHAT,
            ClearanceLevel.TOP_SECRET,
        )
    
    def test_analyst_limited_to_confidential(self):
        """Analyst should not access SECRET or above."""
        assert has_permission(
            Role.ANALYST,
            ClearanceLevel.CONFIDENTIAL,
            Permission.CHAT,
            ClearanceLevel.CONFIDENTIAL,
        )
        assert not has_permission(
            Role.ANALYST,
            ClearanceLevel.CONFIDENTIAL,
            Permission.CHAT,
            ClearanceLevel.SECRET,
        )
    
    def test_operator_limited_to_restricted(self):
        """Operator should only access UNCLASSIFIED and RESTRICTED."""
        assert has_permission(
            Role.OPERATOR,
            ClearanceLevel.RESTRICTED,
            Permission.CHAT,
            ClearanceLevel.RESTRICTED,
        )
        assert not has_permission(
            Role.OPERATOR,
            ClearanceLevel.RESTRICTED,
            Permission.CHAT,
            ClearanceLevel.CONFIDENTIAL,
        )
    
    def test_view_only_unclassified_only(self):
        """VIEW_ONLY should only access UNCLASSIFIED."""
        assert has_permission(
            Role.VIEW_ONLY,
            ClearanceLevel.UNCLASSIFIED,
            Permission.CHAT,
            ClearanceLevel.UNCLASSIFIED,
        )
        assert not has_permission(
            Role.VIEW_ONLY,
            ClearanceLevel.UNCLASSIFIED,
            Permission.CHAT,
            ClearanceLevel.RESTRICTED,
        )
    
    def test_clearance_overrides_role(self):
        """Clearance level should always override role."""
        # Commander with lower clearance than data
        assert not has_permission(
            Role.COMMANDER,
            ClearanceLevel.RESTRICTED,  # Low clearance
            Permission.CHAT,
            ClearanceLevel.SECRET,  # High data clearance
        )
    
    def test_no_upward_access(self):
        """Users should never access data above their clearance."""
        for role in [Role.ADMIN, Role.COMMANDER, Role.ANALYST, Role.OPERATOR]:
            assert not has_permission(
                role,
                ClearanceLevel.UNCLASSIFIED,
                Permission.CHAT,
                ClearanceLevel.TOP_SECRET,
            )
    
    def test_report_generation_role_restriction(self):
        """Only ADMIN, COMMANDER, ANALYST can generate reports."""
        # ADMIN can
        assert has_permission(
            Role.ADMIN,
            ClearanceLevel.UNCLASSIFIED,
            Permission.REPORTS,
            ClearanceLevel.UNCLASSIFIED,
        )
        # OPERATOR cannot
        assert not has_permission(
            Role.OPERATOR,
            ClearanceLevel.UNCLASSIFIED,
            Permission.REPORTS,
            ClearanceLevel.UNCLASSIFIED,
        )


class TestDataRedaction:
    """Test sensitive data redaction."""
    
    def test_redact_above_clearance(self):
        """Data above user clearance should be redacted."""
        data = {
            "name": "John Doe",
            "email": "john@example.com",
            "secret_info": "classified",
        }
        
        field_clearance = {
            "name": ClearanceLevel.UNCLASSIFIED,
            "email": ClearanceLevel.UNCLASSIFIED,
            "secret_info": ClearanceLevel.SECRET,
        }
        
        redacted = redact_sensitive_data(
            data,
            ClearanceLevel.UNCLASSIFIED,
            field_clearance,
        )
        
        assert redacted["name"] == "John Doe"
        assert redacted["email"] == "john@example.com"
        assert "REDACTED" in redacted["secret_info"]
    
    def test_no_redaction_sufficient_clearance(self):
        """Data within clearance should not be redacted."""
        data = {
            "public": "info",
            "secret": "classified",
        }
        
        field_clearance = {
            "public": ClearanceLevel.UNCLASSIFIED,
            "secret": ClearanceLevel.SECRET,
        }
        
        redacted = redact_sensitive_data(
            data,
            ClearanceLevel.TOP_SECRET,
            field_clearance,
        )
        
        assert redacted["public"] == "info"
        assert redacted["secret"] == "classified"


class TestAIOrchestratorPolicy:
    """Test AI Orchestrator policy enforcement."""
    
    @pytest.mark.asyncio
    async def test_admin_chat_access(self):
        """Admin should access all AI chat operations."""
        orchestrator = AIOrchestrator()
        
        request = AIRequest(
            intent=IntentType.CHAT,
            prompt="Hello",
            user_id="admin-123",
            user_role=Role.ADMIN,
            user_clearance=ClearanceLevel.TOP_SECRET,
            data_clearance=ClearanceLevel.TOP_SECRET,
        )
        
        response = await orchestrator.process(request)
        assert response.success
        assert "advisory only" in response.disclaimer
    
    @pytest.mark.asyncio
    async def test_view_only_no_report_access(self):
        """VIEW_ONLY should not generate reports."""
        orchestrator = AIOrchestrator()
        
        request = AIRequest(
            intent=IntentType.REPORT_GENERATION,
            prompt="Generate report",
            user_id="view-123",
            user_role=Role.VIEW_ONLY,
            user_clearance=ClearanceLevel.UNCLASSIFIED,
        )
        
        response = await orchestrator.process(request)
        assert not response.success
        assert response.error is not None
    
    @pytest.mark.asyncio
    async def test_clearance_check_denied(self):
        """Request should fail if clearance insufficient."""
        orchestrator = AIOrchestrator()
        
        request = AIRequest(
            intent=IntentType.DOCUMENT_QA,
            prompt="What is in this document?",
            user_id="analyst-123",
            user_role=Role.ANALYST,
            user_clearance=ClearanceLevel.CONFIDENTIAL,
            data_clearance=ClearanceLevel.SECRET,  # Above analyst clearance
        )
        
        response = await orchestrator.process(request)
        assert not response.success
    
    @pytest.mark.asyncio
    async def test_disclaimer_always_included(self):
        """All responses should include advisory disclaimer."""
        orchestrator = AIOrchestrator()
        
        # Success case
        request = AIRequest(
            intent=IntentType.CHAT,
            prompt="Hello",
            user_id="user-123",
            user_role=Role.OPERATOR,
            user_clearance=ClearanceLevel.RESTRICTED,
        )
        
        response = await orchestrator.process(request)
        assert "advisory only" in response.disclaimer
        
        # Failure case
        request2 = AIRequest(
            intent=IntentType.REPORT_GENERATION,
            prompt="Generate report",
            user_id="operator-123",
            user_role=Role.OPERATOR,
            user_clearance=ClearanceLevel.RESTRICTED,
        )
        
        response2 = await orchestrator.process(request2)
        assert "advisory only" in response2.disclaimer


class TestIntentBasedAccess:
    """Test intent-based security policies."""
    
    @pytest.mark.asyncio
    async def test_chat_intent_access_matrix(self):
        """Test CHAT intent follows role access matrix."""
        orchestrator = AIOrchestrator()
        
        # TRAINING role can access CHAT
        request = AIRequest(
            intent=IntentType.CHAT,
            prompt="Test",
            user_id="training-123",
            user_role=Role.TRAINING,
            user_clearance=ClearanceLevel.RESTRICTED,
        )
        
        response = await orchestrator.process(request)
        assert response.success
    
    @pytest.mark.asyncio
    async def test_report_intent_restricted_roles(self):
        """Test REPORT_GENERATION intent restricted to specific roles."""
        orchestrator = AIOrchestrator()
        
        # OPERATOR should not generate reports
        request = AIRequest(
            intent=IntentType.REPORT_GENERATION,
            prompt="Generate report",
            user_id="operator-123",
            user_role=Role.OPERATOR,
            user_clearance=ClearanceLevel.RESTRICTED,
        )
        
        response = await orchestrator.process(request)
        assert not response.success


class TestAccessControlEdgeCases:
    """Test edge cases and boundary conditions."""
    
    def test_boundary_clearance_levels(self):
        """Test exact boundary conditions."""
        # Exact match should pass
        assert has_permission(
            Role.ANALYST,
            ClearanceLevel.CONFIDENTIAL,
            Permission.CHAT,
            ClearanceLevel.CONFIDENTIAL,
        )
    
    def test_multiple_permissions_per_role(self):
        """Test roles have correct permission sets."""
        # ANALYST should have multiple permissions
        assert has_permission(
            Role.ANALYST,
            ClearanceLevel.CONFIDENTIAL,
            Permission.CHAT,
            ClearanceLevel.CONFIDENTIAL,
        )
        assert has_permission(
            Role.ANALYST,
            ClearanceLevel.CONFIDENTIAL,
            Permission.DOC_QA,
            ClearanceLevel.CONFIDENTIAL,
        )
        assert has_permission(
            Role.ANALYST,
            ClearanceLevel.CONFIDENTIAL,
            Permission.REPORTS,
            ClearanceLevel.CONFIDENTIAL,
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
