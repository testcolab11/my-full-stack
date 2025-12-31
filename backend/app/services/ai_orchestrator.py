"""
AI Orchestrator Service.

Central service for AI operations with enforced security policies.
Implements the pattern: Intent Detection → Policy Check → Tool Execution
"""

import enum
from typing import Any, Callable, Optional

from pydantic import BaseModel, Field

from app.core.rbac import ClearanceLevel, Permission, Role, has_permission


class IntentType(str, enum.Enum):
    """Detected user intent types."""
    CHAT = "chat"
    DOCUMENT_QA = "document_qa"
    REPORT_GENERATION = "report_generation"
    TASK_MANAGEMENT = "task_management"
    CHECKLIST = "checklist"
    SUMMARIZATION = "summarization"


class AIRequest(BaseModel):
    """Request for AI orchestrator."""
    intent: IntentType
    prompt: str
    context: Optional[dict[str, Any]] = None
    user_id: str
    user_role: Role
    user_clearance: ClearanceLevel
    data_clearance: Optional[ClearanceLevel] = Field(
        default=ClearanceLevel.UNCLASSIFIED
    )


class AIResponse(BaseModel):
    """Response from AI orchestrator."""
    success: bool
    content: Optional[str] = None
    error: Optional[str] = None
    disclaimer: str = "⚠️ This response is advisory only and requires human verification."


class AIPolicy(BaseModel):
    """Policy enforcement rule."""
    intent: IntentType
    required_permission: Permission
    allowed_roles: list[Role]
    max_clearance: ClearanceLevel


class AITool:
    """Base class for AI tools."""
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description

    async def execute(self, **kwargs) -> dict[str, Any]:
        """Execute the tool. Override in subclasses."""
        raise NotImplementedError


class AIOrchestrator:
    """
    Central AI Orchestrator for secure AI operations.

    Enforces:
    - Intent detection
    - Policy checks
    - Tool execution
    - Advisory-only responses with disclaimers
    """

    def __init__(self):
        self.tools: dict[str, AITool] = {}
        self.policies: list[AIPolicy] = self._init_policies()

    def _init_policies(self) -> list[AIPolicy]:
        """Initialize default security policies."""
        return [
            AIPolicy(
                intent=IntentType.CHAT,
                required_permission=Permission.CHAT,
                allowed_roles=[
                    Role.ADMIN,
                    Role.COMMANDER,
                    Role.ANALYST,
                    Role.OPERATOR,
                    Role.TRAINING,
                ],
                max_clearance=ClearanceLevel.TOP_SECRET,
            ),
            AIPolicy(
                intent=IntentType.DOCUMENT_QA,
                required_permission=Permission.DOC_QA,
                allowed_roles=[
                    Role.ADMIN,
                    Role.COMMANDER,
                    Role.ANALYST,
                    Role.OPERATOR,
                    Role.TRAINING,
                ],
                max_clearance=ClearanceLevel.TOP_SECRET,
            ),
            AIPolicy(
                intent=IntentType.REPORT_GENERATION,
                required_permission=Permission.REPORTS,
                allowed_roles=[Role.ADMIN, Role.COMMANDER, Role.ANALYST],
                max_clearance=ClearanceLevel.TOP_SECRET,
            ),
            AIPolicy(
                intent=IntentType.TASK_MANAGEMENT,
                required_permission=Permission.TASKS,
                allowed_roles=[
                    Role.ADMIN,
                    Role.COMMANDER,
                    Role.ANALYST,
                    Role.OPERATOR,
                    Role.TRAINING,
                ],
                max_clearance=ClearanceLevel.TOP_SECRET,
            ),
        ]

    def register_tool(self, tool: AITool) -> None:
        """Register an AI tool."""
        self.tools[tool.name] = tool

    async def process(self, request: AIRequest) -> AIResponse:
        """
        Process an AI request with full policy enforcement.

        Flow:
        1. Detect intent ✓
        2. Check policy and RBAC
        3. Execute appropriate tool
        4. Return advisory response with disclaimer
        """
        # Step 1: Intent is already detected (passed in request)
        intent = request.intent

        # Step 2: Policy Check
        policy_check = self._check_policy(request)
        if not policy_check["allowed"]:
            return AIResponse(
                success=False,
                error=policy_check["reason"],
                disclaimer=self._get_disclaimer(request),
            )

        # Step 3: Execute tool (placeholder for actual LLM integration)
        try:
            # In a real implementation, this would call an LLM service
            # with the enforced policy boundaries
            result = await self._execute_tool(request)
            return AIResponse(
                success=True,
                content=result,
                disclaimer=self._get_disclaimer(request),
            )
        except Exception as e:
            return AIResponse(
                success=False,
                error=f"Tool execution failed: {str(e)}",
                disclaimer=self._get_disclaimer(request),
            )

    def _check_policy(self, request: AIRequest) -> dict[str, Any]:
        """Check if request satisfies security policies."""
        # Find applicable policy
        policy = next(
            (p for p in self.policies if p.intent == request.intent), None
        )

        if not policy:
            return {
                "allowed": False,
                "reason": f"No policy found for intent: {request.intent}",
            }

        # Check role
        if request.user_role not in policy.allowed_roles:
            return {
                "allowed": False,
                "reason": f"Role {request.user_role} not authorized for {request.intent}",
            }

        # Check clearance
        if request.user_clearance < request.data_clearance:
            return {
                "allowed": False,
                "reason": f"Clearance {request.user_clearance.name} insufficient for data clearance {request.data_clearance.name}",
            }

        # Check RBAC permission
        has_perm = has_permission(
            request.user_role,
            request.user_clearance,
            policy.required_permission,
            request.data_clearance,
        )

        if not has_perm:
            return {
                "allowed": False,
                "reason": f"RBAC permission denied for {policy.required_permission}",
            }

        return {"allowed": True}

    async def _execute_tool(self, request: AIRequest) -> str:
        """Execute the appropriate tool for the request."""
        # Placeholder implementation
        # In production, this would interface with an LLM provider
        # (OpenAI, Azure, local model, etc.)
        return (
            f"[AI Response] User {request.user_id} requested: {request.prompt[:100]}..."
        )

    def _get_disclaimer(self, request: AIRequest) -> str:
        """Generate advisory disclaimer."""
        return "⚠️ This response is advisory only and requires human verification."

    def validate_request(self, request: AIRequest) -> tuple[bool, Optional[str]]:
        """Validate an AI request before processing."""
        # Check clearance >= data clearance
        if request.user_clearance < request.data_clearance:
            return (
                False,
                "User clearance insufficient for requested data access.",
            )

        # Check no upward access
        if request.user_clearance < request.data_clearance:
            return False, "No upward access permitted."

        return True, None


# Global orchestrator instance
orchestrator = AIOrchestrator()
