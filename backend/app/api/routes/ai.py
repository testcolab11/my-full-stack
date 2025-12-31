"""
AI Assistant Router - Endpoints for AI orchestrator functionality.

Implements secure AI assistant operations with RBAC and clearance enforcement.
"""

from fastapi import APIRouter, HTTPException, status

from app.api.deps import CurrentUser
from app.core.rbac import ClearanceLevel, Permission, Role
from app.services.ai_orchestrator import AIRequest, IntentType, orchestrator

router = APIRouter(prefix="/ai", tags=["ai"])


@router.post("/chat")
async def ai_chat(
    current_user: CurrentUser,
    prompt: str,
) -> dict:
    """
    Chat with the AI assistant (advisory-only).

    ⚠️ This response is advisory only and requires human verification.
    """
    request = AIRequest(
        intent=IntentType.CHAT,
        prompt=prompt,
        user_id=str(current_user.id),
        user_role=Role(current_user.role),
        user_clearance=ClearanceLevel(current_user.clearance_level),
    )

    response = await orchestrator.process(request)
    return {
        "success": response.success,
        "content": response.content,
        "error": response.error,
        "disclaimer": response.disclaimer,
    }


@router.post("/document-qa")
async def ai_document_qa(
    current_user: CurrentUser,
    document_id: str,
    question: str,
) -> dict:
    """
    Ask questions about documents with RBAC enforcement.

    ⚠️ This response is advisory only and requires human verification.
    """
    request = AIRequest(
        intent=IntentType.DOCUMENT_QA,
        prompt=question,
        context={"document_id": document_id},
        user_id=str(current_user.id),
        user_role=Role(current_user.role),
        user_clearance=ClearanceLevel(current_user.clearance_level),
    )

    response = await orchestrator.process(request)
    return {
        "success": response.success,
        "content": response.content,
        "error": response.error,
        "disclaimer": response.disclaimer,
    }


@router.post("/generate-report")
async def ai_generate_report(
    current_user: CurrentUser,
    report_type: str,
    data: dict,
) -> dict:
    """
    Generate reports with clearance-based filtering.

    ⚠️ This response is advisory only and requires human verification.
    """
    # Only commander and analyst roles can generate reports
    if current_user.role not in ["admin", "commander", "analyst"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to generate reports",
        )

    request = AIRequest(
        intent=IntentType.REPORT_GENERATION,
        prompt=f"Generate {report_type} report",
        context={"report_type": report_type, "data": data},
        user_id=str(current_user.id),
        user_role=Role(current_user.role),
        user_clearance=ClearanceLevel(current_user.clearance_level),
    )

    response = await orchestrator.process(request)
    return {
        "success": response.success,
        "content": response.content,
        "error": response.error,
        "disclaimer": response.disclaimer,
    }


@router.get("/rbac-info")
async def get_rbac_info(current_user: CurrentUser) -> dict:
    """
    Get current user's RBAC information.
    """
    return {
        "user_id": str(current_user.id),
        "email": current_user.email,
        "role": current_user.role,
        "clearance_level": current_user.clearance_level,
        "is_superuser": current_user.is_superuser,
        "disclaimer": "⚠️ This information is for advisory purposes only.",
    }
