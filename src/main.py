from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import JSONResponse
from middleware.auth_and_audit import get_current_user, verify_group, TokenValidationResult
from services.obo_token_manager import token_manager
from services.graph_api_client import graph_client
from services.audit_logger import audit_logger, AuditEventType
from tools.get_sharepoint_documents import get_sharepoint_documents
from tools.send_teams_message import send_teams_message
from app_config import Config
import logging
from typing import Dict, Any, Optional

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

try:
    Config.validate_required_config()
    logger.info("Required configuration validated successfully")

    missing_optional = Config.validate_optional_config()
    if missing_optional:
        logger.warning(f"Optional configuration missing: {', '.join(missing_optional)}")

except ValueError as e:
    logger.error(f"Configuration validation failed: {e}")
    raise

app = FastAPI(
    title="MCP Enterprise Guard",
    version="1.0.0",
    description="Azure AD On-Behalf-Of secured MCP server for Microsoft 365 integration"
)

@app.get("/health")
async def health():
    return {"status": "ok", "service": "MCP Enterprise Guard"}

@app.get("/protected", dependencies=[Depends(verify_group)])
async def protected_endpoint():
    return {"message": "Access granted to authorized user"}

# OBO Token Management Endpoints
@app.get("/api/token/stats")
async def get_token_stats(current_user: TokenValidationResult = Depends(get_current_user)):
    """Get OBO token cache statistics."""
    try:
        stats = token_manager.get_cache_stats()

        await audit_logger.log_event(
            event_type=AuditEventType.API_ACCESS,
            user_id=current_user.user_id,
            user_name=current_user.user_name,
            tenant_id=current_user.tenant_id,
            operation="GET_TOKEN_STATS",
            result="SUCCESS",
            resource="token_manager"
        )

        return stats
    except Exception as e:
        logger.error(f"Error getting token stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get token statistics")

@app.post("/api/token/clear-cache")
async def clear_token_cache(current_user: TokenValidationResult = Depends(get_current_user)):
    """Clear OBO token cache for current user."""
    try:
        cleared_count = token_manager.clear_cache(user_assertion=current_user.user_assertion)

        await audit_logger.log_event(
            event_type=AuditEventType.API_ACCESS,
            user_id=current_user.user_id,
            user_name=current_user.user_name,
            tenant_id=current_user.tenant_id,
            operation="CLEAR_TOKEN_CACHE",
            result="SUCCESS",
            resource="token_manager",
            details={"cleared_tokens": cleared_count}
        )

        return {"cleared_tokens": cleared_count}
    except Exception as e:
        logger.error(f"Error clearing token cache: {e}")
        raise HTTPException(status_code=500, detail="Failed to clear token cache")

# Microsoft Graph API Endpoints
@app.get("/api/graph/profile")
async def get_user_profile(current_user: TokenValidationResult = Depends(get_current_user)):
    """Get current user's Microsoft Graph profile."""
    try:
        profile = await graph_client.get_user_profile(current_user)

        await audit_logger.log_event(
            event_type=AuditEventType.DATA_ACCESS,
            user_id=current_user.user_id,
            user_name=current_user.user_name,
            tenant_id=current_user.tenant_id,
            operation="GET_USER_PROFILE",
            result="SUCCESS",
            resource="me/profile"
        )

        return profile
    except Exception as e:
        logger.error(f"Error getting user profile: {e}")
        raise HTTPException(status_code=500, detail="Failed to get user profile")

# SharePoint Integration Endpoints
@app.get("/api/sharepoint/documents")
async def list_sharepoint_documents(
    site_id: Optional[str] = None,
    site_url: Optional[str] = None,
    list_name: str = "Documents",
    folder_path: str = "",
    max_results: int = 100,
    current_user: TokenValidationResult = Depends(get_current_user)
):
    """List SharePoint documents with OBO authentication."""
    try:
        documents = await get_sharepoint_documents(
            user_context=current_user,
            site_id=site_id,
            site_url=site_url,
            list_name=list_name,
            folder_path=folder_path,
            max_results=max_results
        )
        return documents
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error listing SharePoint documents: {e}")
        raise HTTPException(status_code=500, detail="Failed to list SharePoint documents")

@app.get("/api/sharepoint/sites")
async def list_sharepoint_sites(current_user: TokenValidationResult = Depends(get_current_user)):
    """List SharePoint sites accessible to the user."""
    try:
        sites = await graph_client.list_sharepoint_sites(current_user)

        await audit_logger.log_event(
            event_type=AuditEventType.DATA_ACCESS,
            user_id=current_user.user_id,
            user_name=current_user.user_name,
            tenant_id=current_user.tenant_id,
            operation="LIST_SHAREPOINT_SITES",
            result="SUCCESS",
            resource="sites",
            details={"site_count": len(sites.get("value", []))}
        )

        return sites
    except Exception as e:
        logger.error(f"Error listing SharePoint sites: {e}")
        raise HTTPException(status_code=500, detail="Failed to list SharePoint sites")

# Teams Integration Endpoints
@app.get("/api/teams/list")
async def list_user_teams(current_user: TokenValidationResult = Depends(get_current_user)):
    """List Microsoft Teams the user is a member of."""
    try:
        teams = await graph_client.list_user_teams(current_user)

        await audit_logger.log_event(
            event_type=AuditEventType.DATA_ACCESS,
            user_id=current_user.user_id,
            user_name=current_user.user_name,
            tenant_id=current_user.tenant_id,
            operation="LIST_USER_TEAMS",
            result="SUCCESS",
            resource="me/joinedTeams",
            details={"team_count": len(teams.get("value", []))}
        )

        return teams
    except Exception as e:
        logger.error(f"Error listing user teams: {e}")
        raise HTTPException(status_code=500, detail="Failed to list user teams")

@app.post("/api/teams/send-message")
async def send_message_to_teams(
    team_id: str,
    channel_id: str,
    message: str,
    message_type: str = "text",
    current_user: TokenValidationResult = Depends(get_current_user)
):
    """Send message to Microsoft Teams channel."""
    try:
        result = await send_teams_message(
            user_context=current_user,
            team_id=team_id,
            channel_id=channel_id,
            message=message,
            message_type=message_type
        )
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error sending Teams message: {e}")
        raise HTTPException(status_code=500, detail="Failed to send Teams message")

# OneDrive Integration Endpoints
@app.get("/api/onedrive/files")
async def list_user_files(
    folder_path: str = "root",
    current_user: TokenValidationResult = Depends(get_current_user)
):
    """List files in user's OneDrive."""
    try:
        files = await graph_client.list_user_files(current_user, folder_path)

        await audit_logger.log_event(
            event_type=AuditEventType.DATA_ACCESS,
            user_id=current_user.user_id,
            user_name=current_user.user_name,
            tenant_id=current_user.tenant_id,
            operation="LIST_ONEDRIVE_FILES",
            result="SUCCESS",
            resource=f"me/drive/{folder_path}",
            details={"file_count": len(files.get("value", [])), "folder_path": folder_path}
        )

        return files
    except Exception as e:
        logger.error(f"Error listing OneDrive files: {e}")
        raise HTTPException(status_code=500, detail="Failed to list OneDrive files")

# Administrative Endpoints
@app.get("/api/admin/audit-stats")
async def get_audit_stats(current_user: TokenValidationResult = Depends(get_current_user)):
    """Get audit logging statistics (admin operation)."""
    try:
        # Check if user has admin role
        if "Admin" not in current_user.roles and "Global Administrator" not in current_user.roles:
            raise HTTPException(status_code=403, detail="Administrative access required")

        stats = audit_logger.get_audit_stats()
        return stats
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting audit stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get audit statistics")

# Error handling
@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail, "status_code": exc.status_code}
    )
