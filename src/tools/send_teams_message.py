"""
Secure Microsoft Teams Message Sending with Azure AD OBO Authentication

Provides authenticated access to send messages to Teams channels using On-Behalf-Of tokens.
"""

import logging
from typing import Dict, Any, Optional
from fastapi import HTTPException
from services.graph_api_client import graph_client, GraphAPIError
from services.audit_logger import audit_logger, AuditEventType
from middleware.auth_and_audit import TokenValidationResult

logger = logging.getLogger(__name__)

async def send_teams_message(
    user_context: TokenValidationResult,
    team_id: str,
    channel_id: str,
    message: str,
    message_type: str = "text"
) -> Dict[str, Any]:
    """
    Send message to Microsoft Teams channel using OBO authentication.

    Args:
        user_context: Validated user token context
        team_id: Microsoft Teams team ID
        channel_id: Teams channel ID
        message: Message content to send
        message_type: Message format ("text" or "html")

    Returns:
        Dictionary containing message details and status

    Raises:
        HTTPException: If sending fails or user lacks permissions
    """
    try:
        # Validate parameters
        if not team_id or not channel_id or not message:
            raise HTTPException(
                status_code=400,
                detail="team_id, channel_id, and message are required"
            )

        if len(message) > 28000:  # Teams message limit
            raise HTTPException(
                status_code=400,
                detail="Message exceeds maximum length of 28,000 characters"
            )

        # Prepare message data
        message_data = {
            "body": {
                "contentType": message_type,
                "content": message
            }
        }

        # Send message via Graph API
        endpoint = f"teams/{team_id}/channels/{channel_id}/messages"
        response = await graph_client._make_request(
            "POST",
            endpoint,
            user_context,
            "https://graph.microsoft.com/ChannelMessage.Send",
            data=message_data
        )

        # Audit successful message send
        await audit_logger.log_event(
            event_type=AuditEventType.API_ACCESS,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="SEND_TEAMS_MESSAGE",
            result="SUCCESS",
            resource=f"teams/{team_id}/channels/{channel_id}",
            details={
                "team_id": team_id,
                "channel_id": channel_id,
                "message_length": len(message),
                "message_type": message_type,
                "message_id": response.get("id")
            }
        )

        logger.info(f"Teams message sent successfully by user {user_context.user_name} to team {team_id}")

        return {
            "success": True,
            "message_id": response.get("id"),
            "created_datetime": response.get("createdDateTime"),
            "team_id": team_id,
            "channel_id": channel_id,
            "web_url": response.get("webUrl")
        }

    except GraphAPIError as e:
        await audit_logger.log_event(
            event_type=AuditEventType.PERMISSION_DENIED if e.status_code == 403 else AuditEventType.API_ACCESS,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="SEND_TEAMS_MESSAGE",
            result="FAILURE",
            resource=f"teams/{team_id}/channels/{channel_id}",
            details={"error": str(e), "error_code": e.error_code}
        )
        raise HTTPException(
            status_code=e.status_code or 500,
            detail=f"Teams message send error: {e.message}"
        )
    except Exception as e:
        logger.error(f"Unexpected error sending Teams message: {e}")
        await audit_logger.log_event(
            event_type=AuditEventType.SYSTEM_ERROR,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="SEND_TEAMS_MESSAGE",
            result="ERROR",
            resource="teams",
            details={"error": str(e)}
        )
        raise HTTPException(
            status_code=500,
            detail="Internal server error sending Teams message"
        )

async def send_teams_chat_message(
    user_context: TokenValidationResult,
    chat_id: str,
    message: str,
    message_type: str = "text"
) -> Dict[str, Any]:
    """
    Send message to Microsoft Teams chat using OBO authentication.

    Args:
        user_context: Validated user token context
        chat_id: Teams chat ID
        message: Message content to send
        message_type: Message format ("text" or "html")

    Returns:
        Dictionary containing message details and status
    """
    try:
        if not chat_id or not message:
            raise HTTPException(
                status_code=400,
                detail="chat_id and message are required"
            )

        message_data = {
            "body": {
                "contentType": message_type,
                "content": message
            }
        }

        endpoint = f"chats/{chat_id}/messages"
        response = await graph_client._make_request(
            "POST",
            endpoint,
            user_context,
            "https://graph.microsoft.com/ChatMessage.Send",
            data=message_data
        )

        await audit_logger.log_event(
            event_type=AuditEventType.API_ACCESS,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="SEND_TEAMS_CHAT_MESSAGE",
            result="SUCCESS",
            resource=f"chats/{chat_id}",
            details={
                "chat_id": chat_id,
                "message_length": len(message),
                "message_type": message_type,
                "message_id": response.get("id")
            }
        )

        logger.info(f"Teams chat message sent successfully by user {user_context.user_name}")

        return {
            "success": True,
            "message_id": response.get("id"),
            "created_datetime": response.get("createdDateTime"),
            "chat_id": chat_id,
            "web_url": response.get("webUrl")
        }

    except Exception as e:
        logger.error(f"Error sending Teams chat message: {e}")
        raise HTTPException(
            status_code=500,
            detail="Failed to send Teams chat message"
        )

# Legacy compatibility function
def send_message(channel: str, msg: str) -> bool:
    """Legacy function - use send_teams_message instead."""
    logger.warning("Using deprecated send_message function - upgrade to send_teams_message")
    return True
