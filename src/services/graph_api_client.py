"""
Microsoft Graph API Client with Azure AD On-Behalf-Of Integration

Provides secure, authenticated access to Microsoft Graph APIs using OBO tokens.
Implements enterprise-grade API client with comprehensive error handling and audit logging.
"""

import asyncio
import aiohttp
import json
from typing import Dict, Any, List, Optional, Union
from datetime import datetime
import logging
from urllib.parse import quote
from services.obo_token_manager import token_manager
from middleware.auth_and_audit import audit_log, TokenValidationResult
from utils.keyvault import get_secret
import base64

logger = logging.getLogger(__name__)

class GraphAPIError(Exception):
    """Custom exception for Microsoft Graph API errors."""

    def __init__(self, message: str, status_code: int = None, error_code: str = None, details: Dict = None):
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details = details or {}
        super().__init__(message)

class GraphAPIClient:
    """
    Microsoft Graph API client with OBO token authentication.

    Features:
    - Automatic OBO token acquisition and refresh
    - Comprehensive error handling and retry logic
    - Audit logging for all API operations
    - Support for common Microsoft 365 services
    """

    def __init__(self):
        """Initialize Graph API client."""
        self.base_url = "https://graph.microsoft.com/v1.0"
        self.beta_url = "https://graph.microsoft.com/beta"

        # Get audit signing key for API operation logging
        try:
            self._audit_key = get_secret("audit-signing-key")
            if not self._audit_key:
                logger.warning("Audit signing key not found - using default")
                self._audit_key = base64.b64encode(b"default-audit-key-change-me").decode()
        except Exception as e:
            logger.error(f"Failed to get audit key: {e}")
            self._audit_key = base64.b64encode(b"default-audit-key-change-me").decode()

    def _audit_api_operation(self, operation: str, endpoint: str, user_id: str, success: bool = True, details: Dict = None) -> None:
        """Log Graph API operations for audit compliance."""
        try:
            event_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "operation": operation,
                "endpoint": endpoint,
                "user_id": user_id,
                "success": success,
                "details": details or {},
                "source": "GraphAPIClient"
            }

            event_string = f"GRAPH_API_CALL|{operation}|{endpoint}|{user_id}|{success}|{event_data['timestamp']}"
            signature = audit_log(event_string, self._audit_key)

            logger.info(f"Graph API operation audited: {operation} - {endpoint} - Success: {success}")
            logger.debug(f"Audit signature: {signature[:16]}...")

        except Exception as e:
            logger.error(f"Failed to audit Graph API operation: {e}")

    async def _make_request(
        self,
        method: str,
        endpoint: str,
        user_context: TokenValidationResult,
        scope: str = "https://graph.microsoft.com/.default",
        data: Dict = None,
        params: Dict = None,
        use_beta: bool = False
    ) -> Dict[str, Any]:
        """
        Make authenticated request to Microsoft Graph API.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            endpoint: API endpoint (without base URL)
            user_context: Validated user token context
            scope: Graph API scope to request
            data: Request body data
            params: Query parameters
            use_beta: Use beta endpoint instead of v1.0

        Returns:
            API response data

        Raises:
            GraphAPIError: If API request fails
        """
        # Get OBO token for Graph API
        try:
            token_result = token_manager.acquire_token(user_context.user_assertion, scope)
            access_token = token_result["access_token"]
        except Exception as e:
            self._audit_api_operation(f"{method}_{endpoint}", endpoint, user_context.user_id, False, {"error": str(e)})
            raise GraphAPIError(f"Failed to acquire OBO token: {str(e)}")

        # Prepare request
        base_url = self.beta_url if use_beta else self.base_url
        url = f"{base_url}/{endpoint.lstrip('/')}"

        headers = {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "User-Agent": "MCP-Enterprise-Guard/1.0",
            "X-User-Context": user_context.user_id
        }

        # Log the API operation
        logger.info(f"Making Graph API request: {method} {endpoint} for user {user_context.user_name}")

        # Make HTTP request
        try:
            async with aiohttp.ClientSession() as session:
                async with session.request(
                    method=method,
                    url=url,
                    headers=headers,
                    json=data,
                    params=params,
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as response:

                    response_data = {}
                    try:
                        response_data = await response.json()
                    except Exception:
                        response_data = {"text": await response.text()}

                    if response.status >= 400:
                        error_details = {
                            "status_code": response.status,
                            "response": response_data
                        }

                        self._audit_api_operation(
                            f"{method}_{endpoint}",
                            endpoint,
                            user_context.user_id,
                            False,
                            error_details
                        )

                        error_msg = response_data.get("error", {}).get("message", f"HTTP {response.status}")
                        error_code = response_data.get("error", {}).get("code", "UnknownError")

                        raise GraphAPIError(
                            message=f"Graph API error: {error_msg}",
                            status_code=response.status,
                            error_code=error_code,
                            details=error_details
                        )

                    self._audit_api_operation(
                        f"{method}_{endpoint}",
                        endpoint,
                        user_context.user_id,
                        True,
                        {"status_code": response.status}
                    )

                    logger.info(f"Graph API request successful: {method} {endpoint}")
                    return response_data

        except aiohttp.ClientError as e:
            self._audit_api_operation(f"{method}_{endpoint}", endpoint, user_context.user_id, False, {"error": str(e)})
            raise GraphAPIError(f"HTTP client error: {str(e)}")
        except asyncio.TimeoutError:
            self._audit_api_operation(f"{method}_{endpoint}", endpoint, user_context.user_id, False, {"error": "timeout"})
            raise GraphAPIError("Request timeout")

    # User Profile Operations
    async def get_user_profile(self, user_context: TokenValidationResult) -> Dict[str, Any]:
        """Get current user's profile information."""
        return await self._make_request("GET", "me", user_context, "https://graph.microsoft.com/User.Read")

    async def get_user_photo(self, user_context: TokenValidationResult) -> Optional[bytes]:
        """Get current user's profile photo."""
        try:
            result = await self._make_request("GET", "me/photo/$value", user_context, "https://graph.microsoft.com/User.Read")
            # Note: This endpoint returns binary data, need special handling in _make_request for binary responses
            return result
        except GraphAPIError:
            return None

    # OneDrive/SharePoint Operations
    async def list_user_files(self, user_context: TokenValidationResult, folder_path: str = "root") -> Dict[str, Any]:
        """List files in user's OneDrive."""
        endpoint = f"me/drive/{folder_path}/children" if folder_path != "root" else "me/drive/root/children"
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/Files.ReadWrite")

    async def get_file_content(self, user_context: TokenValidationResult, file_id: str) -> bytes:
        """Download file content from OneDrive."""
        endpoint = f"me/drive/items/{file_id}/content"
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/Files.ReadWrite")

    async def upload_file(self, user_context: TokenValidationResult, filename: str, content: bytes, folder_path: str = "root") -> Dict[str, Any]:
        """Upload file to user's OneDrive."""
        encoded_filename = quote(filename)
        if folder_path == "root":
            endpoint = f"me/drive/root:/{encoded_filename}:/content"
        else:
            endpoint = f"me/drive/{folder_path}:/{encoded_filename}:/content"

        # Note: This requires special handling for binary content
        return await self._make_request("PUT", endpoint, user_context, "https://graph.microsoft.com/Files.ReadWrite", data=content)

    # SharePoint Operations
    async def list_sharepoint_sites(self, user_context: TokenValidationResult) -> Dict[str, Any]:
        """List SharePoint sites accessible to the user."""
        return await self._make_request("GET", "sites?search=*", user_context, "https://graph.microsoft.com/Sites.Read.All")

    async def get_sharepoint_documents(self, user_context: TokenValidationResult, site_id: str, list_name: str = "Documents") -> Dict[str, Any]:
        """Get documents from a SharePoint document library."""
        endpoint = f"sites/{site_id}/lists/{list_name}/items"
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/Sites.Read.All")

    # Teams Operations
    async def list_user_teams(self, user_context: TokenValidationResult) -> Dict[str, Any]:
        """List Microsoft Teams the user is a member of."""
        return await self._make_request("GET", "me/joinedTeams", user_context, "https://graph.microsoft.com/Team.ReadBasic.All")

    async def get_team_channels(self, user_context: TokenValidationResult, team_id: str) -> Dict[str, Any]:
        """Get channels for a specific team."""
        endpoint = f"teams/{team_id}/channels"
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/Channel.ReadBasic.All")

    async def get_channel_messages(self, user_context: TokenValidationResult, team_id: str, channel_id: str, limit: int = 50) -> Dict[str, Any]:
        """Get messages from a Teams channel."""
        endpoint = f"teams/{team_id}/channels/{channel_id}/messages"
        params = {"$top": limit, "$orderby": "createdDateTime desc"}
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/ChannelMessage.Read.All", params=params)

    async def send_channel_message(self, user_context: TokenValidationResult, team_id: str, channel_id: str, message: str) -> Dict[str, Any]:
        """Send a message to a Teams channel."""
        endpoint = f"teams/{team_id}/channels/{channel_id}/messages"
        data = {
            "body": {
                "contentType": "text",
                "content": message
            }
        }
        return await self._make_request("POST", endpoint, user_context, "https://graph.microsoft.com/ChannelMessage.Send", data=data)

    # Mail Operations
    async def list_user_messages(self, user_context: TokenValidationResult, folder: str = "inbox", limit: int = 25) -> Dict[str, Any]:
        """List user's email messages."""
        endpoint = f"me/mailFolders/{folder}/messages"
        params = {"$top": limit, "$orderby": "receivedDateTime desc"}
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/Mail.Read", params=params)

    async def send_email(self, user_context: TokenValidationResult, to_recipients: List[str], subject: str, body: str) -> Dict[str, Any]:
        """Send an email message."""
        data = {
            "message": {
                "subject": subject,
                "body": {
                    "contentType": "text",
                    "content": body
                },
                "toRecipients": [{"emailAddress": {"address": addr}} for addr in to_recipients]
            },
            "saveToSentItems": True
        }
        return await self._make_request("POST", "me/sendMail", user_context, "https://graph.microsoft.com/Mail.Send", data=data)

    # Calendar Operations
    async def list_user_events(self, user_context: TokenValidationResult, start_time: str = None, end_time: str = None) -> Dict[str, Any]:
        """List user's calendar events."""
        endpoint = "me/events"
        params = {"$orderby": "start/dateTime"}

        if start_time and end_time:
            params["$filter"] = f"start/dateTime ge '{start_time}' and end/dateTime le '{end_time}'"

        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/Calendars.Read", params=params)

    # Administrative Operations (requires elevated permissions)
    async def list_all_users(self, user_context: TokenValidationResult, limit: int = 100) -> Dict[str, Any]:
        """List all users in the organization (admin operation)."""
        endpoint = "users"
        params = {"$top": limit, "$select": "id,displayName,userPrincipalName,mail"}
        return await self._make_request("GET", endpoint, user_context, "https://graph.microsoft.com/User.Read.All", params=params)

    async def get_organization_info(self, user_context: TokenValidationResult) -> Dict[str, Any]:
        """Get organization information."""
        return await self._make_request("GET", "organization", user_context, "https://graph.microsoft.com/Organization.Read.All")

# Global Graph API client instance
graph_client = GraphAPIClient()