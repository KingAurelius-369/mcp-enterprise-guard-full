"""
Secure SharePoint Document Access with Azure AD OBO Authentication

Provides authenticated access to SharePoint documents using On-Behalf-Of tokens.
"""

import logging
from typing import Dict, Any, List, Optional
from fastapi import HTTPException
from services.graph_api_client import graph_client, GraphAPIError
from services.audit_logger import audit_logger, AuditEventType
from middleware.auth_and_audit import TokenValidationResult

logger = logging.getLogger(__name__)

async def get_sharepoint_documents(
    user_context: TokenValidationResult,
    site_id: Optional[str] = None,
    site_url: Optional[str] = None,
    list_name: str = "Documents",
    folder_path: str = "",
    max_results: int = 100
) -> Dict[str, Any]:
    """
    Get SharePoint documents using OBO authentication.

    Args:
        user_context: Validated user token context
        site_id: SharePoint site ID (optional if site_url provided)
        site_url: SharePoint site URL (optional if site_id provided)
        list_name: Document library name (default: "Documents")
        folder_path: Specific folder path to query
        max_results: Maximum number of documents to return

    Returns:
        Dictionary containing documents and metadata

    Raises:
        HTTPException: If access fails or user lacks permissions
    """
    try:
        # Validate parameters
        if not site_id and not site_url:
            raise HTTPException(
                status_code=400,
                detail="Either site_id or site_url must be provided"
            )

        # Get site ID if URL provided
        if site_url and not site_id:
            try:
                site_info = await graph_client._make_request(
                    "GET",
                    f"sites/{site_url}",
                    user_context,
                    "https://graph.microsoft.com/Sites.Read.All"
                )
                site_id = site_info.get("id")
            except GraphAPIError as e:
                await audit_logger.log_event(
                    event_type=AuditEventType.PERMISSION_DENIED,
                    user_id=user_context.user_id,
                    user_name=user_context.user_name,
                    tenant_id=user_context.tenant_id,
                    operation="GET_SHAREPOINT_SITE",
                    result="FAILURE",
                    resource=site_url,
                    details={"error": str(e), "site_url": site_url}
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"Unable to access SharePoint site: {site_url}"
                )

        # Build endpoint for document library
        if folder_path:
            endpoint = f"sites/{site_id}/lists/{list_name}/items?$expand=fields,driveItem&$filter=fields/ContentType eq 'Document' and fields/FileDirRef eq '{folder_path}'"
        else:
            endpoint = f"sites/{site_id}/lists/{list_name}/items?$expand=fields,driveItem&$filter=fields/ContentType eq 'Document'"

        endpoint += f"&$top={min(max_results, 1000)}&$orderby=fields/Modified desc"

        # Make Graph API request
        response = await graph_client._make_request(
            "GET",
            endpoint,
            user_context,
            "https://graph.microsoft.com/Sites.Read.All"
        )

        # Process document list
        documents = []
        for item in response.get("value", []):
            fields = item.get("fields", {})
            drive_item = item.get("driveItem", {})

            document = {
                "id": item.get("id"),
                "name": fields.get("FileLeafRef"),
                "title": fields.get("Title", fields.get("FileLeafRef")),
                "modified": fields.get("Modified"),
                "modified_by": fields.get("Editor", {}).get("LookupValue") if isinstance(fields.get("Editor"), dict) else fields.get("Editor"),
                "size": drive_item.get("size", 0),
                "file_type": fields.get("File_x0020_Type"),
                "url": drive_item.get("webUrl"),
                "download_url": drive_item.get("@microsoft.graph.downloadUrl"),
                "path": fields.get("FileDirRef")
            }
            documents.append(document)

        # Audit successful access
        await audit_logger.log_event(
            event_type=AuditEventType.DATA_ACCESS,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="GET_SHAREPOINT_DOCUMENTS",
            result="SUCCESS",
            resource=f"sites/{site_id}/lists/{list_name}",
            details={
                "document_count": len(documents),
                "site_id": site_id,
                "list_name": list_name,
                "folder_path": folder_path
            }
        )

        logger.info(f"Retrieved {len(documents)} SharePoint documents for user {user_context.user_name}")

        return {
            "documents": documents,
            "site_id": site_id,
            "list_name": list_name,
            "folder_path": folder_path,
            "total_count": len(documents),
            "has_more": len(documents) == max_results
        }

    except HTTPException:
        raise
    except GraphAPIError as e:
        await audit_logger.log_event(
            event_type=AuditEventType.API_ACCESS,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="GET_SHAREPOINT_DOCUMENTS",
            result="FAILURE",
            resource=f"sites/{site_id}/lists/{list_name}",
            details={"error": str(e), "error_code": e.error_code}
        )
        raise HTTPException(
            status_code=e.status_code or 500,
            detail=f"SharePoint access error: {e.message}"
        )
    except Exception as e:
        logger.error(f"Unexpected error accessing SharePoint documents: {e}")
        await audit_logger.log_event(
            event_type=AuditEventType.SYSTEM_ERROR,
            user_id=user_context.user_id,
            user_name=user_context.user_name,
            tenant_id=user_context.tenant_id,
            operation="GET_SHAREPOINT_DOCUMENTS",
            result="ERROR",
            resource="sharepoint",
            details={"error": str(e)}
        )
        raise HTTPException(
            status_code=500,
            detail="Internal server error accessing SharePoint"
        )

# Legacy compatibility function
def list_docs(site: str) -> List[str]:
    """Legacy function - use get_sharepoint_documents instead."""
    logger.warning("Using deprecated list_docs function - upgrade to get_sharepoint_documents")
    return ["doc1", "doc2"]
