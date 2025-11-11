import msal
import os
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

def get_obo_token(user_assertion: str, scope: List[str]) -> Dict[str, Any]:
    """
    Acquire an On-Behalf-Of token using MSAL.

    Args:
        user_assertion: The user's access token
        scope: List of scopes to request

    Returns:
        Dictionary containing token response

    Raises:
        ValueError: If required environment variables are missing
        RuntimeError: If token acquisition fails
    """
    try:
        client_id = os.getenv("AZURE_CLIENT_ID")
        client_secret = os.getenv("AZURE_CLIENT_SECRET")
        tenant_id = os.getenv("AZURE_TENANT_ID")

        if not all([client_id, client_secret, tenant_id]):
            missing = [var for var, val in [
                ("AZURE_CLIENT_ID", client_id),
                ("AZURE_CLIENT_SECRET", client_secret),
                ("AZURE_TENANT_ID", tenant_id)
            ] if not val]
            raise ValueError(f"Missing required environment variables: {', '.join(missing)}")

        if not user_assertion or not isinstance(user_assertion, str):
            raise ValueError("user_assertion must be a non-empty string")

        if not scope or not isinstance(scope, list):
            raise ValueError("scope must be a non-empty list")

        app = msal.ConfidentialClientApplication(
            client_id=client_id,
            client_credential=client_secret,
            authority=f"https://login.microsoftonline.com/{tenant_id}"
        )

        result = app.acquire_token_on_behalf_of(user_assertion, scopes=scope)

        if "error" in result:
            error_msg = f"Token acquisition failed: {result.get('error_description', result.get('error'))}"
            logger.error(error_msg)
            raise RuntimeError(error_msg)

        logger.info("Successfully acquired OBO token")
        return result

    except Exception as e:
        logger.error(f"Error acquiring OBO token: {str(e)}")
        raise
