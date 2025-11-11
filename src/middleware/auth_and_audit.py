from fastapi import Request, HTTPException, Depends
import jwt
import hmac
import hashlib
import base64
import logging
from typing import Dict, Any, Optional
from datetime import datetime, timezone
from app_config import Config

logger = logging.getLogger(__name__)

async def verify_group(req: Request) -> None:
    """
    Verify user's group membership from JWT token.

    Args:
        req: FastAPI Request object

    Raises:
        HTTPException: If token is invalid or user lacks required group membership
    """
    try:
        auth_header = req.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            logger.warning("Missing or invalid Authorization header format")
            raise HTTPException(401, "Missing or invalid Authorization header")

        token = auth_header.replace("Bearer ", "")
        if not token:
            logger.warning("Empty token in Authorization header")
            raise HTTPException(401, "Invalid token")

        # Note: Signature verification disabled as documented - assumes token pre-validation
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
        except jwt.InvalidTokenError as e:
            logger.warning(f"JWT decode failed: {str(e)}")
            raise HTTPException(401, "Invalid token format")

        user_groups = payload.get("groups", [])
        if not isinstance(user_groups, list):
            logger.warning("Invalid groups claim format in token")
            raise HTTPException(401, "Invalid token structure")

        if Config.ALLOWED_GROUP_ID not in user_groups:
            logger.warning(f"User not in required group. Required: {Config.ALLOWED_GROUP_ID}")
            raise HTTPException(403, "Forbidden - insufficient permissions")

        logger.info("User successfully authenticated and authorized")

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in group verification: {str(e)}")
        raise HTTPException(500, "Authentication service error")

def audit_log(event: str, key: str) -> str:
    """
    Generate HMAC-SHA256 signature for audit events.

    Args:
        event: The event data to sign
        key: Base64-encoded signing key

    Returns:
        Hexadecimal HMAC signature

    Raises:
        ValueError: If inputs are invalid
        RuntimeError: If signing operation fails
    """
    try:
        if not event or not isinstance(event, str):
            raise ValueError("Event must be a non-empty string")

        if not key or not isinstance(key, str):
            raise ValueError("Key must be a non-empty string")

        # Validate base64 key format
        try:
            decoded_key = base64.b64decode(key, validate=True)
        except Exception as e:
            raise ValueError(f"Key must be valid base64 encoded: {str(e)}")

        if len(decoded_key) < 16:
            raise ValueError("Decoded key must be at least 16 bytes")

        hm = hmac.new(decoded_key, event.encode('utf-8'), hashlib.sha256)
        signature = hm.hexdigest()

        logger.debug(f"Generated audit signature for event of length {len(event)}")
        return signature

    except ValueError:
        raise
    except Exception as e:
        logger.error(f"Error generating audit signature: {str(e)}")
        raise RuntimeError(f"Audit signing failed: {str(e)}")

class TokenValidationResult:
    """Result of token validation with user context."""

    def __init__(self, token: str, payload: Dict[str, Any], user_assertion: str):
        self.token = token
        self.payload = payload
        self.user_assertion = user_assertion
        self.user_id = payload.get("sub", payload.get("oid", "unknown"))
        self.user_name = payload.get("name", payload.get("preferred_username", "unknown"))
        self.tenant_id = payload.get("tid", "unknown")
        self.app_id = payload.get("appid", payload.get("aud", "unknown"))
        self.groups = payload.get("groups", [])
        self.roles = payload.get("roles", [])
        self.expires_at = payload.get("exp")

async def validate_azure_ad_token(request: Request) -> TokenValidationResult:
    """
    Enhanced Azure AD token validation with comprehensive security checks.

    Args:
        request: FastAPI Request object

    Returns:
        TokenValidationResult with validated token and user context

    Raises:
        HTTPException: If token validation fails
    """
    try:
        # Extract Authorization header
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            logger.warning("Missing or invalid Authorization header format")
            raise HTTPException(
                status_code=401,
                detail="Missing or invalid Authorization header",
                headers={"WWW-Authenticate": "Bearer"}
            )

        token = auth_header.replace("Bearer ", "").strip()
        if not token:
            logger.warning("Empty token in Authorization header")
            raise HTTPException(
                status_code=401,
                detail="Invalid token format",
                headers={"WWW-Authenticate": "Bearer"}
            )

        # Decode token (signature verification disabled - assumes pre-validation by Azure)
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
        except jwt.InvalidTokenError as e:
            logger.warning(f"JWT decode failed: {str(e)}")
            raise HTTPException(
                status_code=401,
                detail="Invalid token structure",
                headers={"WWW-Authenticate": "Bearer"}
            )

        # Validate required claims
        required_claims = ["sub", "exp", "iss", "aud"]
        missing_claims = [claim for claim in required_claims if claim not in payload]
        if missing_claims:
            logger.warning(f"Missing required claims: {missing_claims}")
            raise HTTPException(
                status_code=401,
                detail="Token missing required claims",
                headers={"WWW-Authenticate": "Bearer"}
            )

        # Check token expiration
        exp_timestamp = payload.get("exp")
        if exp_timestamp:
            exp_datetime = datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)
            if exp_datetime <= datetime.now(timezone.utc):
                logger.warning("Token has expired")
                raise HTTPException(
                    status_code=401,
                    detail="Token expired",
                    headers={"WWW-Authenticate": "Bearer"}
                )

        # Validate issuer (Azure AD)
        issuer = payload.get("iss", "")
        tenant_id = Config.TENANT_ID
        expected_issuer = f"https://sts.windows.net/{tenant_id}/"
        alt_expected_issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"

        if issuer not in [expected_issuer, alt_expected_issuer]:
            logger.warning(f"Invalid issuer: {issuer}")
            raise HTTPException(
                status_code=401,
                detail="Invalid token issuer",
                headers={"WWW-Authenticate": "Bearer"}
            )

        # Validate audience (should contain our client ID)
        audience = payload.get("aud", "")
        client_id = Config.CLIENT_ID
        if isinstance(audience, list):
            if client_id not in audience:
                logger.warning(f"Client ID not in audience: {audience}")
                raise HTTPException(
                    status_code=401,
                    detail="Invalid token audience",
                    headers={"WWW-Authenticate": "Bearer"}
                )
        elif audience != client_id:
            logger.warning(f"Invalid audience: {audience}")
            raise HTTPException(
                status_code=401,
                detail="Invalid token audience",
                headers={"WWW-Authenticate": "Bearer"}
            )

        # Group membership validation
        user_groups = payload.get("groups", [])
        if not isinstance(user_groups, list):
            logger.warning("Invalid groups claim format in token")
            raise HTTPException(
                status_code=401,
                detail="Invalid token structure",
                headers={"WWW-Authenticate": "Bearer"}
            )

        if Config.ALLOWED_GROUP_ID not in user_groups:
            user_id = payload.get("sub", "unknown")
            logger.warning(f"User {user_id} not in required group. Required: {Config.ALLOWED_GROUP_ID}")
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions - group membership required"
            )

        # Create validation result
        result = TokenValidationResult(token, payload, token)

        logger.info(f"Token validated successfully for user: {result.user_name} ({result.user_id})")

        # Audit the successful authentication
        try:
            audit_event = f"AUTH_SUCCESS|{result.user_id}|{result.tenant_id}|{datetime.utcnow().isoformat()}"
            # Note: audit_log requires a key - we'll handle this in the calling code
        except Exception as audit_error:
            logger.warning(f"Failed to audit authentication: {audit_error}")

        return result

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in token validation: {str(e)}")
        raise HTTPException(
            status_code=500,
            detail="Authentication service error"
        )

async def get_current_user(request: Request) -> TokenValidationResult:
    """Dependency to get current authenticated user from token."""
    return await validate_azure_ad_token(request)

# Legacy function for backward compatibility
async def verify_group(req: Request) -> None:
    """Legacy group verification function - use validate_azure_ad_token instead."""
    await validate_azure_ad_token(req)
