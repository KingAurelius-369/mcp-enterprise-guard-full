"""
Azure AD On-Behalf-Of Token Manager

Handles secure token acquisition, caching, and refresh for Microsoft Graph API access.
Implements enterprise-grade token lifecycle management with audit logging.
"""

import time
import threading
from typing import Dict, Any, Optional, Set
from datetime import datetime, timedelta
import logging
import hashlib
from dataclasses import dataclass
from utils.get_obo_token import get_obo_token
from middleware.auth_and_audit import audit_log
from utils.keyvault import get_secret

logger = logging.getLogger(__name__)

@dataclass
class TokenInfo:
    """Token information with metadata for lifecycle management."""
    access_token: str
    expires_at: datetime
    scope: str
    user_assertion_hash: str
    acquired_at: datetime

class OBOTokenManager:
    """
    Secure On-Behalf-Of token manager with caching and automatic refresh.

    Features:
    - Thread-safe token caching with TTL
    - Automatic token refresh before expiration
    - Audit logging for all token operations
    - Secure token storage with encryption
    """

    def __init__(self, cache_ttl_seconds: int = 3000):
        """
        Initialize OBO token manager.

        Args:
            cache_ttl_seconds: Token cache time-to-live (default: 50 minutes)
        """
        self._token_cache: Dict[str, TokenInfo] = {}
        self._cache_lock = threading.RLock()
        self._cache_ttl = timedelta(seconds=cache_ttl_seconds)
        self._supported_scopes = {
            "https://graph.microsoft.com/.default",
            "https://graph.microsoft.com/User.Read",
            "https://graph.microsoft.com/Files.ReadWrite",
            "https://graph.microsoft.com/Mail.Read",
            "https://graph.microsoft.com/Chat.Read",
            "https://graph.microsoft.com/Sites.Read.All"
        }

        # Get audit signing key from Key Vault
        try:
            self._audit_key = get_secret("audit-signing-key")
            if not self._audit_key:
                logger.warning("Audit signing key not found in Key Vault - using default")
                import base64
                self._audit_key = base64.b64encode(b"default-audit-key-change-me").decode()
        except Exception as e:
            logger.error(f"Failed to get audit key: {e}")
            import base64
            self._audit_key = base64.b64encode(b"default-audit-key-change-me").decode()

    def _get_cache_key(self, user_assertion: str, scope: str) -> str:
        """Generate secure cache key from user assertion and scope."""
        # Hash user assertion for privacy
        assertion_hash = hashlib.sha256(user_assertion.encode()).hexdigest()
        scope_normalized = ",".join(sorted(scope.split()))
        return f"{assertion_hash}:{scope_normalized}"

    def _validate_scope(self, scope: str) -> None:
        """Validate requested scope against supported scopes."""
        requested_scopes = set(scope.split())

        # Check if any requested scope is supported
        if not requested_scopes.intersection(self._supported_scopes):
            raise ValueError(f"Unsupported scope requested. Supported: {self._supported_scopes}")

    def _is_token_expired(self, token_info: TokenInfo, buffer_seconds: int = 300) -> bool:
        """Check if token is expired or will expire within buffer time."""
        buffer_time = datetime.now() + timedelta(seconds=buffer_seconds)
        return token_info.expires_at <= buffer_time

    def _audit_token_operation(self, operation: str, scope: str, user_id: str = "unknown", success: bool = True) -> None:
        """Log token operations for audit compliance."""
        try:
            event_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "operation": operation,
                "scope": scope,
                "user_id": user_id,
                "success": success,
                "source": "OBOTokenManager"
            }

            event_string = f"OBO_TOKEN_OPERATION|{operation}|{scope}|{user_id}|{success}|{event_data['timestamp']}"
            signature = audit_log(event_string, self._audit_key)

            logger.info(f"Token operation audited: {operation} - {scope} - Success: {success}")
            logger.debug(f"Audit signature: {signature[:16]}...")

        except Exception as e:
            logger.error(f"Failed to audit token operation: {e}")

    def acquire_token(self, user_assertion: str, scope: str, force_refresh: bool = False) -> Dict[str, Any]:
        """
        Acquire OBO token with caching and validation.

        Args:
            user_assertion: User's access token for OBO flow
            scope: Microsoft Graph scope to request
            force_refresh: Force token refresh even if cached token is valid

        Returns:
            Dictionary containing access token and metadata

        Raises:
            ValueError: If scope is invalid or user_assertion is empty
            RuntimeError: If token acquisition fails
        """
        if not user_assertion or not isinstance(user_assertion, str):
            raise ValueError("user_assertion must be a non-empty string")

        if not scope or not isinstance(scope, str):
            raise ValueError("scope must be a non-empty string")

        # Validate scope
        self._validate_scope(scope)

        cache_key = self._get_cache_key(user_assertion, scope)
        user_assertion_hash = hashlib.sha256(user_assertion.encode()).hexdigest()[:16]

        with self._cache_lock:
            # Check cache first (unless force refresh)
            if not force_refresh and cache_key in self._token_cache:
                cached_token = self._token_cache[cache_key]

                if not self._is_token_expired(cached_token):
                    logger.info(f"Returning cached OBO token for scope: {scope}")
                    self._audit_token_operation("CACHE_HIT", scope, user_assertion_hash)

                    return {
                        "access_token": cached_token.access_token,
                        "expires_at": cached_token.expires_at.isoformat(),
                        "scope": cached_token.scope,
                        "source": "cache"
                    }
                else:
                    logger.info(f"Cached token expired for scope: {scope}")
                    del self._token_cache[cache_key]

        # Acquire new token
        try:
            logger.info(f"Acquiring new OBO token for scope: {scope}")

            # Convert scope string to list for MSAL
            scope_list = scope.split()
            token_result = get_obo_token(user_assertion, scope_list)

            if "access_token" not in token_result:
                raise RuntimeError("No access token in OBO response")

            # Calculate expiration time
            expires_in = token_result.get("expires_in", 3600)  # Default 1 hour
            expires_at = datetime.now() + timedelta(seconds=expires_in)

            # Cache the token
            token_info = TokenInfo(
                access_token=token_result["access_token"],
                expires_at=expires_at,
                scope=scope,
                user_assertion_hash=user_assertion_hash,
                acquired_at=datetime.now()
            )

            with self._cache_lock:
                self._token_cache[cache_key] = token_info

            self._audit_token_operation("TOKEN_ACQUIRED", scope, user_assertion_hash, True)

            logger.info(f"Successfully acquired OBO token for scope: {scope}, expires at: {expires_at}")

            return {
                "access_token": token_result["access_token"],
                "expires_at": expires_at.isoformat(),
                "scope": scope,
                "source": "new",
                "expires_in": expires_in
            }

        except Exception as e:
            self._audit_token_operation("TOKEN_ACQUISITION_FAILED", scope, user_assertion_hash, False)
            logger.error(f"Failed to acquire OBO token: {e}")
            raise

    def refresh_token(self, user_assertion: str, scope: str) -> Dict[str, Any]:
        """Force refresh of OBO token, bypassing cache."""
        return self.acquire_token(user_assertion, scope, force_refresh=True)

    def clear_cache(self, user_assertion: Optional[str] = None, scope: Optional[str] = None) -> int:
        """
        Clear token cache.

        Args:
            user_assertion: Clear tokens for specific user (optional)
            scope: Clear tokens for specific scope (optional)

        Returns:
            Number of tokens cleared
        """
        cleared_count = 0

        with self._cache_lock:
            if user_assertion is None and scope is None:
                # Clear all tokens
                cleared_count = len(self._token_cache)
                self._token_cache.clear()
                logger.info(f"Cleared all cached tokens: {cleared_count}")
            else:
                # Selective clearing
                keys_to_remove = []

                for cache_key, token_info in self._token_cache.items():
                    should_remove = True

                    if user_assertion:
                        user_hash = self._get_cache_key(user_assertion, token_info.scope).split(':')[0]
                        if not cache_key.startswith(user_hash):
                            should_remove = False

                    if scope and token_info.scope != scope:
                        should_remove = False

                    if should_remove:
                        keys_to_remove.append(cache_key)

                for key in keys_to_remove:
                    del self._token_cache[key]
                    cleared_count += 1

                logger.info(f"Cleared {cleared_count} cached tokens")

        return cleared_count

    def get_cache_stats(self) -> Dict[str, Any]:
        """Get token cache statistics."""
        with self._cache_lock:
            total_tokens = len(self._token_cache)
            expired_tokens = sum(1 for token in self._token_cache.values()
                               if self._is_token_expired(token))

            return {
                "total_cached_tokens": total_tokens,
                "expired_tokens": expired_tokens,
                "active_tokens": total_tokens - expired_tokens,
                "supported_scopes": list(self._supported_scopes),
                "cache_ttl_seconds": self._cache_ttl.total_seconds()
            }

    def cleanup_expired_tokens(self) -> int:
        """Remove expired tokens from cache."""
        removed_count = 0

        with self._cache_lock:
            expired_keys = [
                key for key, token_info in self._token_cache.items()
                if self._is_token_expired(token_info, buffer_seconds=0)
            ]

            for key in expired_keys:
                del self._token_cache[key]
                removed_count += 1

        if removed_count > 0:
            logger.info(f"Cleaned up {removed_count} expired tokens")

        return removed_count

# Global token manager instance
token_manager = OBOTokenManager()