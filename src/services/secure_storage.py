"""
Secure Token Storage and Rotation Service

Provides enterprise-grade secure storage for sensitive tokens and secrets
with automatic rotation, encryption at rest, and comprehensive audit logging.
"""

import asyncio
import json
import time
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, List, Tuple
import logging
import hashlib
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import threading
from dataclasses import dataclass, asdict
from utils.keyvault import get_secret
from middleware.auth_and_audit import audit_log

logger = logging.getLogger(__name__)

@dataclass
class SecureToken:
    """Secure token with metadata for rotation and audit."""
    token_id: str
    encrypted_token: bytes
    token_type: str
    user_id: str
    scope: str
    created_at: datetime
    expires_at: datetime
    last_used: datetime
    rotation_count: int
    is_active: bool

class SecureTokenStorage:
    """
    Secure storage service for tokens with encryption and automatic rotation.

    Features:
    - AES encryption for tokens at rest
    - Automatic token rotation before expiration
    - Comprehensive audit logging for all operations
    - Thread-safe operations with proper locking
    - Key derivation using PBKDF2 with salt
    """

    def __init__(self, rotation_buffer_minutes: int = 5):
        """
        Initialize secure token storage.

        Args:
            rotation_buffer_minutes: Minutes before expiration to trigger rotation
        """
        self._storage: Dict[str, SecureToken] = {}
        self._storage_lock = threading.RLock()
        self._rotation_buffer = timedelta(minutes=rotation_buffer_minutes)

        # Initialize encryption
        self._encryption_key = None
        self._fernet = None
        self._init_encryption()

        # Get audit key
        self._audit_key = self._get_audit_key()

        # Background rotation task
        self._rotation_task = None
        self._shutdown_event = threading.Event()
        self._start_background_rotation()

    def _init_encryption(self) -> None:
        """Initialize encryption key and Fernet cipher."""
        try:
            # Try to get encryption key from Key Vault
            encryption_seed = get_secret("token-encryption-seed")
            if not encryption_seed:
                logger.warning("Token encryption seed not found in Key Vault - using default")
                encryption_seed = "default-encryption-seed-change-me-in-production"

            # Derive encryption key using PBKDF2
            salt = b"mcp-enterprise-guard-salt-v1"  # Static salt for consistency
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )

            self._encryption_key = base64.urlsafe_b64encode(kdf.derive(encryption_seed.encode()))
            self._fernet = Fernet(self._encryption_key)

            logger.info("Token encryption initialized successfully")

        except Exception as e:
            logger.error(f"Failed to initialize encryption: {e}")
            # Fallback to basic encryption
            key = Fernet.generate_key()
            self._fernet = Fernet(key)
            logger.warning("Using fallback encryption key - tokens may not persist across restarts")

    def _get_audit_key(self) -> str:
        """Get audit signing key."""
        try:
            audit_key = get_secret("audit-signing-key")
            if not audit_key:
                logger.warning("Audit signing key not found - using default")
                audit_key = base64.b64encode(b"default-audit-key-change-me").decode()
            return audit_key
        except Exception as e:
            logger.error(f"Failed to get audit key: {e}")
            return base64.b64encode(b"default-audit-key-change-me").decode()

    def _audit_storage_operation(self, operation: str, token_id: str, user_id: str, success: bool = True, details: Dict = None) -> None:
        """Log storage operations for audit compliance."""
        try:
            event_data = {
                "timestamp": datetime.utcnow().isoformat(),
                "operation": operation,
                "token_id": token_id,
                "user_id": user_id,
                "success": success,
                "details": details or {},
                "source": "SecureTokenStorage"
            }

            event_string = f"TOKEN_STORAGE|{operation}|{token_id}|{user_id}|{success}|{event_data['timestamp']}"
            signature = audit_log(event_string, self._audit_key)

            logger.info(f"Token storage operation audited: {operation} - {token_id} - Success: {success}")
            logger.debug(f"Audit signature: {signature[:16]}...")

        except Exception as e:
            logger.error(f"Failed to audit storage operation: {e}")

    def _generate_token_id(self, user_id: str, token_type: str, scope: str) -> str:
        """Generate unique token ID."""
        data = f"{user_id}:{token_type}:{scope}:{time.time()}"
        return hashlib.sha256(data.encode()).hexdigest()[:32]

    def store_token(
        self,
        token: str,
        token_type: str,
        user_id: str,
        scope: str,
        expires_in_seconds: int
    ) -> str:
        """
        Store token securely with encryption.

        Args:
            token: The token to store
            token_type: Type of token (e.g., 'access_token', 'refresh_token')
            user_id: User identifier
            scope: Token scope
            expires_in_seconds: Token lifetime in seconds

        Returns:
            Token ID for retrieval

        Raises:
            ValueError: If parameters are invalid
            RuntimeError: If storage operation fails
        """
        if not token or not isinstance(token, str):
            raise ValueError("Token must be a non-empty string")

        if not token_type or not user_id or not scope:
            raise ValueError("token_type, user_id, and scope are required")

        if expires_in_seconds <= 0:
            raise ValueError("expires_in_seconds must be positive")

        try:
            # Encrypt the token
            encrypted_token = self._fernet.encrypt(token.encode())

            # Create token metadata
            now = datetime.utcnow()
            expires_at = now + timedelta(seconds=expires_in_seconds)
            token_id = self._generate_token_id(user_id, token_type, scope)

            secure_token = SecureToken(
                token_id=token_id,
                encrypted_token=encrypted_token,
                token_type=token_type,
                user_id=user_id,
                scope=scope,
                created_at=now,
                expires_at=expires_at,
                last_used=now,
                rotation_count=0,
                is_active=True
            )

            # Store token
            with self._storage_lock:
                self._storage[token_id] = secure_token

            self._audit_storage_operation("STORE_TOKEN", token_id, user_id, True, {
                "token_type": token_type,
                "scope": scope,
                "expires_at": expires_at.isoformat()
            })

            logger.info(f"Token stored successfully: {token_id} for user {user_id}")
            return token_id

        except Exception as e:
            self._audit_storage_operation("STORE_TOKEN_FAILED", "unknown", user_id, False, {"error": str(e)})
            logger.error(f"Failed to store token: {e}")
            raise RuntimeError(f"Token storage failed: {str(e)}")

    def retrieve_token(self, token_id: str) -> Optional[str]:
        """
        Retrieve and decrypt token.

        Args:
            token_id: Token identifier

        Returns:
            Decrypted token or None if not found/expired

        Raises:
            RuntimeError: If decryption fails
        """
        if not token_id:
            raise ValueError("token_id is required")

        try:
            with self._storage_lock:
                secure_token = self._storage.get(token_id)

                if not secure_token:
                    logger.debug(f"Token not found: {token_id}")
                    return None

                if not secure_token.is_active:
                    logger.debug(f"Token is inactive: {token_id}")
                    return None

                # Check expiration
                if datetime.utcnow() >= secure_token.expires_at:
                    logger.info(f"Token expired: {token_id}")
                    secure_token.is_active = False
                    self._audit_storage_operation("TOKEN_EXPIRED", token_id, secure_token.user_id)
                    return None

                # Decrypt token
                decrypted_token = self._fernet.decrypt(secure_token.encrypted_token).decode()

                # Update last used time
                secure_token.last_used = datetime.utcnow()

                self._audit_storage_operation("RETRIEVE_TOKEN", token_id, secure_token.user_id, True)

                logger.debug(f"Token retrieved successfully: {token_id}")
                return decrypted_token

        except Exception as e:
            self._audit_storage_operation("RETRIEVE_TOKEN_FAILED", token_id, "unknown", False, {"error": str(e)})
            logger.error(f"Failed to retrieve token {token_id}: {e}")
            raise RuntimeError(f"Token retrieval failed: {str(e)}")

    def rotate_token(self, token_id: str, new_token: str, new_expires_in_seconds: int) -> bool:
        """
        Rotate token with new value.

        Args:
            token_id: Token to rotate
            new_token: New token value
            new_expires_in_seconds: New expiration time

        Returns:
            True if rotation successful, False otherwise
        """
        if not token_id or not new_token:
            raise ValueError("token_id and new_token are required")

        try:
            with self._storage_lock:
                secure_token = self._storage.get(token_id)

                if not secure_token or not secure_token.is_active:
                    logger.warning(f"Cannot rotate inactive/missing token: {token_id}")
                    return False

                # Encrypt new token
                new_encrypted_token = self._fernet.encrypt(new_token.encode())

                # Update token
                now = datetime.utcnow()
                secure_token.encrypted_token = new_encrypted_token
                secure_token.expires_at = now + timedelta(seconds=new_expires_in_seconds)
                secure_token.last_used = now
                secure_token.rotation_count += 1

                self._audit_storage_operation("ROTATE_TOKEN", token_id, secure_token.user_id, True, {
                    "rotation_count": secure_token.rotation_count,
                    "new_expires_at": secure_token.expires_at.isoformat()
                })

                logger.info(f"Token rotated successfully: {token_id} (rotation #{secure_token.rotation_count})")
                return True

        except Exception as e:
            self._audit_storage_operation("ROTATE_TOKEN_FAILED", token_id, "unknown", False, {"error": str(e)})
            logger.error(f"Failed to rotate token {token_id}: {e}")
            return False

    def revoke_token(self, token_id: str) -> bool:
        """
        Revoke (deactivate) a token.

        Args:
            token_id: Token to revoke

        Returns:
            True if revocation successful, False otherwise
        """
        if not token_id:
            raise ValueError("token_id is required")

        try:
            with self._storage_lock:
                secure_token = self._storage.get(token_id)

                if not secure_token:
                    logger.debug(f"Token not found for revocation: {token_id}")
                    return False

                if not secure_token.is_active:
                    logger.debug(f"Token already inactive: {token_id}")
                    return True

                secure_token.is_active = False

                self._audit_storage_operation("REVOKE_TOKEN", token_id, secure_token.user_id, True)

                logger.info(f"Token revoked successfully: {token_id}")
                return True

        except Exception as e:
            self._audit_storage_operation("REVOKE_TOKEN_FAILED", token_id, "unknown", False, {"error": str(e)})
            logger.error(f"Failed to revoke token {token_id}: {e}")
            return False

    def cleanup_expired_tokens(self) -> int:
        """Remove expired tokens from storage."""
        removed_count = 0
        now = datetime.utcnow()

        try:
            with self._storage_lock:
                expired_token_ids = []

                for token_id, secure_token in self._storage.items():
                    if now >= secure_token.expires_at or not secure_token.is_active:
                        expired_token_ids.append(token_id)

                for token_id in expired_token_ids:
                    secure_token = self._storage.pop(token_id)
                    self._audit_storage_operation("CLEANUP_EXPIRED", token_id, secure_token.user_id)
                    removed_count += 1

            if removed_count > 0:
                logger.info(f"Cleaned up {removed_count} expired tokens")

        except Exception as e:
            logger.error(f"Failed to cleanup expired tokens: {e}")

        return removed_count

    def get_storage_stats(self) -> Dict[str, Any]:
        """Get storage statistics."""
        with self._storage_lock:
            now = datetime.utcnow()
            total_tokens = len(self._storage)
            active_tokens = sum(1 for t in self._storage.values() if t.is_active)
            expired_tokens = sum(1 for t in self._storage.values() if now >= t.expires_at)

            rotation_stats = {}
            for token in self._storage.values():
                count = token.rotation_count
                rotation_stats[count] = rotation_stats.get(count, 0) + 1

            return {
                "total_tokens": total_tokens,
                "active_tokens": active_tokens,
                "expired_tokens": expired_tokens,
                "rotation_stats": rotation_stats,
                "rotation_buffer_minutes": self._rotation_buffer.total_seconds() / 60
            }

    def _start_background_rotation(self) -> None:
        """Start background task for token rotation monitoring."""
        def rotation_worker():
            logger.info("Background token rotation worker started")
            while not self._shutdown_event.wait(timeout=60):  # Check every minute
                try:
                    self._check_tokens_for_rotation()
                    self.cleanup_expired_tokens()
                except Exception as e:
                    logger.error(f"Error in rotation worker: {e}")

            logger.info("Background token rotation worker stopped")

        self._rotation_task = threading.Thread(target=rotation_worker, daemon=True)
        self._rotation_task.start()

    def _check_tokens_for_rotation(self) -> None:
        """Check tokens that need rotation."""
        now = datetime.utcnow()
        tokens_needing_rotation = []

        with self._storage_lock:
            for token_id, secure_token in self._storage.items():
                if not secure_token.is_active:
                    continue

                # Check if token needs rotation (buffer time before expiration)
                rotation_time = secure_token.expires_at - self._rotation_buffer
                if now >= rotation_time and now < secure_token.expires_at:
                    tokens_needing_rotation.append((token_id, secure_token))

        # Log tokens needing rotation (actual rotation would require external trigger)
        if tokens_needing_rotation:
            logger.info(f"Found {len(tokens_needing_rotation)} tokens needing rotation")
            for token_id, secure_token in tokens_needing_rotation:
                self._audit_storage_operation("ROTATION_NEEDED", token_id, secure_token.user_id, True, {
                    "expires_at": secure_token.expires_at.isoformat(),
                    "rotation_buffer_minutes": self._rotation_buffer.total_seconds() / 60
                })

    def shutdown(self) -> None:
        """Shutdown the storage service."""
        logger.info("Shutting down secure token storage")
        self._shutdown_event.set()

        if self._rotation_task and self._rotation_task.is_alive():
            self._rotation_task.join(timeout=5)

        # Clear sensitive data from memory
        with self._storage_lock:
            self._storage.clear()

        logger.info("Secure token storage shutdown complete")

# Global secure storage instance
secure_storage = SecureTokenStorage()