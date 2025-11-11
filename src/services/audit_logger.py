"""
Comprehensive Audit Logging Service for OBO Token Operations

Provides enterprise-grade audit logging with structured events, secure signatures,
and integration with Azure Log Analytics for compliance and monitoring.
"""

import asyncio
import aiohttp
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Union
import logging
import hashlib
import hmac
import base64
from dataclasses import dataclass, asdict
from enum import Enum
from app_config import Config
from utils.keyvault import get_secret

logger = logging.getLogger(__name__)

class AuditEventType(Enum):
    """Standard audit event types for consistent logging."""
    AUTHENTICATION_SUCCESS = "AUTH_SUCCESS"
    AUTHENTICATION_FAILURE = "AUTH_FAILURE"
    TOKEN_ACQUISITION = "TOKEN_ACQUIRED"
    TOKEN_REFRESH = "TOKEN_REFRESHED"
    TOKEN_EXPIRATION = "TOKEN_EXPIRED"
    TOKEN_REVOCATION = "TOKEN_REVOKED"
    API_ACCESS = "API_ACCESS"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    DATA_ACCESS = "DATA_ACCESS"
    SYSTEM_ERROR = "SYSTEM_ERROR"
    SECURITY_VIOLATION = "SECURITY_VIOLATION"

class AuditSeverity(Enum):
    """Audit event severity levels."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

@dataclass
class AuditEvent:
    """Structured audit event with comprehensive metadata."""
    event_id: str
    event_type: AuditEventType
    severity: AuditSeverity
    timestamp: datetime
    user_id: str
    user_name: str
    tenant_id: str
    source_ip: str
    user_agent: str
    operation: str
    resource: str
    result: str
    details: Dict[str, Any]
    session_id: str
    correlation_id: str
    risk_score: int
    compliance_tags: List[str]

class AuditLogger:
    """
    Enterprise audit logging service with Azure Log Analytics integration.

    Features:
    - Structured audit events with HMAC signatures
    - Async Azure Log Analytics integration
    - Configurable retention and batching
    - Compliance-ready event formatting
    - Real-time monitoring capabilities
    """

    def __init__(self):
        """Initialize audit logger with Azure Log Analytics integration."""
        self._workspace_id = Config.LOG_ANALYTICS_WORKSPACE_ID
        self._log_analytics_url = None
        self._signing_key = None
        self._batch_events = []
        self._batch_size = 100
        self._batch_timeout = 30  # seconds

        self._init_logging_configuration()

    def _init_logging_configuration(self) -> None:
        """Initialize logging configuration and Azure integration."""
        try:
            # Get Log Analytics workspace key
            if self._workspace_id:
                self._log_analytics_url = f"https://{self._workspace_id}.ods.opinsights.azure.com/api/logs"
                workspace_key = get_secret("log-analytics-key")
                if workspace_key:
                    self._workspace_key = workspace_key
                    logger.info("Azure Log Analytics integration initialized")
                else:
                    logger.warning("Log Analytics workspace key not found - using local logging only")
            else:
                logger.info("Log Analytics workspace ID not configured - using local logging only")

            # Get audit signing key
            self._signing_key = get_secret("audit-signing-key")
            if not self._signing_key:
                logger.warning("Audit signing key not found - using default")
                self._signing_key = base64.b64encode(b"default-audit-signing-key-change-me").decode()

        except Exception as e:
            logger.error(f"Failed to initialize audit logger: {e}")
            # Use defaults for basic functionality
            self._signing_key = base64.b64encode(b"default-audit-signing-key-change-me").decode()

    def _generate_event_id(self) -> str:
        """Generate unique event ID."""
        import uuid
        return str(uuid.uuid4())

    def _calculate_risk_score(self, event_type: AuditEventType, details: Dict[str, Any]) -> int:
        """Calculate risk score based on event type and context."""
        base_scores = {
            AuditEventType.AUTHENTICATION_FAILURE: 70,
            AuditEventType.PERMISSION_DENIED: 60,
            AuditEventType.SECURITY_VIOLATION: 90,
            AuditEventType.SYSTEM_ERROR: 40,
            AuditEventType.TOKEN_REVOCATION: 50,
            AuditEventType.API_ACCESS: 20,
            AuditEventType.DATA_ACCESS: 30,
        }

        base_score = base_scores.get(event_type, 10)

        # Adjust based on context
        if details.get("failed_attempts", 0) > 3:
            base_score += 20
        if details.get("privileged_operation", False):
            base_score += 15
        if details.get("external_ip", False):
            base_score += 10

        return min(base_score, 100)

    def _get_compliance_tags(self, event_type: AuditEventType, operation: str) -> List[str]:
        """Get compliance tags for the event."""
        tags = ["SOC2", "ISO27001"]

        if event_type in [AuditEventType.AUTHENTICATION_SUCCESS, AuditEventType.AUTHENTICATION_FAILURE]:
            tags.extend(["ACCESS_CONTROL", "IDENTITY_MANAGEMENT"])

        if "GDPR" in operation.upper() or "PII" in operation.upper():
            tags.append("GDPR")

        if event_type == AuditEventType.DATA_ACCESS:
            tags.append("DATA_PROTECTION")

        return tags

    def _sign_event(self, event_data: Dict[str, Any]) -> str:
        """Generate HMAC signature for event integrity."""
        try:
            # Create canonical string for signing
            canonical_fields = [
                event_data.get("event_id", ""),
                event_data.get("event_type", ""),
                event_data.get("timestamp", ""),
                event_data.get("user_id", ""),
                event_data.get("operation", ""),
                event_data.get("result", "")
            ]

            canonical_string = "|".join(str(field) for field in canonical_fields)

            # Generate HMAC signature
            signing_key = base64.b64decode(self._signing_key)
            signature = hmac.new(
                signing_key,
                canonical_string.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()

            return signature

        except Exception as e:
            logger.error(f"Failed to sign audit event: {e}")
            return "signature_error"

    async def log_event(
        self,
        event_type: AuditEventType,
        user_id: str,
        operation: str,
        result: str = "SUCCESS",
        user_name: str = "unknown",
        tenant_id: str = "unknown",
        source_ip: str = "unknown",
        user_agent: str = "unknown",
        resource: str = "unknown",
        details: Optional[Dict[str, Any]] = None,
        session_id: str = "unknown",
        correlation_id: str = "unknown",
        severity: Optional[AuditSeverity] = None
    ) -> str:
        """
        Log comprehensive audit event.

        Args:
            event_type: Type of audit event
            user_id: User identifier
            operation: Operation being performed
            result: Operation result (SUCCESS, FAILURE, ERROR)
            user_name: User display name
            tenant_id: Azure AD tenant ID
            source_ip: Source IP address
            user_agent: User agent string
            resource: Resource being accessed
            details: Additional event details
            session_id: Session identifier
            correlation_id: Request correlation ID
            severity: Event severity (auto-calculated if not provided)

        Returns:
            Event ID for tracking
        """
        try:
            # Create audit event
            event_id = self._generate_event_id()
            timestamp = datetime.now(timezone.utc)

            # Calculate severity if not provided
            if severity is None:
                risk_score = self._calculate_risk_score(event_type, details or {})
                if risk_score >= 80:
                    severity = AuditSeverity.CRITICAL
                elif risk_score >= 60:
                    severity = AuditSeverity.HIGH
                elif risk_score >= 40:
                    severity = AuditSeverity.MEDIUM
                else:
                    severity = AuditSeverity.LOW

            # Create structured event
            audit_event = AuditEvent(
                event_id=event_id,
                event_type=event_type,
                severity=severity,
                timestamp=timestamp,
                user_id=user_id,
                user_name=user_name,
                tenant_id=tenant_id,
                source_ip=source_ip,
                user_agent=user_agent,
                operation=operation,
                resource=resource,
                result=result,
                details=details or {},
                session_id=session_id,
                correlation_id=correlation_id,
                risk_score=self._calculate_risk_score(event_type, details or {}),
                compliance_tags=self._get_compliance_tags(event_type, operation)
            )

            # Convert to dictionary and add signature
            event_dict = asdict(audit_event)
            event_dict["timestamp"] = timestamp.isoformat()
            event_dict["event_type"] = event_type.value
            event_dict["severity"] = severity.value
            event_dict["signature"] = self._sign_event(event_dict)

            # Log locally
            logger.info(f"AUDIT: {event_type.value} - {operation} - {result} - User: {user_name} ({user_id})")
            logger.debug(f"Audit event details: {json.dumps(event_dict, indent=2)}")

            # Send to Azure Log Analytics if configured
            if self._workspace_id and hasattr(self, '_workspace_key'):
                await self._send_to_log_analytics(event_dict)

            # Add to batch for additional processing
            self._batch_events.append(event_dict)

            # Process batch if full
            if len(self._batch_events) >= self._batch_size:
                await self._process_event_batch()

            return event_id

        except Exception as e:
            logger.error(f"Failed to log audit event: {e}")
            return "logging_error"

    async def _send_to_log_analytics(self, event_data: Dict[str, Any]) -> bool:
        """Send audit event to Azure Log Analytics."""
        try:
            if not self._workspace_id or not hasattr(self, '_workspace_key'):
                return False

            # Prepare Log Analytics request
            log_type = "MCPAuditEvents"
            timestamp = datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S GMT')

            # Create request body
            body = json.dumps([event_data])
            body_bytes = body.encode('utf-8')

            # Create signature for Log Analytics API
            string_to_hash = f"POST\n{len(body_bytes)}\napplication/json\nx-ms-date:{timestamp}\n/api/logs"
            bytes_to_hash = string_to_hash.encode('utf-8')
            decoded_key = base64.b64decode(self._workspace_key)
            encoded_hash = base64.b64encode(hmac.new(decoded_key, bytes_to_hash, digestmod=hashlib.sha256).digest()).decode()
            authorization = f"SharedKey {self._workspace_id}:{encoded_hash}"

            headers = {
                'Content-Type': 'application/json',
                'Authorization': authorization,
                'Log-Type': log_type,
                'x-ms-date': timestamp,
                'time-generated-field': 'timestamp'
            }

            # Send to Log Analytics
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self._log_analytics_url}?api-version=2016-04-01",
                    data=body,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as response:
                    if response.status == 200:
                        logger.debug("Audit event sent to Log Analytics successfully")
                        return True
                    else:
                        logger.warning(f"Failed to send audit event to Log Analytics: {response.status}")
                        return False

        except Exception as e:
            logger.error(f"Error sending audit event to Log Analytics: {e}")
            return False

    async def _process_event_batch(self) -> None:
        """Process batch of audit events for additional analysis."""
        if not self._batch_events:
            return

        try:
            # Analyze batch for patterns
            high_risk_events = [e for e in self._batch_events if e.get("risk_score", 0) >= 70]
            failed_auth_count = len([e for e in self._batch_events if e.get("event_type") == "AUTH_FAILURE"])

            if high_risk_events:
                logger.warning(f"Batch contains {len(high_risk_events)} high-risk events")

            if failed_auth_count >= 5:
                logger.critical(f"High number of authentication failures in batch: {failed_auth_count}")

            # Clear processed batch
            self._batch_events.clear()

        except Exception as e:
            logger.error(f"Error processing audit event batch: {e}")

    async def log_obo_token_operation(
        self,
        operation: str,
        user_id: str,
        user_name: str,
        tenant_id: str,
        scope: str,
        success: bool = True,
        error_details: Optional[str] = None,
        source_ip: str = "unknown",
        correlation_id: str = "unknown"
    ) -> str:
        """Log OBO token-specific operations."""
        event_type = AuditEventType.TOKEN_ACQUISITION if "acquire" in operation.lower() else AuditEventType.API_ACCESS
        result = "SUCCESS" if success else "FAILURE"

        details = {
            "scope": scope,
            "token_operation": operation
        }

        if error_details:
            details["error"] = error_details

        return await self.log_event(
            event_type=event_type,
            user_id=user_id,
            operation=f"OBO_TOKEN_{operation.upper()}",
            result=result,
            user_name=user_name,
            tenant_id=tenant_id,
            source_ip=source_ip,
            resource=scope,
            details=details,
            correlation_id=correlation_id
        )

    async def log_graph_api_operation(
        self,
        endpoint: str,
        method: str,
        user_id: str,
        user_name: str,
        status_code: int,
        source_ip: str = "unknown",
        correlation_id: str = "unknown"
    ) -> str:
        """Log Microsoft Graph API operations."""
        success = 200 <= status_code < 300
        result = "SUCCESS" if success else "FAILURE"

        event_type = AuditEventType.DATA_ACCESS if method in ["GET", "POST"] else AuditEventType.API_ACCESS

        details = {
            "http_method": method,
            "status_code": status_code,
            "api_endpoint": endpoint
        }

        return await self.log_event(
            event_type=event_type,
            user_id=user_id,
            operation=f"GRAPH_API_{method}",
            result=result,
            user_name=user_name,
            source_ip=source_ip,
            resource=endpoint,
            details=details,
            correlation_id=correlation_id
        )

    def get_audit_stats(self) -> Dict[str, Any]:
        """Get audit logging statistics."""
        return {
            "batch_size": self._batch_size,
            "batch_timeout": self._batch_timeout,
            "current_batch_count": len(self._batch_events),
            "log_analytics_enabled": bool(self._workspace_id and hasattr(self, '_workspace_key')),
            "signing_key_configured": bool(self._signing_key)
        }

# Global audit logger instance
audit_logger = AuditLogger()