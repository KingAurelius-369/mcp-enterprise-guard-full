"""
Automatic Token Refresh and Expiration Handling Service

Provides enterprise-grade automatic token refresh and expiration handling
with configurable schedules, retry logic, and comprehensive monitoring.
"""

import asyncio
import time
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Callable
import logging
import threading
from dataclasses import dataclass
from services.obo_token_manager import token_manager
from services.secure_storage import secure_storage
from services.audit_logger import audit_logger, AuditEventType
from utils.get_obo_token import get_obo_token

logger = logging.getLogger(__name__)

@dataclass
class RefreshTask:
    """Task for token refresh with scheduling metadata."""
    token_id: str
    user_assertion: str
    scope: str
    user_id: str
    next_refresh: datetime
    retry_count: int
    max_retries: int
    last_attempt: Optional[datetime]
    failure_reason: Optional[str]

class TokenRefreshScheduler:
    """
    Automatic token refresh scheduler with intelligent retry and monitoring.

    Features:
    - Automatic token refresh before expiration
    - Exponential backoff retry logic
    - Configurable refresh windows and intervals
    - Health monitoring and alerting
    - Thread-safe operations with proper cleanup
    """

    def __init__(
        self,
        refresh_buffer_minutes: int = 5,
        check_interval_seconds: int = 30,
        max_retry_attempts: int = 3,
        retry_backoff_multiplier: float = 2.0
    ):
        """
        Initialize token refresh scheduler.

        Args:
            refresh_buffer_minutes: Minutes before expiration to trigger refresh
            check_interval_seconds: How often to check for tokens needing refresh
            max_retry_attempts: Maximum retry attempts for failed refreshes
            retry_backoff_multiplier: Multiplier for exponential backoff
        """
        self._refresh_buffer = timedelta(minutes=refresh_buffer_minutes)
        self._check_interval = check_interval_seconds
        self._max_retries = max_retry_attempts
        self._retry_backoff_multiplier = retry_backoff_multiplier

        # Tracking and scheduling
        self._refresh_tasks: Dict[str, RefreshTask] = {}
        self._tasks_lock = threading.RLock()
        self._scheduler_running = False
        self._scheduler_task = None
        self._shutdown_event = threading.Event()

        # Statistics
        self._stats = {
            "total_refreshes_attempted": 0,
            "successful_refreshes": 0,
            "failed_refreshes": 0,
            "currently_scheduled": 0,
            "last_check_time": None
        }

        # Callbacks for monitoring
        self._on_refresh_success: List[Callable[[str, Dict], None]] = []
        self._on_refresh_failure: List[Callable[[str, str, int], None]] = []

    def start(self) -> None:
        """Start the token refresh scheduler."""
        if self._scheduler_running:
            logger.warning("Token refresh scheduler is already running")
            return

        logger.info(f"Starting token refresh scheduler (check interval: {self._check_interval}s)")

        self._scheduler_running = True
        self._shutdown_event.clear()

        # Start background scheduler task
        def scheduler_worker():
            logger.info("Token refresh scheduler worker started")

            while self._scheduler_running and not self._shutdown_event.wait(timeout=self._check_interval):
                try:
                    self._check_and_refresh_tokens()
                    self._stats["last_check_time"] = datetime.utcnow()
                except Exception as e:
                    logger.error(f"Error in token refresh scheduler: {e}")

            logger.info("Token refresh scheduler worker stopped")

        self._scheduler_task = threading.Thread(target=scheduler_worker, daemon=True)
        self._scheduler_task.start()

    def stop(self) -> None:
        """Stop the token refresh scheduler."""
        logger.info("Stopping token refresh scheduler")

        self._scheduler_running = False
        self._shutdown_event.set()

        if self._scheduler_task and self._scheduler_task.is_alive():
            self._scheduler_task.join(timeout=10)

        with self._tasks_lock:
            self._refresh_tasks.clear()

        logger.info("Token refresh scheduler stopped")

    def schedule_token_refresh(
        self,
        token_id: str,
        user_assertion: str,
        scope: str,
        user_id: str,
        expires_at: datetime
    ) -> None:
        """
        Schedule automatic token refresh.

        Args:
            token_id: Token identifier
            user_assertion: User's access token for OBO flow
            scope: Token scope
            user_id: User identifier
            expires_at: Token expiration time
        """
        try:
            # Calculate refresh time (buffer before expiration)
            refresh_time = expires_at - self._refresh_buffer

            # Don't schedule if token expires very soon
            if refresh_time <= datetime.utcnow():
                logger.warning(f"Token {token_id} expires too soon to schedule refresh")
                return

            refresh_task = RefreshTask(
                token_id=token_id,
                user_assertion=user_assertion,
                scope=scope,
                user_id=user_id,
                next_refresh=refresh_time,
                retry_count=0,
                max_retries=self._max_retries,
                last_attempt=None,
                failure_reason=None
            )

            with self._tasks_lock:
                self._refresh_tasks[token_id] = refresh_task
                self._stats["currently_scheduled"] = len(self._refresh_tasks)

            logger.info(f"Scheduled token refresh for {token_id} at {refresh_time}")

            # Audit the scheduling
            asyncio.create_task(
                audit_logger.log_event(
                    event_type=AuditEventType.TOKEN_ACQUISITION,
                    user_id=user_id,
                    operation="SCHEDULE_TOKEN_REFRESH",
                    result="SUCCESS",
                    resource=token_id,
                    details={
                        "scope": scope,
                        "expires_at": expires_at.isoformat(),
                        "refresh_scheduled_at": refresh_time.isoformat()
                    }
                )
            )

        except Exception as e:
            logger.error(f"Error scheduling token refresh for {token_id}: {e}")

    def unschedule_token_refresh(self, token_id: str) -> bool:
        """
        Remove token from refresh schedule.

        Args:
            token_id: Token identifier

        Returns:
            True if token was unscheduled, False if not found
        """
        try:
            with self._tasks_lock:
                removed_task = self._refresh_tasks.pop(token_id, None)
                self._stats["currently_scheduled"] = len(self._refresh_tasks)

            if removed_task:
                logger.info(f"Unscheduled token refresh for {token_id}")
                return True
            else:
                logger.debug(f"Token {token_id} was not scheduled for refresh")
                return False

        except Exception as e:
            logger.error(f"Error unscheduling token refresh for {token_id}: {e}")
            return False

    def _check_and_refresh_tokens(self) -> None:
        """Check for tokens needing refresh and process them."""
        now = datetime.utcnow()
        tokens_to_refresh = []

        # Find tokens needing refresh
        with self._tasks_lock:
            for token_id, refresh_task in self._refresh_tasks.items():
                if now >= refresh_task.next_refresh:
                    tokens_to_refresh.append((token_id, refresh_task))

        # Process tokens needing refresh
        for token_id, refresh_task in tokens_to_refresh:
            asyncio.create_task(self._refresh_token_async(token_id, refresh_task))

    async def _refresh_token_async(self, token_id: str, refresh_task: RefreshTask) -> None:
        """Asynchronously refresh a token with retry logic."""
        try:
            self._stats["total_refreshes_attempted"] += 1
            refresh_task.last_attempt = datetime.utcnow()

            logger.info(f"Attempting to refresh token {token_id} (attempt {refresh_task.retry_count + 1})")

            # Attempt token refresh using OBO flow
            try:
                scope_list = refresh_task.scope.split()
                token_result = get_obo_token(refresh_task.user_assertion, scope_list)

                if "access_token" not in token_result:
                    raise RuntimeError("No access token in refresh response")

                # Update token in manager
                new_expires_in = token_result.get("expires_in", 3600)
                new_expires_at = datetime.utcnow() + timedelta(seconds=new_expires_in)

                # Update token manager cache
                cache_result = token_manager.refresh_token(
                    refresh_task.user_assertion,
                    refresh_task.scope
                )

                # Update secure storage if token exists there
                secure_storage.rotate_token(
                    token_id,
                    token_result["access_token"],
                    new_expires_in
                )

                # Reschedule next refresh
                self.schedule_token_refresh(
                    token_id,
                    refresh_task.user_assertion,
                    refresh_task.scope,
                    refresh_task.user_id,
                    new_expires_at
                )

                # Remove from current refresh tasks
                with self._tasks_lock:
                    self._refresh_tasks.pop(token_id, None)
                    self._stats["currently_scheduled"] = len(self._refresh_tasks)

                self._stats["successful_refreshes"] += 1

                # Audit successful refresh
                await audit_logger.log_event(
                    event_type=AuditEventType.TOKEN_REFRESH,
                    user_id=refresh_task.user_id,
                    operation="TOKEN_REFRESH_SUCCESS",
                    result="SUCCESS",
                    resource=token_id,
                    details={
                        "scope": refresh_task.scope,
                        "retry_count": refresh_task.retry_count,
                        "new_expires_at": new_expires_at.isoformat()
                    }
                )

                logger.info(f"Token {token_id} refreshed successfully")

                # Call success callbacks
                for callback in self._on_refresh_success:
                    try:
                        callback(token_id, {
                            "scope": refresh_task.scope,
                            "user_id": refresh_task.user_id,
                            "new_expires_at": new_expires_at
                        })
                    except Exception as cb_error:
                        logger.error(f"Error in refresh success callback: {cb_error}")

            except Exception as refresh_error:
                # Handle refresh failure
                refresh_task.retry_count += 1
                refresh_task.failure_reason = str(refresh_error)
                self._stats["failed_refreshes"] += 1

                logger.warning(f"Token refresh failed for {token_id}: {refresh_error}")

                # Audit failed refresh
                await audit_logger.log_event(
                    event_type=AuditEventType.TOKEN_ACQUISITION,
                    user_id=refresh_task.user_id,
                    operation="TOKEN_REFRESH_FAILURE",
                    result="FAILURE",
                    resource=token_id,
                    details={
                        "scope": refresh_task.scope,
                        "retry_count": refresh_task.retry_count,
                        "error": str(refresh_error)
                    }
                )

                # Retry logic
                if refresh_task.retry_count < refresh_task.max_retries:
                    # Calculate next retry time with exponential backoff
                    backoff_minutes = (2 ** refresh_task.retry_count) * self._retry_backoff_multiplier
                    next_retry = datetime.utcnow() + timedelta(minutes=backoff_minutes)

                    refresh_task.next_refresh = next_retry

                    logger.info(f"Scheduling retry #{refresh_task.retry_count} for token {token_id} at {next_retry}")
                else:
                    # Max retries exceeded
                    logger.error(f"Max refresh retries exceeded for token {token_id}")

                    # Remove from refresh tasks
                    with self._tasks_lock:
                        self._refresh_tasks.pop(token_id, None)
                        self._stats["currently_scheduled"] = len(self._refresh_tasks)

                    # Audit max retries exceeded
                    await audit_logger.log_event(
                        event_type=AuditEventType.TOKEN_ACQUISITION,
                        user_id=refresh_task.user_id,
                        operation="TOKEN_REFRESH_MAX_RETRIES",
                        result="FAILURE",
                        resource=token_id,
                        details={
                            "scope": refresh_task.scope,
                            "max_retries": refresh_task.max_retries,
                            "final_error": refresh_task.failure_reason
                        }
                    )

                    # Call failure callbacks
                    for callback in self._on_refresh_failure:
                        try:
                            callback(token_id, refresh_task.failure_reason, refresh_task.retry_count)
                        except Exception as cb_error:
                            logger.error(f"Error in refresh failure callback: {cb_error}")

        except Exception as e:
            logger.error(f"Unexpected error in token refresh for {token_id}: {e}")

    def add_refresh_success_callback(self, callback: Callable[[str, Dict], None]) -> None:
        """Add callback for successful token refresh."""
        self._on_refresh_success.append(callback)

    def add_refresh_failure_callback(self, callback: Callable[[str, str, int], None]) -> None:
        """Add callback for failed token refresh."""
        self._on_refresh_failure.append(callback)

    def get_scheduled_tokens(self) -> List[Dict[str, Any]]:
        """Get list of currently scheduled tokens."""
        with self._tasks_lock:
            scheduled = []
            for token_id, refresh_task in self._refresh_tasks.items():
                scheduled.append({
                    "token_id": token_id,
                    "user_id": refresh_task.user_id,
                    "scope": refresh_task.scope,
                    "next_refresh": refresh_task.next_refresh.isoformat(),
                    "retry_count": refresh_task.retry_count,
                    "max_retries": refresh_task.max_retries,
                    "last_attempt": refresh_task.last_attempt.isoformat() if refresh_task.last_attempt else None,
                    "failure_reason": refresh_task.failure_reason
                })
            return scheduled

    def get_scheduler_stats(self) -> Dict[str, Any]:
        """Get scheduler statistics."""
        with self._tasks_lock:
            stats = self._stats.copy()
            stats.update({
                "is_running": self._scheduler_running,
                "check_interval_seconds": self._check_interval,
                "refresh_buffer_minutes": self._refresh_buffer.total_seconds() / 60,
                "max_retry_attempts": self._max_retries,
                "retry_backoff_multiplier": self._retry_backoff_multiplier,
                "active_refresh_tasks": len(self._refresh_tasks)
            })

            if stats["last_check_time"]:
                stats["last_check_time"] = stats["last_check_time"].isoformat()

            return stats

    def force_refresh_token(self, token_id: str) -> bool:
        """Force immediate refresh of a scheduled token."""
        try:
            with self._tasks_lock:
                refresh_task = self._refresh_tasks.get(token_id)

            if not refresh_task:
                logger.warning(f"Token {token_id} not found in refresh schedule")
                return False

            # Schedule immediate refresh
            refresh_task.next_refresh = datetime.utcnow()

            logger.info(f"Forcing immediate refresh for token {token_id}")
            return True

        except Exception as e:
            logger.error(f"Error forcing token refresh for {token_id}: {e}")
            return False

# Global token refresh scheduler instance
refresh_scheduler = TokenRefreshScheduler()