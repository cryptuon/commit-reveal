"""
Cryptographic audit trail implementation for commit-reveal operations.

This module provides comprehensive logging and audit capabilities for
security-critical operations in the commit-reveal scheme.
"""

import hashlib
import hmac
import json
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from .validation import sanitize_filename

_GENESIS = "0" * 64
_write_lock = threading.Lock()


def _hash_fields(fields: dict[str, Any]) -> str:
    data = json.dumps(fields, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _parse_audit_record(line: str) -> dict[str, Any]:
    """Parse one audit JSONL line; raise JSONDecodeError/TypeError/ValueError when malformed."""
    record = json.loads(line.strip())
    if not isinstance(record, dict):
        raise TypeError("record is not a JSON object")
    timestamp = record.get("timestamp")
    if timestamp is None:
        raise ValueError("timestamp is missing")
    if not isinstance(timestamp, str):
        raise TypeError("timestamp must be a string")
    try:
        datetime.fromisoformat(timestamp)
    except ValueError as e:
        raise ValueError(f"invalid timestamp: {e}") from e
    return record


class AuditEvent:
    """Represents a single audit event."""

    def __init__(
        self,
        event_type: str,
        operation: str,
        details: dict[str, Any],
        success: bool = True,
        user_id: str | None = None,
        session_id: str | None = None,
        prev_hash: str = _GENESIS,
    ):
        self.event_id = str(uuid.uuid4())
        self.timestamp = datetime.now(timezone.utc)
        self.event_type = event_type
        self.operation = operation
        self.details = details
        self.success = success
        self.user_id = user_id
        self.session_id = session_id

        self.prev_hash = prev_hash
        self.integrity_hash = self._compute_integrity_hash()

    def _compute_integrity_hash(self) -> str:
        return _hash_fields(self._fields())

    def _fields(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "operation": self.operation,
            "details": self.details,
            "success": self.success,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "prev_hash": self.prev_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        """Convert audit event to dictionary."""
        return {**self._fields(), "integrity_hash": self.integrity_hash}

    def verify_integrity(self) -> bool:
        """Verify the integrity hash of this event."""
        return hmac.compare_digest(self._compute_integrity_hash(), self.integrity_hash)


class AuditTrail:
    """
    Cryptographic audit trail for commit-reveal operations.

    Provides tamper-evident logging of all security-critical operations
    with integrity verification and secure storage.
    """

    def __init__(self, audit_dir: Path | None = None):
        """
        Initialize the audit trail.

        Args:
            audit_dir: Directory for audit logs (default: ~/.commit-reveal/audit)
        """
        if audit_dir is None:
            home = Path.home()
            audit_dir = home / ".commit-reveal" / "audit"

        self.audit_dir = audit_dir

        # Thread-local storage for session context
        self._local = threading.local()

        self.log_file = self.audit_dir / "audit.jsonl"

    def _ensure_log_file(self) -> None:
        """Ensure audit log file exists with proper permissions."""
        self.audit_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not self.log_file.exists():
            self.log_file.touch(mode=0o600)
        else:
            # Ensure secure permissions
            self.log_file.chmod(0o600)

    def set_session_context(self, user_id: str | None = None) -> str:
        """
        Set session context for audit logging.

        Args:
            user_id: Optional user identifier

        Returns:
            Session ID for this audit session
        """
        session_id = str(uuid.uuid4())
        self._local.session_id = session_id
        self._local.user_id = user_id
        return session_id

    def get_session_context(self) -> tuple[str | None, str | None]:
        """Get current session context."""
        user_id = getattr(self._local, "user_id", None)
        session_id = getattr(self._local, "session_id", None)
        return user_id, session_id

    def log_event(
        self,
        event_type: str,
        operation: str,
        details: dict[str, Any],
        success: bool = True,
    ) -> str:
        """
        Log an audit event.

        Args:
            event_type: Type of event (e.g., 'commit', 'reveal', 'zkp')
            operation: Specific operation performed
            details: Event-specific details (sanitized)
            success: Whether the operation succeeded

        Returns:
            Event ID of the logged event
        """
        user_id, session_id = self.get_session_context()

        # Sanitize details to remove sensitive information
        sanitized_details = self._sanitize_details(details)

        # Create audit event
        event = AuditEvent(
            event_type=event_type,
            operation=operation,
            details=sanitized_details,
            success=success,
            user_id=user_id,
            session_id=session_id,
        )

        # Write to audit log
        self._write_event(event)

        return event.event_id

    def _sanitize_details(self, details: dict[str, Any]) -> dict[str, Any]:
        """
        Sanitize event details to remove sensitive information.

        Args:
            details: Raw event details

        Returns:
            Sanitized details safe for logging
        """
        sanitized: dict[str, Any] = {}

        for key, value in details.items():
            # Never log sensitive values
            if key.lower() in ("value", "plaintext", "secret", "password"):
                sanitized[key] = "[REDACTED]"
            # Log lengths instead of actual data for bytes/strings
            elif key.lower() in ("salt", "commitment", "signature"):
                if isinstance(value, (bytes, str)):
                    sanitized[f"{key}_length"] = len(value)
                    sanitized[f"{key}_type"] = type(value).__name__
                else:
                    sanitized[key] = str(value)
            # Log hash algorithm names
            elif key.lower() == "hash_algorithm":
                sanitized[key] = str(value)
            # Log boolean flags and numbers
            elif isinstance(value, (bool, int, float)):
                sanitized[key] = value
            # For other types, log type and length if applicable
            else:
                sanitized[f"{key}_type"] = type(value).__name__
                if hasattr(value, "__len__"):
                    sanitized[f"{key}_length"] = len(value)

        return sanitized

    @staticmethod
    def _prepare_append(log: BinaryIO) -> str:
        """Finish any missing newline and return the last hash without a full scan."""
        size = log.seek(0, 2)
        if not size:
            return _GENESIS
        window = 4096
        while True:
            log.seek(max(0, size - window))
            data = log.read()
            tail = data.rstrip(b"\r\n")
            if window >= size or b"\n" in tail:
                break
            window *= 2

        if not data.endswith(b"\n"):
            log.write(b"\n")
        try:
            digest = json.loads(tail.rsplit(b"\n", 1)[-1])["integrity_hash"]
            if isinstance(digest, str):
                return digest
        except (ValueError, KeyError, TypeError):
            # Keep logging after a malformed record. Verification flags the damage.
            pass
        return _GENESIS

    def _write_event(self, event: AuditEvent) -> None:
        """Link and append under one lock, including across AuditTrail instances."""
        try:
            self._ensure_log_file()
            with _write_lock, self.log_file.open("a+b") as log:
                event.prev_hash = self._prepare_append(log)
                event.integrity_hash = event._compute_integrity_hash()
                record = json.dumps(event.to_dict(), separators=(",", ":"))
                log.write(record.encode("utf-8") + b"\n")
        except OSError as e:
            # Log to stderr if we can't write to audit log
            import sys

            print(f"AUDIT ERROR: Failed to write audit event: {e}", file=sys.stderr)

    def log_commit(
        self, commitment_name: str, hash_algorithm: str, success: bool = True
    ) -> str:
        """Log a commit operation."""
        return self.log_event(
            event_type="commit",
            operation="create_commitment",
            details={
                "commitment_name": sanitize_filename(commitment_name),
                "hash_algorithm": hash_algorithm,
            },
            success=success,
        )

    def log_reveal(self, commitment_name: str, success: bool = True) -> str:
        """Log a reveal operation."""
        return self.log_event(
            event_type="reveal",
            operation="reveal_commitment",
            details={
                "commitment_name": sanitize_filename(commitment_name),
            },
            success=success,
        )

    def log_zkp_creation(self, commitment_name: str, success: bool = True) -> str:
        """Log a ZKP proof creation."""
        return self.log_event(
            event_type="zkp",
            operation="create_proof",
            details={
                "commitment_name": sanitize_filename(commitment_name),
            },
            success=success,
        )

    def log_zkp_verification(
        self, commitment_name: str, verification_result: bool
    ) -> str:
        """Log a ZKP proof verification."""
        return self.log_event(
            event_type="zkp",
            operation="verify_proof",
            details={
                "commitment_name": sanitize_filename(commitment_name),
                "verification_result": verification_result,
            },
            success=True,  # Operation succeeded, result is in details
        )

    def log_migration(self, commitment_name: str, success: bool = True) -> str:
        """Log a data migration operation."""
        return self.log_event(
            event_type="migration",
            operation="migrate_commitment",
            details={
                "commitment_name": sanitize_filename(commitment_name),
            },
            success=success,
        )

    def log_deletion(self, commitment_name: str, success: bool = True) -> str:
        """Log a commitment deletion."""
        return self.log_event(
            event_type="deletion",
            operation="delete_commitment",
            details={
                "commitment_name": sanitize_filename(commitment_name),
            },
            success=success,
        )

    def get_events(
        self,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        event_type: str | None = None,
        user_id: str | None = None,
        session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Retrieve audit events with optional filtering.

        Args:
            start_time: Filter events after this time
            end_time: Filter events before this time
            event_type: Filter by event type
            user_id: Filter by user ID
            session_id: Filter by session ID

        Returns:
            List of matching audit events
        """
        events = []

        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        event_data = _parse_audit_record(line)
                    except (json.JSONDecodeError, TypeError, ValueError):
                        # Skip malformed log entries
                        continue

                    # Apply filters
                    if start_time or end_time:
                        event_time = datetime.fromisoformat(event_data["timestamp"])
                        if start_time and event_time < start_time:
                            continue
                        if end_time and event_time > end_time:
                            continue

                    if event_type and event_data.get("event_type") != event_type:
                        continue

                    if user_id and event_data.get("user_id") != user_id:
                        continue

                    if session_id and event_data.get("session_id") != session_id:
                        continue

                    events.append(event_data)

        except OSError:
            # Return empty list if log file doesn't exist or can't be read
            pass

        return events

    def verify_integrity(self) -> dict[str, Any]:
        """
        Verify the integrity of all audit events.

        Returns:
            Dictionary with verification results
        """
        total_events = 0
        verified_events = 0
        failed_events = []
        unchained_events = 0
        chained = False
        previous = _GENESIS
        required = {"event_id", "event_type", "operation", "details", "success"}

        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        fields = _parse_audit_record(line)
                        if not required.issubset(fields):
                            raise ValueError("Missing event fields")
                        digest = fields.pop("integrity_hash")
                        if "prev_hash" in fields:
                            chained = True
                            linked = hmac.compare_digest(fields["prev_hash"], previous)
                        else:
                            unchained_events += 1
                            linked = not chained
                        valid = hmac.compare_digest(_hash_fields(fields), digest)
                    except (ValueError, KeyError, TypeError) as e:
                        failed_events.append(
                            {"line": line_num, "error": f"Parse error: {e}"}
                        )
                        continue

                    total_events += 1
                    previous = digest
                    if valid and linked:
                        verified_events += 1
                    else:
                        failed_events.append(
                            {
                                "line": line_num,
                                "event_id": fields["event_id"],
                                "timestamp": fields["timestamp"],
                                "error": (
                                    "Hash mismatch" if linked else "Broken hash chain"
                                ),
                            }
                        )

        except OSError:
            return {"error": "Could not read audit log file"}

        return {
            "total_events": total_events,
            "verified_events": verified_events,
            "failed_events": failed_events,
            "unchained_events": unchained_events,
            "integrity_verified": len(failed_events) == 0,
        }

    def export_audit_report(self, output_file: Path) -> None:
        """
        Export a comprehensive audit report.

        Args:
            output_file: Path to write the audit report
        """
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "audit_log_file": str(self.log_file),
            "integrity_check": self.verify_integrity(),
            "events": self.get_events(),
        }

        # Write to a temporary file that is created with mode 0o600, then move
        # it into place, so the report is never readable by other users.
        output_file = Path(output_file)
        fd, tmp_name = tempfile.mkstemp(
            dir=output_file.parent, prefix=f".{output_file.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            os.replace(tmp_name, output_file)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise


# Global audit trail instance
_audit_trail: AuditTrail | None = None
_audit_lock = threading.Lock()


def get_audit_trail() -> AuditTrail:
    """Get the global audit trail instance."""
    global _audit_trail

    if _audit_trail is None:
        with _audit_lock:
            if _audit_trail is None:
                _audit_trail = AuditTrail()

    return _audit_trail


def set_audit_trail(audit_trail: AuditTrail) -> None:
    """Set the global audit trail instance."""
    global _audit_trail
    with _audit_lock:
        _audit_trail = audit_trail
