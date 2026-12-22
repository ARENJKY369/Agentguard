"""AgentGuard exception hierarchy."""

from typing import Optional


class AgentGuardError(Exception):
    """Base exception for all AgentGuard errors."""

    def __init__(self, message: str, details: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __str__(self) -> str:
        if self.details:
            return f"{self.message} (details: {self.details})"
        return self.message


class DiscoveryError(AgentGuardError):
    """Raised when agent discovery fails (DNS, HTTP, etc.)."""

    def __init__(self, message: str, source: str, details: Optional[dict] = None):
        super().__init__(message, details)
        self.source = source


class ParseError(AgentGuardError):
    """Raised when manifest/metadata parsing fails."""

    def __init__(self, message: str, format_type: str, details: Optional[dict] = None):
        super().__init__(message, details)
        self.format_type = format_type


class AuditError(AgentGuardError):
    """Raised when security audit fails."""

    def __init__(self, message: str, rule_id: Optional[str] = None, details: Optional[dict] = None):
        super().__init__(message, details)
        self.rule_id = rule_id


class ScanError(AgentGuardError):
    """Raised when live endpoint scanning fails."""

    def __init__(self, message: str, target: str, details: Optional[dict] = None):
        super().__init__(message, details)
        self.target = target


class ReportError(AgentGuardError):
    """Raised when report generation fails."""

    def __init__(self, message: str, format: str, details: Optional[dict] = None):
        super().__init__(message, details)
        self.format = format


class ValidationError(AgentGuardError):
    """Raised when data validation fails."""

    def __init__(self, message: str, field: str, value: any, details: Optional[dict] = None):
        super().__init__(message, details)
        self.field = field
        self.value = value