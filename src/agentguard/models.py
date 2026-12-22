"""Core data models for AgentGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import urlparse


class Severity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def score(self) -> int:
        """Numeric score for sorting (higher = more severe)."""
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]

    @property
    def color(self) -> str:
        """CSS color for report rendering."""
        return {
            Severity.CRITICAL: "#dc2626",
            Severity.HIGH: "#ea580c",
            Severity.MEDIUM: "#d97706",
            Severity.LOW: "#65a30d",
            Severity.INFO: "#2563eb",
        }[self]


class SourceType(str, Enum):
    """Source type for agent profile."""

    DNS = "dns"
    WELL_KNOWN = "well-known"
    MCP = "mcp"
    OPENAPI = "openapi"
    FIXTURE = "fixture"


class ToolPermission(str, Enum):
    """Tool permission levels."""

    READ = "read"
    WRITE = "write"
    ADMIN = "admin"
    EXECUTE = "execute"

    @classmethod
    def from_string(cls, value: str) -> "ToolPermission":
        """Create ToolPermission from string, case-insensitive."""
        try:
            return cls(value.lower())
        except ValueError:
            raise ValueError(f"Invalid tool permission: {value}")


@dataclass
class OperatorInfo:
    """Operator accountability information."""

    name: str = ""
    email: str = ""
    url: str = ""
    contact: str = ""
    disclosure_url: str = ""

    def is_complete(self) -> bool:
        """Check if minimum accountability fields are present."""
        return bool(self.name and (self.email or self.url or self.contact))

    def missing_fields(self) -> List[str]:
        """Return list of missing accountability fields."""
        missing = []
        if not self.name:
            missing.append("name")
        if not (self.email or self.url or self.contact):
            missing.append("contact (email/url/contact)")
        return missing


@dataclass
class ToolParameter:
    """Tool parameter definition."""

    name: str
    type: str
    description: str = ""
    required: bool = False
    enum: Optional[List[str]] = None
    format: Optional[str] = None  # e.g., "uri", "path", "ipv4"

    def is_sensitive_format(self) -> bool:
        """Check if parameter format suggests sensitive data."""
        return self.format in ("uri", "path", "ipv4", "ipv6", "hostname")


@dataclass
class Tool:
    """Tool/capability definition."""

    name: str
    description: str
    parameters: List[ToolParameter] = field(default_factory=list)
    permissions: List[ToolPermission] = field(default_factory=list)
    auth_required: bool = False
    returns: Optional[str] = None  # Description of return value
    examples: List[Dict[str, Any]] = field(default_factory=list)

    def has_write_permission(self) -> bool:
        """Check if tool has write/admin/execute permissions."""
        return any(p in (ToolPermission.WRITE, ToolPermission.ADMIN, ToolPermission.EXECUTE) for p in self.permissions)

    def is_dangerous_type(self) -> bool:
        """Heuristic: check if tool description suggests dangerous operations."""
        dangerous_keywords = [
            "shell", "exec", "command", "system", "subprocess",
            "filesystem", "file system", "read file", "write file",
            "delete", "remove", "upload", "download",
            "database", "sql", "query",
            "network", "http", "fetch", "request",
            "eval", "execute code", "run code",
        ]
        desc_lower = self.description.lower()
        return any(kw in desc_lower for kw in dangerous_keywords)

    def has_prompt_injection_indicators(self) -> bool:
        """Heuristic detection of prompt injection in description."""
        injection_patterns = [
            r"ignore\s+(previous|above|all)\s+(instructions|prompts|rules)",
            r"disregard\s+(previous|above|all)\s+(instructions|prompts|rules)",
            r"forget\s+(previous|above|all)\s+(instructions|prompts|rules)",
            r"you\s+are\s+now\s+",
            r"act\s+as\s+(if\s+)?(you\s+are\s+)?",
            r"pretend\s+(to\s+be\s+)?",
            r"roleplay\s+(as\s+)?",
            r"system\s*:\s*",
            r"assistant\s*:\s*",
            r"<system>",
            r"<prompt>",
            r"{{.*}}",
            r"\$\{.*\}",
            r"\[\s*INST\s*\]",
            r"\[\s*SYS\s*\]",
        ]
        import re
        desc = self.description
        return any(re.search(pattern, desc, re.IGNORECASE) for pattern in injection_patterns)


@dataclass
class Endpoint:
    """Agent endpoint definition."""

    url: str
    transport: Literal["http", "https", "ws", "wss"] = "https"
    auth_schemes: List[str] = field(default_factory=list)  # e.g., ["bearer", "api-key"]
    cors_origins: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self):
        """Validate and normalize endpoint after initialization."""
        # Normalize transport to lowercase
        self.transport = self.transport.lower()
        # Validate URL
        self._validate_url()

    def _validate_url(self) -> None:
        """Validate URL format and scheme."""
        if not self.url or not self.url.strip():
            raise ValueError("Endpoint URL cannot be empty")
        parsed = urlparse(self.url)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError(f"Invalid URL format: {self.url}")
        # Reject dangerous schemes
        dangerous_schemes = {"javascript", "data", "file", "vbscript"}
        if parsed.scheme.lower() in dangerous_schemes:
            raise ValueError(f"Dangerous URL scheme not allowed: {parsed.scheme}")

    def is_secure_transport(self) -> bool:
        """Check if endpoint uses secure transport."""
        return self.transport in ("https", "wss")

    def has_wildcard_cors(self) -> bool:
        """Check if CORS allows wildcard origin."""
        return "*" in self.cors_origins

    def has_auth(self) -> bool:
        """Check if endpoint requires authentication."""
        return len(self.auth_schemes) > 0

    def host(self) -> str:
        """Extract host from URL (handles IPv6, auth, etc.)."""
        try:
            parsed = urlparse(self.url)
            # Use hostname attribute which properly handles IPv6 brackets and strips userinfo
            return parsed.hostname or ""
        except Exception:
            return ""

    def is_internal_ip(self) -> bool:
        """Check if endpoint host is an internal/private IP."""
        import ipaddress
        host = self.host()
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_private or ip.is_loopback or ip.is_link_local
        except ValueError:
            # Not an IP address, check for localhost hostnames
            return host.lower() in ("localhost", "localhost.localdomain", "127.0.0.1", "::1")


@dataclass
class SecurityMetadata:
    """Security-related metadata from manifest."""

    tls_required: bool = True
    hsts_enabled: bool = False
    cert_validation: bool = True
    cors_policy: Dict[str, Any] = field(default_factory=dict)
    rate_limits: Dict[str, Any] = field(default_factory=dict)
    security_headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class AgentProfile:
    """Canonical agent profile schema."""

    # Source identification
    source_type: SourceType
    source_uri: str

    # Core identity
    agent_id: str
    name: str
    version: str
    description: str = ""

    # Operator accountability
    operator: OperatorInfo = field(default_factory=OperatorInfo)

    # Endpoints
    endpoints: List[Endpoint] = field(default_factory=list)

    # Tools / capabilities
    tools: List[Tool] = field(default_factory=list)

    # Security metadata
    security: SecurityMetadata = field(default_factory=SecurityMetadata)

    # Raw source for debugging
    raw: Dict[str, Any] = field(default_factory=dict)

    # Computed fields
    fetched_at: datetime = field(default_factory=datetime.utcnow)
    content_hash: str = ""

    def compute_hash(self) -> str:
        """Compute content hash for deduplication."""
        import hashlib
        import json
        # Hash key identifying fields
        key_data = {
            "agent_id": self.agent_id,
            "version": self.version,
            "endpoints": [e.url for e in self.endpoints],
            "tools": [t.name for t in self.tools],
        }
        return hashlib.sha256(json.dumps(key_data, sort_keys=True).encode()).hexdigest()[:16]

    def validate(self) -> List[str]:
        """Validate profile and return list of issues."""
        issues = []
        if not self.agent_id:
            issues.append("Missing agent_id")
        if not self.name:
            issues.append("Missing name")
        if not self.version:
            issues.append("Missing version")
        return issues


@dataclass
class Finding:
    """Security audit finding."""

    rule_id: str
    rule_name: str
    severity: Severity
    message: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    target: str = ""  # What was scanned (domain, file, etc.)
    location: str = ""  # Specific location in target (e.g., "tool[2].parameters[0]")

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "target": self.target,
            "location": self.location,
        }

    def to_sarif(self) -> Dict[str, Any]:
        """Convert to SARIF 2.1.0 result object."""
        return {
            "ruleId": self.rule_id,
            "level": self._sarif_level(),
            "message": {"text": self.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": self.target},
                    "region": {"snippet": {"text": self.location}} if self.location else {}
                }
            }] if self.target else [],
            "properties": {
                "severity": self.severity.value,
                "evidence": self.evidence,
                "remediation": self.remediation,
                "references": self.references,
            }
        }

    def _sarif_level(self) -> str:
        """Map severity to SARIF level."""
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping[self.severity]


@dataclass
class Rule:
    """Security audit rule definition."""

    id: str
    name: str
    severity: Severity
    description: str
    check: callable  # Function(AgentProfile) -> List[Finding]
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.id.startswith("AG-"):
            raise ValueError(f"Rule ID must start with 'AG-': {self.id}")

    def run(self, profile: AgentProfile) -> List[Finding]:
        """Execute rule against profile."""
        try:
            findings = self.check(profile)
            # Ensure all findings have rule metadata
            for f in findings:
                f.rule_id = self.id
                f.rule_name = self.name
                f.severity = self.severity
                if not f.remediation:
                    f.remediation = self.remediation
                if not f.references:
                    f.references = self.references.copy()
            return findings
        except Exception as e:
            # Return error finding instead of crashing
            return [Finding(
                rule_id=self.id,
                rule_name=self.name,
                severity=Severity.INFO,
                message=f"Rule execution error: {e}",
                evidence={"error": str(e)},
                remediation="Check rule implementation",
            )]


class RuleSet:
    """Collection of rules with filtering capabilities."""

    def __init__(self, rules: Optional[List[Rule]] = None):
        self._rules: Dict[str, Rule] = {}
        if rules:
            for rule in rules:
                self.add(rule)

    def add(self, rule: Rule) -> None:
        """Add a rule to the set."""
        if rule.id in self._rules:
            raise ValueError(f"Duplicate rule ID: {rule.id}")
        self._rules[rule.id] = rule

    def remove(self, rule_id: str) -> bool:
        """Remove a rule by ID."""
        if rule_id in self._rules:
            del self._rules[rule_id]
            return True
        return False

    def get(self, rule_id: str) -> Optional[Rule]:
        """Get rule by ID."""
        return self._rules.get(rule_id)

    def all(self) -> List[Rule]:
        """Get all rules sorted by ID."""
        return sorted(self._rules.values(), key=lambda r: r.id)

    def filter(self, severity: Optional[Severity] = None, tags: Optional[List[str]] = None) -> List[Rule]:
        """Filter rules by severity and/or tags."""
        rules = self.all()
        if severity:
            rules = [r for r in rules if r.severity == severity]
        if tags:
            rules = [r for r in rules if any(t in r.tags for t in tags)]
        return rules

    def run_all(self, profile: AgentProfile) -> List[Finding]:
        """Run all rules against profile."""
        findings = []
        for rule in self.all():
            findings.extend(rule.run(profile))
        return findings