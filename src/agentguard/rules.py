"""Security Rule Definitions for AgentGuard.

Implements the initial 8 security rules (AG-001 through AG-008).
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Any, Dict, List, Optional

from .models import (
    AgentProfile,
    Finding,
    Rule,
    Severity,
    ToolPermission,
    Endpoint,
    Tool,
    ToolParameter,
)


# ============================================================================
# AG-001: Missing TLS Enforcement
# ============================================================================
def check_tls_enforcement(profile: AgentProfile) -> List[Finding]:
    """AG-001: All endpoints must use HTTPS/TLS."""
    findings = []
    for i, endpoint in enumerate(profile.endpoints):
        if not endpoint.is_secure_transport():
            findings.append(Finding(
                rule_id="AG-001",
                rule_name="Missing TLS Enforcement",
                severity=Severity.CRITICAL,
                message=f"Endpoint uses insecure transport: {endpoint.transport.upper()}",
                evidence={
                    "endpoint_url": endpoint.url,
                    "transport": endpoint.transport,
                    "endpoint_index": i,
                },
                remediation="Configure all agent endpoints to use HTTPS/WSS only. Obtain valid TLS certificates and enforce HTTPS via HSTS.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"endpoints[{i}].transport",
            ))
    return findings


# ============================================================================
# AG-002: Missing Operator Identity
# ============================================================================
def check_operator_identity(profile: AgentProfile) -> List[Finding]:
    """AG-002: Operator name must be provided for accountability."""
    findings = []
    if not profile.operator.name:
        findings.append(Finding(
            rule_id="AG-002",
            rule_name="Missing Operator Identity",
            severity=Severity.HIGH,
            message="Operator name is missing - no accountable party identified",
            evidence={
                "operator_fields": {
                    "name": profile.operator.name,
                    "email": profile.operator.email,
                    "url": profile.operator.url,
                    "contact": profile.operator.contact,
                },
            },
            remediation="Add operator.name field to manifest with the legal entity or individual responsible for this agent.",
            references=[
                "https://owasp.org/www-project-ai-security-and-privacy-guide/",
                "https://www.iso.org/standard/42102.html",
            ],
            target=profile.source_uri,
            location="operator.name",
        ))
    return findings


# ============================================================================
# AG-003: Missing Operator Contact
# ============================================================================
def check_operator_contact(profile: AgentProfile) -> List[Finding]:
    """AG-003: Operator must have contact information (email, URL, or contact)."""
    findings = []
    if not (profile.operator.email or profile.operator.url or profile.operator.contact):
        findings.append(Finding(
            rule_id="AG-003",
            rule_name="Missing Operator Contact",
            severity=Severity.HIGH,
            message="No operator contact information provided (email, URL, or contact)",
            evidence={
                "operator_fields": {
                    "email": profile.operator.email,
                    "url": profile.operator.url,
                    "contact": profile.operator.contact,
                },
            },
            remediation="Add at least one contact method: operator.email, operator.url, or operator.contact for security reporting and accountability.",
            references=[
                "https://owasp.org/www-project-ai-security-and-privacy-guide/",
                "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html",
            ],
            target=profile.source_uri,
            location="operator.(email|url|contact)",
        ))
    return findings


# ============================================================================
# AG-004: Unauthenticated Write Tool
# ============================================================================
def check_unauthenticated_write_tool(profile: AgentProfile) -> List[Finding]:
    """AG-004: Tools with write permissions must require authentication."""
    findings = []
    for i, tool in enumerate(profile.tools):
        if tool.has_write_permission() and not tool.auth_required:
            findings.append(Finding(
                rule_id="AG-004",
                rule_name="Unauthenticated Write Tool",
                severity=Severity.CRITICAL,
                message=f"Tool '{tool.name}' has write/admin/execute permissions but does not require authentication",
                evidence={
                    "tool_name": tool.name,
                    "permissions": [p.value for p in tool.permissions],
                    "auth_required": tool.auth_required,
                    "tool_index": i,
                },
                remediation="Set auth_required: true for all tools with write, admin, or execute permissions. Implement proper authentication (OAuth, API keys, mTLS) on the endpoint.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"tools[{i}].auth_required",
            ))
    return findings


# ============================================================================
# AG-005: Shell Command Execution Tool
# ============================================================================
def check_shell_execution_tool(profile: AgentProfile) -> List[Finding]:
    """AG-005: Tools that execute shell commands are high risk."""
    findings = []
    shell_keywords = [
        "shell", "exec", "command", "system", "subprocess",
        "bash", "sh ", "cmd ", "powershell",
        "run command", "execute command",
    ]

    for i, tool in enumerate(profile.tools):
        desc_lower = tool.description.lower()
        name_lower = tool.name.lower()

        is_shell_tool = any(kw in desc_lower for kw in shell_keywords) or \
                       any(kw in name_lower for kw in ["shell", "exec", "command", "terminal"])

        # Also check parameters for command-like formats
        for param in tool.parameters:
            if param.format in ("command", "shell") or \
               "command" in param.name.lower() or \
               "script" in param.name.lower():
                is_shell_tool = True
                break

        if is_shell_tool:
            findings.append(Finding(
                rule_id="AG-005",
                rule_name="Shell Command Execution Tool",
                severity=Severity.CRITICAL,
                message=f"Tool '{tool.name}' appears to execute shell commands - high risk for command injection",
                evidence={
                    "tool_name": tool.name,
                    "description": tool.description[:500],
                    "parameters": [p.name for p in tool.parameters],
                    "tool_index": i,
                },
                remediation="Avoid shell execution tools. If absolutely required: 1) Use allowlists for commands, 2) Implement strict input validation, 3) Run in sandboxed environment, 4) Require strong authentication, 5) Audit all executions.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
                    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"tools[{i}]",
            ))
    return findings


# ============================================================================
# AG-006: Filesystem Access Tool
# ============================================================================
def check_filesystem_access_tool(profile: AgentProfile) -> List[Finding]:
    """AG-006: Tools with filesystem access are high risk."""
    findings = []
    fs_keywords = [
        "file system", "filesystem", "read file", "write file",
        "delete file", "list directory", "create directory",
        "upload", "download", "path traversal", "directory traversal",
        "open(", "fopen", "file:", "readfile", "writefile",
    ]

    for i, tool in enumerate(profile.tools):
        desc_lower = tool.description.lower()
        name_lower = tool.name.lower()

        is_fs_tool = any(kw in desc_lower for kw in fs_keywords) or \
                     any(kw in name_lower for kw in ["file", "fs", "directory", "path"])

        # Check parameters for path-like formats
        for param in tool.parameters:
            if param.format in ("path", "file-path", "directory") or \
               "path" in param.name.lower() or \
               "file" in param.name.lower():
                is_fs_tool = True
                break

        if is_fs_tool:
            findings.append(Finding(
                rule_id="AG-006",
                rule_name="Filesystem Access Tool",
                severity=Severity.HIGH,
                message=f"Tool '{tool.name}' provides filesystem access - risk of path traversal and data exfiltration",
                evidence={
                    "tool_name": tool.name,
                    "description": tool.description[:500],
                    "parameters": [{"name": p.name, "format": p.format} for p in tool.parameters],
                    "tool_index": i,
                },
                remediation="Restrict filesystem tools: 1) Use sandboxed/chrooted environments, 2) Validate and sanitize all paths (resolve, check allowlist), 3) Block path traversal sequences (../, ..\\), 4) Require authentication, 5) Implement rate limiting.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"tools[{i}]",
            ))
    return findings


# ============================================================================
# AG-007: Permissive CORS
# ============================================================================
def check_permissive_cors(profile: AgentProfile) -> List[Finding]:
    """AG-007: CORS wildcard origin without credentials is risky."""
    findings = []
    for i, endpoint in enumerate(profile.endpoints):
        if endpoint.has_wildcard_cors():
            # Check if credentials are allowed with wildcard (invalid combo)
            findings.append(Finding(
                rule_id="AG-007",
                rule_name="Permissive CORS Configuration",
                severity=Severity.MEDIUM,
                message=f"Endpoint allows wildcard CORS origin (*) - may expose agent to cross-origin attacks",
                evidence={
                    "endpoint_url": endpoint.url,
                    "cors_origins": endpoint.cors_origins,
                    "endpoint_index": i,
                },
                remediation="Restrict CORS to specific trusted origins. If wildcard is required, ensure credentials are not allowed (Access-Control-Allow-Credentials: false).",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
                ],
                target=profile.source_uri,
                location=f"endpoints[{i}].cors_origins",
            ))
    return findings


# ============================================================================
# AG-008: Prompt Injection in Tool Description
# ============================================================================
def check_prompt_injection(profile: AgentProfile) -> List[Finding]:
    """AG-008: Detect prompt injection patterns in tool descriptions."""
    findings = []
    for i, tool in enumerate(profile.tools):
        if tool.has_prompt_injection_indicators():
            findings.append(Finding(
                rule_id="AG-008",
                rule_name="Prompt Injection in Tool Description",
                severity=Severity.HIGH,
                message=f"Tool '{tool.name}' description contains potential prompt injection patterns",
                evidence={
                    "tool_name": tool.name,
                    "description": tool.description[:1000],
                    "tool_index": i,
                },
                remediation="Review and sanitize tool descriptions. Remove any instructional text that attempts to override system behavior. Use structured parameters instead of natural language instructions in descriptions.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
                    "https://llm-attacks.org/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"tools[{i}].description",
            ))
    return findings


# ============================================================================
# AG-009: Missing Endpoints Declaration
# ============================================================================
def check_missing_endpoints(profile: AgentProfile) -> List[Finding]:
    """AG-009: Agent must declare at least one endpoint."""
    findings = []
    if not profile.endpoints:
        findings.append(Finding(
            rule_id="AG-009",
            rule_name="Missing Endpoints Declaration",
            severity=Severity.HIGH,
            message="Agent declares no endpoints - cannot verify TLS, auth, or network security posture",
            evidence={
                "endpoints_count": 0,
            },
            remediation="Add at least one endpoint to the manifest with url, transport, and auth_schemes fields.",
            references=[
                "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
            ],
            target=profile.source_uri,
            location="endpoints",
        ))
    return findings


# ============================================================================
# Rule Registry
# ============================================================================
INITIAL_RULES = [
    Rule(
        id="AG-001",
        name="Missing TLS Enforcement",
        severity=Severity.CRITICAL,
        description="All agent endpoints must use HTTPS/TLS for transport security",
        check=check_tls_enforcement,
        remediation="Configure all agent endpoints to use HTTPS/WSS only. Obtain valid TLS certificates and enforce HTTPS via HSTS.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
        ],
        tags=["tls", "transport", "network"],
    ),
    Rule(
        id="AG-002",
        name="Missing Operator Identity",
        severity=Severity.HIGH,
        description="Operator name must be provided for accountability",
        check=check_operator_identity,
        remediation="Add operator.name field to manifest with the legal entity or individual responsible for this agent.",
        references=[
            "https://owasp.org/www-project-ai-security-and-privacy-guide/",
            "https://www.iso.org/standard/42102.html",
        ],
        tags=["identity", "accountability", "governance"],
    ),
    Rule(
        id="AG-003",
        name="Missing Operator Contact",
        severity=Severity.HIGH,
        description="Operator must have contact information for security reporting",
        check=check_operator_contact,
        remediation="Add at least one contact method: operator.email, operator.url, or operator.contact.",
        references=[
            "https://owasp.org/www-project-ai-security-and-privacy-guide/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html",
        ],
        tags=["identity", "accountability", "contact"],
    ),
    Rule(
        id="AG-004",
        name="Unauthenticated Write Tool",
        severity=Severity.CRITICAL,
        description="Tools with write/admin/execute permissions must require authentication",
        check=check_unauthenticated_write_tool,
        remediation="Set auth_required: true for all tools with write, admin, or execute permissions. Implement proper authentication on the endpoint.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        ],
        tags=["auth", "authorization", "tool-safety"],
    ),
    Rule(
        id="AG-005",
        name="Shell Command Execution Tool",
        severity=Severity.CRITICAL,
        description="Tools that execute shell commands pose critical command injection risk",
        check=check_shell_execution_tool,
        remediation="Avoid shell execution tools. If required: use allowlists, strict validation, sandboxing, strong auth, and audit logging.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
        ],
        tags=["injection", "tool-safety", "rce"],
    ),
    Rule(
        id="AG-006",
        name="Filesystem Access Tool",
        severity=Severity.HIGH,
        description="Tools with filesystem access risk path traversal and data exfiltration",
        check=check_filesystem_access_tool,
        remediation="Restrict filesystem tools: sandboxed env, path validation/sanitization, block traversal, auth, rate limiting.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
            "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Cheat_Sheet.html",
        ],
        tags=["injection", "tool-safety", "path-traversal"],
    ),
    Rule(
        id="AG-007",
        name="Permissive CORS Configuration",
        severity=Severity.MEDIUM,
        description="CORS wildcard origin (*) may expose agent to cross-origin attacks",
        check=check_permissive_cors,
        remediation="Restrict CORS to specific trusted origins. If wildcard required, ensure credentials not allowed.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        ],
        tags=["cors", "network", "misconfiguration"],
    ),
    Rule(
        id="AG-008",
        name="Prompt Injection in Tool Description",
        severity=Severity.HIGH,
        description="Tool descriptions contain patterns indicative of prompt injection attempts",
        check=check_prompt_injection,
        remediation="Review and sanitize tool descriptions. Remove instructional text that attempts to override system behavior.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
            "https://llm-attacks.org/",
            "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Cheat_Sheet.html",
        ],
        tags=["injection", "prompt-injection", "llm-security"],
    ),
    Rule(
        id="AG-009",
        name="Missing Endpoints Declaration",
        severity=Severity.HIGH,
        description="Agent must declare at least one endpoint for security verification",
        check=check_missing_endpoints,
        remediation="Add at least one endpoint to the manifest with url, transport, and auth_schemes fields.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
        ],
        tags=["endpoints", "configuration", "governance"],
    ),
]


def get_initial_ruleset() -> List[Rule]:
    """Get the initial 8 rules as a list."""
    return INITIAL_RULES.copy()