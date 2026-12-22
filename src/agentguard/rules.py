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
# AG-010: SSRF Risk in Tool Parameters
# ============================================================================
def check_ssrf_risk(profile: AgentProfile) -> List[Finding]:
    """AG-010: Tool parameters that accept URLs/IPs may enable SSRF."""
    findings = []
    ssrf_param_names = {"url", "uri", "endpoint", "target", "host", "address", "callback", "webhook", "redirect", "forward"}
    ssrf_param_formats = {"uri", "url", "ipv4", "ipv6", "hostname", "ip"}

    for i, tool in enumerate(profile.tools):
        for j, param in enumerate(tool.parameters):
            param_name_lower = param.name.lower()
            is_ssrf_vector = (
                param_name_lower in ssrf_param_names or
                any(kw in param_name_lower for kw in ssrf_param_names) or
                param.format in ssrf_param_formats
            )
            if is_ssrf_vector:
                findings.append(Finding(
                    rule_id="AG-010",
                    rule_name="SSRF Risk in Tool Parameter",
                    severity=Severity.HIGH,
                    message=f"Tool '{tool.name}' parameter '{param.name}' accepts URLs/IPs - potential SSRF vector",
                    evidence={
                        "tool_name": tool.name,
                        "parameter_name": param.name,
                        "parameter_format": param.format,
                        "tool_index": i,
                        "parameter_index": j,
                    },
                    remediation="Validate and sanitize all URL/IP parameters: use allowlists, block private/internal IPs, enforce scheme restrictions (https only), and implement timeout limits.",
                    references=[
                        "https://owasp.org/www-project-top-ten/2021/A10_2021-Server-Side_Request_Forgery",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
                    ],
                    target=profile.source_uri,
                    location=f"tools[{i}].parameters[{j}]",
                ))
    return findings


# ============================================================================
# AG-011: Open Redirect Risk
# ============================================================================
def check_open_redirect_risk(profile: AgentProfile) -> List[Finding]:
    """AG-011: Tool parameters that accept redirect URLs may enable open redirects."""
    findings = []
    redirect_param_names = {"redirect", "redirect_url", "return_url", "return_to", "next", "continue", "goto", "url", "target", "destination", "forward"}

    for i, tool in enumerate(profile.tools):
        for j, param in enumerate(tool.parameters):
            param_name_lower = param.name.lower()
            is_redirect_vector = param_name_lower in redirect_param_names or any(kw in param_name_lower for kw in redirect_param_names)
            if is_redirect_vector:
                findings.append(Finding(
                    rule_id="AG-011",
                    rule_name="Open Redirect Risk",
                    severity=Severity.MEDIUM,
                    message=f"Tool '{tool.name}' parameter '{param.name}' may enable open redirects",
                    evidence={
                        "tool_name": tool.name,
                        "parameter_name": param.name,
                        "tool_index": i,
                        "parameter_index": j,
                    },
                    remediation="Validate redirect URLs against an allowlist of trusted domains. Reject relative URLs and external domains not explicitly permitted.",
                    references=[
                        "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
                    ],
                    target=profile.source_uri,
                    location=f"tools[{i}].parameters[{j}]",
                ))
    return findings


# ============================================================================
# AG-012: Internal IP Exposure in Endpoints
# ============================================================================
def check_internal_ip_exposure(profile: AgentProfile) -> List[Finding]:
    """AG-012: Endpoints exposing internal/private IPs."""
    findings = []
    for i, endpoint in enumerate(profile.endpoints):
        if endpoint.is_internal_ip():
            findings.append(Finding(
                rule_id="AG-012",
                rule_name="Internal IP Exposure in Endpoint",
                severity=Severity.MEDIUM,
                message=f"Endpoint exposes internal/private IP address: {endpoint.host()}",
                evidence={
                    "endpoint_url": endpoint.url,
                    "host": endpoint.host(),
                    "endpoint_index": i,
                },
                remediation="Use public hostnames or load balancers instead of direct internal IPs. If internal access is required, restrict via network policies (VPC, security groups) and authentication.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
                ],
                target=profile.source_uri,
                location=f"endpoints[{i}].url",
            ))
    return findings


# ============================================================================
# AG-013: Missing HSTS Header
# ============================================================================
def check_missing_hsts(profile: AgentProfile) -> List[Finding]:
    """AG-013: HTTPS endpoints should declare HSTS."""
    findings = []
    for i, endpoint in enumerate(profile.endpoints):
        if endpoint.is_secure_transport():
            # Check if HSTS is declared in security metadata
            hsts_enabled = profile.security.hsts_enabled
            # Also check endpoint headers for HSTS
            has_hsts_header = any(
                k.lower() == "strict-transport-security" for k in endpoint.headers.keys()
            )
            if not hsts_enabled and not has_hsts_header:
                findings.append(Finding(
                    rule_id="AG-013",
                    rule_name="Missing HSTS Header",
                    severity=Severity.MEDIUM,
                    message=f"HTTPS endpoint missing HSTS (Strict-Transport-Security) header",
                    evidence={
                        "endpoint_url": endpoint.url,
                        "endpoint_index": i,
                    },
                    remediation="Enable HSTS with appropriate max-age (e.g., max-age=31536000; includeSubDomains; preload). Configure at load balancer or application level.",
                    references=[
                        "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
                    ],
                    target=profile.source_uri,
                    location=f"endpoints[{i}]",
                ))
    return findings


# ============================================================================
# AG-014: Certificate Validation Disabled
# ============================================================================
def check_cert_validation_disabled(profile: AgentProfile) -> List[Finding]:
    """AG-014: TLS certificate validation should not be disabled."""
    findings = []
    if not profile.security.cert_validation:
        findings.append(Finding(
            rule_id="AG-014",
            rule_name="Certificate Validation Disabled",
            severity=Severity.HIGH,
            message="TLS certificate validation is explicitly disabled in security metadata",
            evidence={
                "cert_validation": profile.security.cert_validation,
            },
            remediation="Enable certificate validation (cert_validation: true). Never disable TLS verification in production. Use proper CA certificates or mTLS for internal services.",
            references=[
                "https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",
                "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
            ],
            target=profile.source_uri,
            location="security.cert_validation",
        ))
    return findings


# ============================================================================
# AG-015: Weak Auth Scheme (API Key in Query Param)
# ============================================================================
def check_weak_auth_scheme(profile: AgentProfile) -> List[Finding]:
    """AG-015: API keys in query parameters are insecure."""
    findings = []
    weak_schemes = {"api-key-query", "apikey-query", "key-query", "token-query"}
    for i, endpoint in enumerate(profile.endpoints):
        for scheme in endpoint.auth_schemes:
            if scheme.lower() in weak_schemes:
                findings.append(Finding(
                    rule_id="AG-015",
                    rule_name="Weak Auth Scheme (API Key in Query)",
                    severity=Severity.MEDIUM,
                    message=f"Endpoint uses insecure authentication scheme: {scheme} (API key in query parameter)",
                    evidence={
                        "endpoint_url": endpoint.url,
                        "auth_scheme": scheme,
                        "endpoint_index": i,
                    },
                    remediation="Use Authorization header (Bearer token) or custom header for API keys. Query parameters are logged in server logs, browser history, and Referer headers.",
                    references=[
                        "https://owasp.org/www-project-top-ten/2021/A07_2021-Identification_and_Authentication_Failures",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
                    ],
                    target=profile.source_uri,
                    location=f"endpoints[{i}].auth_schemes",
                ))
    return findings


# ============================================================================
# AG-016: Tool Parameter Injection (Path Traversal)
# ============================================================================
def check_tool_param_injection(profile: AgentProfile) -> List[Finding]:
    """AG-016: Tool parameters accepting file paths may enable path traversal."""
    findings = []
    path_param_formats = {"path", "file-path", "directory", "filepath"}
    path_param_names = {"path", "file", "directory", "folder", "filepath", "filename", "file_name"}

    for i, tool in enumerate(profile.tools):
        for j, param in enumerate(tool.parameters):
            param_name_lower = param.name.lower()
            is_path_vector = (
                param.format in path_param_formats or
                param_name_lower in path_param_names or
                any(kw in param_name_lower for kw in path_param_names)
            )
            if is_path_vector:
                findings.append(Finding(
                    rule_id="AG-016",
                    rule_name="Tool Parameter Injection (Path Traversal)",
                    severity=Severity.HIGH,
                    message=f"Tool '{tool.name}' parameter '{param.name}' accepts file paths - risk of path traversal",
                    evidence={
                        "tool_name": tool.name,
                        "parameter_name": param.name,
                        "parameter_format": param.format,
                        "tool_index": i,
                        "parameter_index": j,
                    },
                    remediation="Validate and sanitize all path parameters: resolve to absolute path, ensure it's within allowed directory (chroot/jail), reject '..' and symlinks, use allowlists.",
                    references=[
                        "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Cheat_Sheet.html",
                    ],
                    target=profile.source_uri,
                    location=f"tools[{i}].parameters[{j}]",
                ))
    return findings


# ============================================================================
# AG-017: Oversized Manifest
# ============================================================================
def check_oversized_manifest(profile: AgentProfile) -> List[Finding]:
    """AG-017: Manifests exceeding reasonable size limits."""
    findings = []
    # Check raw manifest size if available
    raw_size = 0
    if profile.raw:
        import json
        try:
            raw_size = len(json.dumps(profile.raw).encode("utf-8"))
        except Exception:
            pass

    # Heuristic: count endpoints, tools, parameters
    total_elements = len(profile.endpoints) + len(profile.tools)
    for tool in profile.tools:
        total_elements += len(tool.parameters)

    if raw_size > 1_000_000 or total_elements > 500:  # 1MB or 500 elements
        findings.append(Finding(
            rule_id="AG-017",
            rule_name="Oversized Manifest",
            severity=Severity.LOW,
            message=f"Manifest is unusually large ({raw_size} bytes, {total_elements} elements) - may indicate bloat or DoS attempt",
            evidence={
                "raw_size_bytes": raw_size,
                "total_elements": total_elements,
                "endpoints_count": len(profile.endpoints),
                "tools_count": len(profile.tools),
            },
            remediation="Keep manifests minimal. Remove unused endpoints/tools. Large manifests increase parsing time and attack surface.",
            references=[
                "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
            ],
            target=profile.source_uri,
            location="manifest",
        ))
    return findings


# ============================================================================
# AG-018: Missing Responsible Disclosure Policy
# ============================================================================
def check_missing_disclosure(profile: AgentProfile) -> List[Finding]:
    """AG-018: Operator should declare a responsible disclosure policy."""
    findings = []
    if not profile.operator.disclosure_url:
        findings.append(Finding(
            rule_id="AG-018",
            rule_name="Missing Responsible Disclosure Policy",
            severity=Severity.MEDIUM,
            message="No responsible disclosure URL provided for security vulnerability reporting",
            evidence={
                "operator": {
                    "name": profile.operator.name,
                    "disclosure_url": profile.operator.disclosure_url,
                },
            },
            remediation="Add operator.disclosure_url with a link to your vulnerability disclosure policy (e.g., security.txt, bug bounty program, or security contact page).",
            references=[
                "https://owasp.org/www-project-ai-security-and-privacy-guide/",
                "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html",
                "https://securitytxt.org/",
            ],
            target=profile.source_uri,
            location="operator.disclosure_url",
        ))
    return findings


# ============================================================================
# AG-019: Encoded Payloads in Tool Description
# ============================================================================
def check_encoded_payloads(profile: AgentProfile) -> List[Finding]:
    """AG-019: Tool descriptions containing encoded/obfuscated payloads."""
    findings = []
    import base64

    for i, tool in enumerate(profile.tools):
        desc = tool.description
        suspicious = False
        evidence_details = []

        # Check for base64-like strings
        b64_matches = re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', desc)
        for match in b64_matches:
            try:
                decoded = base64.b64decode(match).decode("utf-8", errors="ignore")
                if any(kw in decoded.lower() for kw in ["script", "eval", "exec", "system", "shell", "ignore", "prompt", "instruction"]):
                    suspicious = True
                    evidence_details.append(f"Base64 decoded contains suspicious content: {decoded[:100]}")
            except Exception:
                pass

        # Check for hex-encoded strings
        hex_matches = re.findall(r'(?:0x)?[0-9a-fA-F]{40,}', desc)
        for match in hex_matches:
            try:
                decoded = bytes.fromhex(match.replace("0x", "")).decode("utf-8", errors="ignore")
                if any(kw in decoded.lower() for kw in ["script", "eval", "exec", "system", "shell", "ignore", "prompt", "instruction"]):
                    suspicious = True
                    evidence_details.append(f"Hex decoded contains suspicious content: {decoded[:100]}")
            except Exception:
                pass

        # Check for URL-encoded suspicious patterns
        if "%3c" in desc.lower() or "%3e" in desc.lower():  # < >
            suspicious = True
            evidence_details.append("URL-encoded angle brackets detected")

        if suspicious:
            findings.append(Finding(
                rule_id="AG-019",
                rule_name="Encoded Payloads in Tool Description",
                severity=Severity.HIGH,
                message=f"Tool '{tool.name}' description contains encoded/obfuscated suspicious content",
                evidence={
                    "tool_name": tool.name,
                    "description": desc[:500],
                    "details": evidence_details,
                    "tool_index": i,
                },
                remediation="Remove encoded/obfuscated content from tool descriptions. Use plain, clear descriptions. If dynamic content is needed, use structured parameters.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
                    "https://llm-attacks.org/",
                ],
                target=profile.source_uri,
                location=f"tools[{i}].description",
            ))
    return findings


# ============================================================================
# AG-020: Unauthenticated Admin/Privileged Tool
# ============================================================================
def check_unauthenticated_admin_tool(profile: AgentProfile) -> List[Finding]:
    """AG-020: Admin/privileged tools must require authentication."""
    findings = []
    admin_keywords = {"admin", "administrator", "root", "superuser", "privileged", "management", "config", "configuration", "delete", "destroy", "purge", "reset"}

    for i, tool in enumerate(profile.tools):
        name_lower = tool.name.lower()
        desc_lower = tool.description.lower()
        is_admin_tool = any(kw in name_lower for kw in admin_keywords) or any(kw in desc_lower for kw in admin_keywords)

        # Also check for admin permission
        has_admin_perm = ToolPermission.ADMIN in tool.permissions

        if (is_admin_tool or has_admin_perm) and not tool.auth_required:
            findings.append(Finding(
                rule_id="AG-020",
                rule_name="Unauthenticated Admin/Privileged Tool",
                severity=Severity.CRITICAL,
                message=f"Tool '{tool.name}' appears to be an admin/privileged tool but does not require authentication",
                evidence={
                    "tool_name": tool.name,
                    "permissions": [p.value for p in tool.permissions],
                    "auth_required": tool.auth_required,
                    "matched_keywords": [kw for kw in admin_keywords if kw in name_lower or kw in desc_lower],
                    "tool_index": i,
                },
                remediation="Require strong authentication (mTLS, OAuth, API keys) for all admin tools. Implement RBAC and audit logging for privileged operations.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"tools[{i}]",
            ))
    return findings


# ============================================================================
# AG-021: Tool Output Not Sanitized (XSS Vector)
# ============================================================================
def check_tool_output_unsanitized(profile: AgentProfile) -> List[Finding]:
    """AG-021: Tools returning unsanitized HTML/JS may enable XSS."""
    findings = []
    # Heuristic: check if tool returns HTML/JS content or mentions rendering
    xss_keywords = {"html", "javascript", "script", "render", "template", "markup", "dom", "innerhtml", "eval", "document.write"}

    for i, tool in enumerate(profile.tools):
        returns = (tool.returns or "").lower()
        desc = tool.description.lower()
        is_xss_vector = any(kw in returns for kw in xss_keywords) or any(kw in desc for kw in xss_keywords)

        # Also check for tools that output user-controlled data
        if tool.parameters:
            for param in tool.parameters:
                if param.format in {"html", "javascript", "script"}:
                    is_xss_vector = True
                    break

        if is_xss_vector and not tool.auth_required:
            findings.append(Finding(
                rule_id="AG-021",
                rule_name="Tool Output Not Sanitized (XSS Vector)",
                severity=Severity.HIGH,
                message=f"Tool '{tool.name}' returns HTML/JS content without sanitization - potential XSS vector",
                evidence={
                    "tool_name": tool.name,
                    "returns": tool.returns,
                    "description": tool.description[:500],
                    "parameters": [{"name": p.name, "format": p.format} for p in tool.parameters],
                    "tool_index": i,
                },
                remediation="Sanitize all tool outputs: use allowlists for HTML tags, escape user input, implement CSP headers, avoid returning raw HTML/JS. Require authentication for tools that render content.",
                references=[
                    "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
                target=profile.source_uri,
                location=f"tools[{i}]",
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
    Rule(
        id="AG-010",
        name="SSRF Risk in Tool Parameter",
        severity=Severity.HIGH,
        description="Tool parameters accepting URLs/IPs may enable Server-Side Request Forgery",
        check=check_ssrf_risk,
        remediation="Validate and sanitize all URL/IP parameters: use allowlists, block private/internal IPs, enforce scheme restrictions (https only), and implement timeout limits.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A10_2021-Server-Side_Request_Forgery",
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        ],
        tags=["ssrf", "network", "tool-safety"],
    ),
    Rule(
        id="AG-011",
        name="Open Redirect Risk",
        severity=Severity.MEDIUM,
        description="Tool parameters accepting redirect URLs may enable open redirects",
        check=check_open_redirect_risk,
        remediation="Validate redirect URLs against an allowlist of trusted domains. Reject relative URLs and external domains not explicitly permitted.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        ],
        tags=["redirect", "network", "tool-safety"],
    ),
    Rule(
        id="AG-012",
        name="Internal IP Exposure in Endpoint",
        severity=Severity.MEDIUM,
        description="Endpoints exposing internal/private IP addresses",
        check=check_internal_ip_exposure,
        remediation="Use public hostnames or load balancers instead of direct internal IPs. If internal access is required, restrict via network policies (VPC, security groups) and authentication.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
        ],
        tags=["network", "ssrf", "misconfiguration"],
    ),
    Rule(
        id="AG-013",
        name="Missing HSTS Header",
        severity=Severity.MEDIUM,
        description="HTTPS endpoints missing Strict-Transport-Security header",
        check=check_missing_hsts,
        remediation="Enable HSTS with appropriate max-age (e.g., max-age=31536000; includeSubDomains; preload). Configure at load balancer or application level.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
        ],
        tags=["tls", "hsts", "network"],
    ),
    Rule(
        id="AG-014",
        name="Certificate Validation Disabled",
        severity=Severity.HIGH,
        description="TLS certificate validation explicitly disabled",
        check=check_cert_validation_disabled,
        remediation="Enable certificate validation (cert_validation: true). Never disable TLS verification in production. Use proper CA certificates or mTLS for internal services.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
        ],
        tags=["tls", "cert-validation", "network"],
    ),
    Rule(
        id="AG-015",
        name="Weak Auth Scheme (API Key in Query)",
        severity=Severity.MEDIUM,
        description="API keys in query parameters are insecure",
        check=check_weak_auth_scheme,
        remediation="Use Authorization header (Bearer token) or custom header for API keys. Query parameters are logged in server logs, browser history, and Referer headers.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A07_2021-Identification_and_Authentication_Failures",
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        ],
        tags=["auth", "api-key", "misconfiguration"],
    ),
    Rule(
        id="AG-016",
        name="Tool Parameter Injection (Path Traversal)",
        severity=Severity.HIGH,
        description="Tool parameters accepting file paths may enable path traversal",
        check=check_tool_param_injection,
        remediation="Validate and sanitize all path parameters: resolve to absolute path, ensure it's within allowed directory (chroot/jail), reject '..' and symlinks, use allowlists.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
            "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Cheat_Sheet.html",
        ],
        tags=["path-traversal", "injection", "tool-safety"],
    ),
    Rule(
        id="AG-017",
        name="Oversized Manifest",
        severity=Severity.LOW,
        description="Manifests exceeding reasonable size limits",
        check=check_oversized_manifest,
        remediation="Keep manifests minimal. Remove unused endpoints/tools. Large manifests increase parsing time and attack surface.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",
        ],
        tags=["dos", "misconfiguration", "governance"],
    ),
    Rule(
        id="AG-018",
        name="Missing Responsible Disclosure Policy",
        severity=Severity.MEDIUM,
        description="Operator should declare a responsible disclosure policy",
        check=check_missing_disclosure,
        remediation="Add operator.disclosure_url with a link to your vulnerability disclosure policy (e.g., security.txt, bug bounty program, or security contact page).",
        references=[
            "https://owasp.org/www-project-ai-security-and-privacy-guide/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html",
            "https://securitytxt.org/",
        ],
        tags=["disclosure", "governance", "accountability"],
    ),
    Rule(
        id="AG-019",
        name="Encoded Payloads in Tool Description",
        severity=Severity.HIGH,
        description="Tool descriptions containing encoded/obfuscated suspicious content",
        check=check_encoded_payloads,
        remediation="Remove encoded/obfuscated content from tool descriptions. Use plain, clear descriptions. If dynamic content is needed, use structured parameters.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
            "https://llm-attacks.org/",
        ],
        tags=["injection", "obfuscation", "llm-security"],
    ),
    Rule(
        id="AG-020",
        name="Unauthenticated Admin/Privileged Tool",
        severity=Severity.CRITICAL,
        description="Admin/privileged tools must require authentication",
        check=check_unauthenticated_admin_tool,
        remediation="Require strong authentication (mTLS, OAuth, API keys) for all admin tools. Implement RBAC and audit logging for privileged operations.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control",
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        ],
        tags=["auth", "admin", "authorization", "tool-safety"],
    ),
    Rule(
        id="AG-021",
        name="Tool Output Not Sanitized (XSS Vector)",
        severity=Severity.HIGH,
        description="Tools returning unsanitized HTML/JS may enable Cross-Site Scripting",
        check=check_tool_output_unsanitized,
        remediation="Sanitize all tool outputs: use allowlists for HTML tags, escape user input, implement CSP headers, avoid returning raw HTML/JS. Require authentication for tools that render content.",
        references=[
            "https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        ],
        tags=["xss", "injection", "tool-safety"],
    ),
]


def get_initial_ruleset() -> List[Rule]:
    """Get the initial 21 rules as a list."""
    return INITIAL_RULES.copy()