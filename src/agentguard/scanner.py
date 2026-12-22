"""Live HTTP Scanner for AgentGuard.

Scans live agent endpoints with strict safety controls:
- Strict timeouts (connect/read)
- SSRF protection (block private IPs)
- Max response size limits
- TLS certificate validation
- CORS header analysis
- Security header analysis (HSTS, CSP, X-Frame-Options, etc.)
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError

from .discover import is_private_ip
from .exceptions import ScanError
from .models import (
    AgentProfile,
    Endpoint,
    OperatorInfo,
    SecurityMetadata,
    SourceType,
    Tool,
    ToolParameter,
    ToolPermission,
)


# Scanner constants
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 10.0
MAX_RESPONSE_SIZE = 10 * 1024 * 1024  # 10MB
USER_AGENT = "AgentGuard/0.1.0 Scanner (+https://github.com/agentguard/agentguard)"

# Security headers to check
SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "COOP",
    "cross-origin-embedder-policy": "COEP",
    "cross-origin-resource-policy": "CORP",
}


@dataclass
class ScanResult:
    """Result of scanning a live endpoint."""
    url: str
    success: bool
    status_code: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    tls_info: Dict[str, Any] = field(default_factory=dict)
    cors_headers: Dict[str, str] = field(default_factory=dict)
    security_headers: Dict[str, str] = field(default_factory=dict)
    error: Optional[str] = None
    redirect_chain: List[str] = field(default_factory=list)
    final_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "success": self.success,
            "status_code": self.status_code,
            "headers": self.headers,
            "body_preview": self.body[:500] if self.body else "",
            "tls_info": self.tls_info,
            "cors_headers": self.cors_headers,
            "security_headers": self.security_headers,
            "error": self.error,
            "redirect_chain": self.redirect_chain,
            "final_url": self.final_url,
        }


def create_ssl_context(verify: bool = True) -> ssl.SSLContext:
    """Create SSL context with security defaults."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = verify
    ctx.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
    # Disable weak protocols
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def extract_tls_info(response: urllib.request.urlopen) -> Dict[str, Any]:
    """Extract TLS certificate information from response."""
    tls_info = {}
    try:
        sock = response.fp.raw._sock  # type: ignore
        if hasattr(sock, 'getpeercert'):
            cert = sock.getpeercert()
            if cert:
                tls_info = {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "version": cert.get("version"),
                    "serial_number": cert.get("serialNumber"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": [x[1] for x in cert.get("subjectAltName", [])] if cert.get("subjectAltName") else [],
                }
    except Exception:
        pass
    return tls_info


def parse_cors_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Extract CORS-related headers."""
    cors = {}
    for key, value in headers.items():
        key_lower = key.lower()
        if key_lower.startswith("access-control-"):
            cors[key] = value
    return cors


def parse_security_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Extract security headers."""
    security = {}
    for key, value in headers.items():
        key_lower = key.lower()
        if key_lower in SECURITY_HEADERS:
            security[SECURITY_HEADERS[key_lower]] = value
    return security


def scan_endpoint(
    url: str,
    connect_timeout: float = CONNECT_TIMEOUT,
    read_timeout: float = READ_TIMEOUT,
    max_size: int = MAX_RESPONSE_SIZE,
    verify_tls: bool = True,
    follow_redirects: bool = False,
    max_redirects: int = 5,
) -> ScanResult:
    """Scan a single HTTP endpoint with safety controls."""
    
    # SSRF protection: check if URL points to private IP
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or parsed.netloc.split(":")[0]
    if host and is_private_ip(host):
        return ScanResult(
            url=url,
            success=False,
            error=f"Blocked: URL resolves to private/internal IP: {host}",
        )

    # Prepare request
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    
    # Create opener with custom settings
    ssl_context = create_ssl_context(verify_tls)
    
    # Handle redirects manually if not following
    redirect_chain = []
    final_url = url
    redirect_count = 0
    
    while redirect_count <= max_redirects:
        try:
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ssl_context),
            )
            
            # Set timeouts
            # Note: urllib doesn't support separate connect/read timeouts easily
            # We use a single timeout for simplicity
            timeout = min(connect_timeout + read_timeout, 30.0)
            
            with opener.open(req, timeout=timeout) as resp:
                # Check response size
                content_length = resp.headers.get("Content-Length")
                if content_length and int(content_length) > max_size:
                    return ScanResult(
                        url=final_url,
                        success=False,
                        error=f"Response too large: {content_length} bytes (max {max_size})",
                        status_code=resp.status,
                    )
                
                body = resp.read(max_size + 1)
                if len(body) > max_size:
                    return ScanResult(
                        url=final_url,
                        success=False,
                        error=f"Response exceeds max size: {len(body)} bytes",
                        status_code=resp.status,
                    )
                
                # Extract headers
                headers = dict(resp.headers)
                
                # Check for redirects
                if resp.status in (301, 302, 303, 307, 308) and follow_redirects:
                    location = resp.headers.get("Location")
                    if location:
                        redirect_chain.append(final_url)
                        final_url = urllib.parse.urljoin(final_url, location)
                        redirect_count += 1
                        req = urllib.request.Request(final_url, headers={"User-Agent": USER_AGENT})
                        continue
                
                return ScanResult(
                    url=url,
                    success=True,
                    status_code=resp.status,
                    headers=headers,
                    body=body.decode("utf-8", errors="replace"),
                    tls_info=extract_tls_info(resp),
                    cors_headers=parse_cors_headers(headers),
                    security_headers=parse_security_headers(headers),
                    redirect_chain=redirect_chain,
                    final_url=final_url,
                )
                
        except HTTPError as e:
            return ScanResult(
                url=final_url,
                success=False,
                status_code=e.code,
                error=f"HTTP {e.code}: {e.reason}",
                headers=dict(e.headers) if e.headers else {},
            )
        except URLError as e:
            return ScanResult(
                url=final_url,
                success=False,
                error=f"URL error: {e.reason}",
            )
        except socket.timeout:
            return ScanResult(
                url=final_url,
                success=False,
                error=f"Connection timeout (connect={connect_timeout}s, read={read_timeout}s)",
            )
        except ssl.SSLError as e:
            return ScanResult(
                url=final_url,
                success=False,
                error=f"TLS error: {e}",
            )
        except Exception as e:
            return ScanResult(
                url=final_url,
                success=False,
                error=f"Scan failed: {type(e).__name__}: {e}",
            )
    
    return ScanResult(
        url=url,
        success=False,
        error=f"Too many redirects ({redirect_count})",
        redirect_chain=redirect_chain,
    )


def scan_agent_endpoints(profile: AgentProfile) -> List[ScanResult]:
    """Scan all endpoints declared in an agent profile."""
    results = []
    for endpoint in profile.endpoints:
        result = scan_endpoint(endpoint.url)
        results.append(result)
    return results


def discover_and_scan(
    target: str,
    connect_timeout: float = CONNECT_TIMEOUT,
    read_timeout: float = READ_TIMEOUT,
) -> Tuple[AgentProfile, List[ScanResult]]:
    """Discover agent manifest from target and scan its endpoints.
    
    Target can be a domain (example.com) or a manifest URL.
    """
    from .discover import discover_from_domain, discover_from_url
    
    # Determine if target is URL or domain
    if target.startswith(("http://", "https://")):
        profile = discover_from_url(target)
    else:
        profile = discover_from_domain(target)
    
    # Scan endpoints
    scan_results = scan_agent_endpoints(profile)
    
    return profile, scan_results


def create_profile_from_scan(profile: AgentProfile, scan_results: List[ScanResult]) -> AgentProfile:
    """Enhance agent profile with live scan data."""
    # Update endpoints with live scan data
    updated_endpoints = []
    for i, endpoint in enumerate(profile.endpoints):
        if i < len(scan_results):
            scan = scan_results[i]
            if scan.success:
                # Update endpoint with live data
                updated_endpoint = Endpoint(
                    url=scan.final_url or endpoint.url,
                    transport="https" if scan.final_url.startswith("https") else "http",
                    auth_schemes=endpoint.auth_schemes,
                    cors_origins=_extract_cors_origins(scan.cors_headers),
                    headers={**endpoint.headers, **scan.headers},
                )
                updated_endpoints.append(updated_endpoint)
            else:
                updated_endpoints.append(endpoint)
        else:
            updated_endpoints.append(endpoint)
    
    # Update security metadata with live scan data
    security = SecurityMetadata(
        tls_required=profile.security.tls_required,
        hsts_enabled=profile.security.hsts_enabled,
        cert_validation=profile.security.cert_validation,
        cors_policy=profile.security.cors_policy,
        rate_limits=profile.security.rate_limits,
        security_headers={},
    )
    
    # Merge security headers from all successful scans
    for scan in scan_results:
        if scan.success:
            security.security_headers.update(scan.security_headers)
    
    return AgentProfile(
        source_type=profile.source_type,
        source_uri=profile.source_uri,
        agent_id=profile.agent_id,
        name=profile.name,
        version=profile.version,
        description=profile.description,
        operator=profile.operator,
        endpoints=updated_endpoints,
        tools=profile.tools,
        security=security,
        raw=profile.raw,
    )


def _extract_cors_origins(cors_headers: Dict[str, str]) -> List[str]:
    """Extract allowed origins from CORS headers."""
    origins = []
    for key, value in cors_headers.items():
        if key.lower() == "access-control-allow-origin":
            for origin in value.split(","):
                origins.append(origin.strip())
    return origins


# Backward compatibility for CLI
def scan(target: str, **kwargs) -> Tuple[AgentProfile, List[ScanResult]]:
    """Main scan function for CLI integration."""
    return discover_and_scan(target, **kwargs)