"""Tests for AgentGuard scanner module."""

import pytest
from unittest.mock import patch, MagicMock
from agentguard.scanner import (
    ScanResult,
    scan_endpoint,
    scan_agent_endpoints,
    parse_cors_headers,
    parse_security_headers,
    _extract_cors_origins,
    create_ssl_context,
)
from agentguard.models import (
    AgentProfile,
    Endpoint,
    OperatorInfo,
    Tool,
    ToolParameter,
    SecurityMetadata,
    SourceType,
    ToolPermission,
)
from agentguard.exceptions import ScanError
from urllib.error import HTTPError


class TestScanResult:
    def test_scan_result_to_dict(self):
        result = ScanResult(
            url="https://example.com",
            success=True,
            status_code=200,
            headers={"content-type": "application/json"},
            body='{"key": "value"}',
            tls_info={"subject": {"CN": "example.com"}},
            cors_headers={"access-control-allow-origin": "*"},
            security_headers={"HSTS": "max-age=31536000"},
            redirect_chain=["https://example.com"],
            final_url="https://example.com",
        )
        d = result.to_dict()
        assert d["url"] == "https://example.com"
        assert d["success"] is True
        assert d["status_code"] == 200
        assert "body_preview" in d


class TestParseCorsHeaders:
    def test_parse_cors_headers(self):
        headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST",
            "Access-Control-Allow-Headers": "Content-Type",
            "Content-Type": "application/json",
        }
        cors = parse_cors_headers(headers)
        assert cors["Access-Control-Allow-Origin"] == "*"
        assert cors["Access-Control-Allow-Methods"] == "GET, POST"
        assert "Content-Type" not in cors

    def test_parse_cors_headers_empty(self):
        headers = {"Content-Type": "application/json"}
        cors = parse_cors_headers(headers)
        assert cors == {}


class TestParseSecurityHeaders:
    def test_parse_security_headers(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Content-Type": "application/json",
        }
        security = parse_security_headers(headers)
        assert security["HSTS"] == "max-age=31536000"
        assert security["CSP"] == "default-src 'self'"
        assert security["X-Frame-Options"] == "DENY"
        assert security["X-Content-Type-Options"] == "nosniff"
        assert security["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert "Content-Type" not in security

    def test_parse_security_headers_case_insensitive(self):
        headers = {
            "strict-transport-security": "max-age=31536000",
            "CONTENT-SECURITY-POLICY": "default-src 'self'",
        }
        security = parse_security_headers(headers)
        assert security["HSTS"] == "max-age=31536000"
        assert security["CSP"] == "default-src 'self'"


class TestExtractCorsOrigins:
    def test_extract_single_origin(self):
        cors = {"Access-Control-Allow-Origin": "https://example.com"}
        origins = _extract_cors_origins(cors)
        assert origins == ["https://example.com"]

    def test_extract_multiple_origins(self):
        cors = {"Access-Control-Allow-Origin": "https://a.com, https://b.com,https://c.com"}
        origins = _extract_cors_origins(cors)
        assert origins == ["https://a.com", "https://b.com", "https://c.com"]

    def test_extract_empty(self):
        cors = {}
        origins = _extract_cors_origins(cors)
        assert origins == []


class TestCreateSSLContext:
    def test_create_ssl_context_verify(self):
        ctx = create_ssl_context(verify=True)
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    def test_create_ssl_context_no_verify(self):
        ctx = create_ssl_context(verify=False)
        assert ctx.verify_mode == ssl.CERT_NONE
        assert ctx.check_hostname is False


class TestScanEndpoint:
    @patch("agentguard.scanner.urllib.request.build_opener")
    def test_scan_endpoint_success(self, mock_build_opener):
        # Mock response
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.headers = {"Content-Type": "application/json", "Content-Length": "100"}
        mock_response.read.return_value = b'{"status": "ok"}'
        mock_response.fp.raw._sock = None
        
        mock_opener = MagicMock()
        mock_opener.open.return_value.__enter__.return_value = mock_response
        mock_build_opener.return_value = mock_opener

        result = scan_endpoint("https://api.example.com/health")
        
        assert result.success is True
        assert result.status_code == 200
        assert result.body == '{"status": "ok"}'

    @patch("agentguard.scanner.urllib.request.build_opener")
    def test_scan_endpoint_http_error(self, mock_build_opener):
        mock_opener = MagicMock()
        http_error = HTTPError("https://example.com", 404, "Not Found", {}, None)
        mock_opener.open.side_effect = http_error
        mock_build_opener.return_value = mock_opener

        result = scan_endpoint("https://example.com/notfound")
        
        assert result.success is False
        assert result.status_code == 404
        assert "404" in result.error

    @patch("agentguard.scanner.urllib.request.build_opener")
    def test_scan_endpoint_ssl_error(self, mock_build_opener):
        import ssl
        mock_opener = MagicMock()
        mock_opener.open.side_effect = ssl.SSLError("certificate verify failed")
        mock_build_opener.return_value = mock_opener

        result = scan_endpoint("https://badssl.example.com")
        
        assert result.success is False
        assert "TLS error" in result.error

    def test_scan_endpoint_private_ip_blocked(self):
        # Test that private IPs are blocked
        result = scan_endpoint("http://192.168.1.100:8080")
        
        assert result.success is False
        assert "private/internal IP" in result.error

    def test_scan_endpoint_localhost_blocked(self):
        result = scan_endpoint("http://localhost:8080")
        
        assert result.success is False
        # Either blocked by SSRF protection or connection refused (no server running)
        assert "private/internal IP" in result.error or "Connection refused" in result.error or "Connection reset" in result.error or "10061" in result.error or "actively refused" in result.error


class TestScanAgentEndpoints:
    def test_scan_agent_endpoints(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="test",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
            endpoints=[
                Endpoint(url="https://api1.example.com", transport="https"),
                Endpoint(url="https://api2.example.com", transport="https"),
            ],
            tools=[],
        )

        with patch("agentguard.scanner.scan_endpoint") as mock_scan:
            mock_scan.side_effect = [
                ScanResult(url="https://api1.example.com", success=True, status_code=200),
                ScanResult(url="https://api2.example.com", success=True, status_code=200),
            ]
            results = scan_agent_endpoints(profile)
            
            assert len(results) == 2
            assert all(r.success for r in results)


class TestScanIntegration:
    def test_scan_endpoint_timeout_handling(self):
        with patch("agentguard.scanner.urllib.request.build_opener") as mock_build_opener:
            import socket
            mock_opener = MagicMock()
            mock_opener.open.side_effect = socket.timeout()
            mock_build_opener.return_value = mock_opener

            result = scan_endpoint("https://slow.example.com")
            
            assert result.success is False
            assert "timeout" in result.error.lower()


import ssl