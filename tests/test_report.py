"""Tests for AgentGuard report module."""

import pytest
import tempfile
from pathlib import Path

from agentguard.report import generate_html_report, write_html_report
from agentguard.models import (
    AgentProfile,
    Endpoint,
    OperatorInfo,
    Tool,
    ToolParameter,
    SecurityMetadata,
    SourceType,
    ToolPermission,
    Finding,
    Severity,
)
from agentguard.auditor import AuditResult


class TestReportGeneration:
    def test_generate_html_report_basic(self):
        """Test generating a basic HTML report."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
            operator=OperatorInfo(name="Test Corp", email="security@test.com"),
            endpoints=[Endpoint(url="https://api.example.com", transport="https")],
            tools=[Tool(name="read", description="Read data", permissions=[ToolPermission.READ], auth_required=True)],
        )
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="Missing TLS"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="Missing identity"),
        ]
        result = AuditResult(profile=profile, findings=findings, rules_run=2, rules_passed=0, rules_failed=2)
        
        html = generate_html_report(result)
        
        assert isinstance(html, str)
        assert len(html) > 1000
        assert "<!DOCTYPE html>" in html
        assert "AgentGuard Security Audit Report" in html
        assert "Test Agent" in html
        assert "test-agent" in html
        assert "AG-001" in html
        assert "AG-002" in html
        assert "Critical" in html
        assert "High" in html

    def test_generate_html_report_empty_findings(self):
        """Test generating report with no findings."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="clean-agent",
            name="Clean Agent",
            version="1.0.0",
            operator=OperatorInfo(name="Test Corp", email="security@test.com"),
            endpoints=[Endpoint(url="https://api.example.com", transport="https")],
            tools=[Tool(name="read", description="Read data", permissions=[ToolPermission.READ], auth_required=True)],
        )
        result = AuditResult(profile=profile, findings=[], rules_run=8, rules_passed=8, rules_failed=0)
        
        html = generate_html_report(result)
        
        assert "No findings" in html or "0" in html

    def test_generate_html_report_with_evidence(self):
        """Test report with findings that have evidence."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
        )
        findings = [
            Finding(
                rule_id="AG-001",
                rule_name="TLS",
                severity=Severity.CRITICAL,
                message="Missing TLS",
                evidence={"endpoint_url": "http://example.com", "transport": "http"},
                remediation="Use HTTPS",
                location="endpoints[0]",
            ),
        ]
        result = AuditResult(profile=profile, findings=findings, rules_run=1, rules_passed=0, rules_failed=1)
        
        html = generate_html_report(result)
        
        assert "http://example.com" in html
        assert "Use HTTPS" in html
        assert "endpoints[0]" in html

    def test_generate_html_report_dark_theme(self):
        """Test generating report with dark theme default."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
        )
        result = AuditResult(profile=profile, findings=[], rules_run=0, rules_passed=0, rules_failed=0)
        
        html = generate_html_report(result, default_theme="dark")
        
        assert 'class="theme-dark"' in html or 'data-theme="dark"' in html or 'theme-dark' in html

    def test_write_html_report(self):
        """Test writing HTML report to file."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
        )
        result = AuditResult(profile=profile, findings=[], rules_run=0, rules_passed=0, rules_failed=0)
        
        with tempfile.NamedTemporaryFile(suffix='.html', delete=False) as f:
            temp_path = f.name
        
        try:
            write_html_report(result, temp_path)
            
            # Verify file was written
            path = Path(temp_path)
            assert path.exists()
            content = path.read_text(encoding='utf-8')
            assert "<!DOCTYPE html>" in content
            assert "AgentGuard Security Audit Report" in content
        finally:
            Path(temp_path).unlink(missing_ok=True)

    def test_html_escaping(self):
        """Test that HTML special characters are escaped."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
        )
        findings = [
            Finding(
                rule_id="AG-001",
                rule_name="Test",
                severity=Severity.CRITICAL,
                message='Test with <script>alert("xss")</script> and "quotes"',
                remediation='Fix with &amp; proper escaping',
            ),
        ]
        result = AuditResult(profile=profile, findings=findings, rules_run=1, rules_passed=0, rules_failed=1)
        
        html = generate_html_report(result)
        
        # Check that script tags in message are escaped
        assert "&lt;script&gt;" in html
        assert "&quot;quotes&quot;" in html or '"quotes"' in html
        assert "&amp;" in html
        # Ensure raw script tag is NOT present in the finding content (check only in body, not in JS)
        # The word "script" appears in the embedded JavaScript, but the actual <script> tag should be escaped
        # Check that the finding message has escaped script tags
        assert "Test with &lt;script&gt;alert" in html

    def test_report_includes_all_sections(self):
        """Test that report includes all expected sections."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
            operator=OperatorInfo(name="Test Corp", email="security@test.com"),
            endpoints=[Endpoint(url="https://api.example.com", transport="https")],
            tools=[Tool(name="read", description="Read data", permissions=[ToolPermission.READ], auth_required=True)],
        )
        findings = [
            Finding(
                rule_id="AG-001",
                rule_name="TLS",
                severity=Severity.CRITICAL,
                message="Missing TLS",
                evidence={"endpoint": "http://example.com"},
                remediation="Use HTTPS",
                references=["https://example.com/ref"],
                location="endpoints[0]",
            ),
        ]
        result = AuditResult(profile=profile, findings=findings, rules_run=1, rules_passed=0, rules_failed=1)
        
        html = generate_html_report(result)
        
        # Check all major sections
        assert "Executive Summary" in html
        assert "Findings" in html
        assert "Location" in html
        assert "Evidence" in html
        assert "Remediation" in html
        assert "References" in html
        assert "example.com/ref" in html

    def test_report_custom_title(self):
        """Test custom report title."""
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
        )
        result = AuditResult(profile=profile, findings=[], rules_run=0, rules_passed=0, rules_failed=0)
        
        html = generate_html_report(result, title="Custom Security Report")
        
        assert "Custom Security Report" in html
        assert "<title>Custom Security Report</title>" in html


import tempfile