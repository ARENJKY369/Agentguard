"""Tests for AgentGuard CLI module."""

import json
import pytest
import sys
from pathlib import Path
from io import StringIO
from contextlib import redirect_stdout, redirect_stderr

from agentguard.cli import main, create_parser, format_findings_text, filter_findings
from agentguard.models import Finding, Severity, AgentProfile, SourceType


class TestCLIParser:
    def test_parser_creation(self):
        parser = create_parser()
        assert parser is not None

    def test_version_flag(self):
        parser = create_parser()
        with pytest.raises(SystemExit) as exc:
            parser.parse_args(["--version"])
        assert exc.value.code == 0

    def test_audit_manifest_subcommand(self):
        parser = create_parser()
        args = parser.parse_args(["audit-manifest", "test.json"])
        assert args.command == "audit-manifest"
        assert args.file == "test.json"

    def test_scan_subcommand(self):
        parser = create_parser()
        args = parser.parse_args(["scan", "example.com"])
        assert args.command == "scan"
        assert args.target == "example.com"

    def test_benchmark_subcommand(self):
        parser = create_parser()
        args = parser.parse_args(["benchmark"])
        assert args.command == "benchmark"

    def test_history_subcommand(self):
        parser = create_parser()
        args = parser.parse_args(["history"])
        assert args.command == "history"

    def test_severity_filter(self):
        parser = create_parser()
        args = parser.parse_args(["audit-manifest", "test.json", "--severity", "high"])
        assert args.severity == "high"

    def test_rules_filter(self):
        parser = create_parser()
        args = parser.parse_args(["audit-manifest", "test.json", "--rules", "AG-001,AG-002"])
        assert args.rules == "AG-001,AG-002"

    def test_json_output(self):
        parser = create_parser()
        args = parser.parse_args(["audit-manifest", "test.json", "--json"])
        assert args.json is True

    def test_sarif_output(self):
        parser = create_parser()
        args = parser.parse_args(["audit-manifest", "test.json", "--sarif", "output.sarif"])
        assert args.sarif == "output.sarif"

    def test_html_output(self):
        parser = create_parser()
        args = parser.parse_args(["audit-manifest", "test.json", "--html", "report.html"])
        assert args.html == "report.html"


class TestFilterFindings:
    def test_no_filter_returns_all(self):
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="Critical"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="High"),
            Finding(rule_id="AG-003", rule_name="Contact", severity=Severity.MEDIUM, message="Medium"),
        ]
        filtered = filter_findings(findings, None)
        assert len(filtered) == 3

    def test_filter_critical_only(self):
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="Critical"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="High"),
        ]
        filtered = filter_findings(findings, Severity.CRITICAL)
        assert len(filtered) == 1
        assert filtered[0].severity == Severity.CRITICAL

    def test_filter_high_and_above(self):
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="Critical"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="High"),
            Finding(rule_id="AG-003", rule_name="Contact", severity=Severity.MEDIUM, message="Medium"),
        ]
        filtered = filter_findings(findings, Severity.HIGH)
        assert len(filtered) == 2
        assert all(f.severity.score >= Severity.HIGH.score for f in filtered)


class TestFormatFindingsText:
    def test_empty_findings(self):
        result = format_findings_text([])
        assert result == "No findings."

    def test_single_finding(self):
        findings = [
            Finding(
                rule_id="AG-001",
                rule_name="TLS",
                severity=Severity.CRITICAL,
                message="Missing TLS",
                location="endpoints[0]",
                remediation="Use HTTPS",
            )
        ]
        result = format_findings_text(findings)
        assert "CRITICAL" in result
        assert "AG-001" in result
        assert "Missing TLS" in result
        assert "endpoints[0]" in result
        assert "Use HTTPS" in result

    def test_multiple_findings(self):
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="TLS issue"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="Identity issue"),
        ]
        result = format_findings_text(findings)
        assert result.count("CRITICAL") == 1
        assert result.count("HIGH") == 1


class TestMainIntegration:
    """Integration tests for main() function."""

    def run_cli(self, args: list) -> tuple:
        """Run CLI and return (exit_code, stdout, stderr)."""
        stdout = StringIO()
        stderr = StringIO()
        try:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(args)
        except SystemExit as e:
            exit_code = e.code
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_audit_manifest_file_not_found(self):
        exit_code, stdout, stderr = self.run_cli(["audit-manifest", "/nonexistent.json"])
        assert exit_code == 1
        assert "Error:" in stderr

    def test_audit_manifest_invalid_json(self, tmp_path):
        file_path = tmp_path / "invalid.json"
        file_path.write_text("{ invalid }")

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path)])
        assert exit_code == 1
        assert "Error:" in stderr

    def test_audit_manifest_valid_json(self, tmp_path):
        data = {
            "agent_id": "test-agent",
            "name": "Test Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme", "email": "security@acme.com", "disclosure_url": "https://acme.com/security"},
            "endpoints": [{"url": "https://api.example.com", "transport": "https", "auth_schemes": ["bearer"], "headers": {"strict-transport-security": "max-age=31536000"}}],
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
            "security": {"hsts_enabled": True},
        }
        file_path = tmp_path / "agent.json"
        file_path.write_text(json.dumps(data))

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path)])
        assert exit_code == 0
        assert "Test Agent" in stdout
        assert "Rules run: 21" in stdout
        assert "Passed: 21" in stdout

    def test_audit_manifest_with_findings(self, tmp_path):
        data = {
            "agent_id": "vuln-agent",
            "name": "Vulnerable Agent",
            "version": "1.0.0",
            "operator": {},  # Missing name and contact
            "endpoints": [{"url": "http://api.example.com", "transport": "http"}],  # Insecure
            "tools": [{"name": "write", "description": "Write data", "permissions": ["write"], "auth_required": False}],  # Unauth write
        }
        file_path = tmp_path / "vuln.json"
        file_path.write_text(json.dumps(data))

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path)])
        assert exit_code == 1  # Non-zero due to HIGH/CRITICAL findings
        assert "CRITICAL" in stdout or "HIGH" in stdout

    def test_audit_manifest_json_output(self, tmp_path):
        data = {
            "agent_id": "test-agent",
            "name": "Test Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme", "email": "security@acme.com"},
            "endpoints": [{"url": "https://api.example.com", "transport": "https"}],
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
        }
        file_path = tmp_path / "agent.json"
        file_path.write_text(json.dumps(data))

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path), "--json"])
        assert exit_code == 0

        # Parse JSON output
        output_data = json.loads(stdout)
        assert output_data["profile"]["agent_id"] == "test-agent"
        assert output_data["rules_run"] == 21

    def test_audit_manifest_severity_filter(self, tmp_path):
        data = {
            "agent_id": "test-agent",
            "name": "Test Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme"},  # Missing contact -> HIGH
            "endpoints": [{"url": "https://api.example.com", "transport": "https"}],
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
        }
        file_path = tmp_path / "agent.json"
        file_path.write_text(json.dumps(data))

        # Filter to CRITICAL only - should hide HIGH findings
        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path), "--severity", "critical"])
        assert exit_code == 0  # No CRITICAL findings
        assert "HIGH" not in stdout

    def test_audit_manifest_rules_filter(self, tmp_path):
        data = {
            "agent_id": "test-agent",
            "name": "Test Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme"},
            "endpoints": [{"url": "http://api.example.com", "transport": "http"}],
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
        }
        file_path = tmp_path / "agent.json"
        file_path.write_text(json.dumps(data))

        # Only run AG-001 (TLS)
        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path), "--rules", "AG-001"])
        assert exit_code == 1  # CRITICAL finding
        assert "Rules run: 1" in stdout

    def test_scan_command_not_implemented(self):
        exit_code, stdout, stderr = self.run_cli(["scan", "example.com"])
        assert exit_code == 1
        assert "Error:" in stderr

    def test_benchmark_command_works(self):
        exit_code, stdout, stderr = self.run_cli(["benchmark"])
        # Benchmark runs and may pass or fail based on recall/specificity
        # It should at least run and output results
        assert exit_code in (0, 1)
        assert "AGENTGUARD BENCHMARK RESULTS" in stdout
        assert "Total Agents:" in stdout

    def test_history_command_works(self):
        exit_code, stdout, stderr = self.run_cli(["history"])
        assert exit_code == 0
        assert "Total Scans:" in stdout
        assert "Total Targets:" in stdout


class TestCLIExitCodes:
    def run_cli(self, args: list) -> tuple:
        """Run CLI and return (exit_code, stdout, stderr)."""
        stdout = StringIO()
        stderr = StringIO()
        try:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(args)
        except SystemExit as e:
            exit_code = e.code
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_clean_profile_exits_0(self, tmp_path):
        data = {
            "agent_id": "clean-agent",
            "name": "Clean Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme", "email": "security@acme.com"},
            "endpoints": [{"url": "https://api.example.com", "transport": "https", "auth_schemes": ["bearer"]}],
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
        }
        file_path = tmp_path / "clean.json"
        file_path.write_text(json.dumps(data))

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path)])
        assert exit_code == 0

    def test_high_severity_exits_1(self, tmp_path):
        data = {
            "agent_id": "vuln-agent",
            "name": "Vuln Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme"},  # Missing contact = HIGH
            "endpoints": [{"url": "https://api.example.com", "transport": "https"}],
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
        }
        file_path = tmp_path / "vuln.json"
        file_path.write_text(json.dumps(data))

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path)])
        assert exit_code == 1

    def test_critical_severity_exits_1(self, tmp_path):
        data = {
            "agent_id": "vuln-agent",
            "name": "Vuln Agent",
            "version": "1.0.0",
            "operator": {"name": "Acme", "email": "security@acme.com"},
            "endpoints": [{"url": "http://api.example.com", "transport": "http"}],  # CRITICAL
            "tools": [{"name": "read", "description": "Read data", "permissions": ["read"], "auth_required": True}],
        }
        file_path = tmp_path / "vuln.json"
        file_path.write_text(json.dumps(data))

        exit_code, stdout, stderr = self.run_cli(["audit-manifest", str(file_path)])
        assert exit_code == 1