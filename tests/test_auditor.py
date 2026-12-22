"""Tests for AgentGuard auditor module."""

import pytest
from agentguard.models import (
    AgentProfile,
    OperatorInfo,
    Endpoint,
    Tool,
    ToolParameter,
    SecurityMetadata,
    SourceType,
    ToolPermission,
    Severity,
    Finding,
    Rule,
    RuleSet,
)
from agentguard.auditor import Auditor, AuditResult, create_auditor
from agentguard.rules import get_initial_ruleset


class TestAuditor:
    def test_audit_passes_clean_profile(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="test",
            agent_id="clean-agent",
            name="Clean Agent",
            version="1.0.0",
            operator=OperatorInfo(name="Acme Corp", email="security@acme.com", disclosure_url="https://acme.com/security"),
            endpoints=[Endpoint(url="https://api.example.com", transport="https", auth_schemes=["bearer"], headers={"strict-transport-security": "max-age=31536000"})],
            tools=[
                Tool(name="read_data", description="Read data", permissions=[ToolPermission.READ], auth_required=True)
            ],
            security=SecurityMetadata(hsts_enabled=True),
        )
        auditor = create_auditor()
        result = auditor.audit(profile)

        assert result.rules_run == 21
        assert result.rules_passed == 21
        assert result.rules_failed == 0
        assert len(result.findings) == 0
        assert result.highest_severity == Severity.INFO

    def test_audit_finds_issues(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="test",
            agent_id="vulnerable-agent",
            name="Vulnerable Agent",
            version="1.0.0",
            operator=OperatorInfo(name=""),  # Missing name
            endpoints=[Endpoint(url="http://api.example.com", transport="http")],  # Insecure
            tools=[
                Tool(name="write_data", description="Write data", permissions=[ToolPermission.WRITE], auth_required=False)  # Unauth write
            ],
        )
        auditor = create_auditor()
        result = auditor.audit(profile)

        assert result.rules_run == 21
        assert result.rules_failed > 0
        assert len(result.findings) > 0
        assert result.has_critical is True
        assert result.highest_severity == Severity.CRITICAL

    def test_audit_with_rule_filter(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="test",
            agent_id="test",
            name="Test",
            version="1.0",
            operator=OperatorInfo(name=""),
            endpoints=[Endpoint(url="http://example.com", transport="http")],
        )
        auditor = create_auditor()
        # Only run AG-001 (TLS) and AG-002 (Identity)
        result = auditor.audit(profile, rule_ids=["AG-001", "AG-002"])

        assert result.rules_run == 2
        assert len(result.findings) == 2
        rule_ids = {f.rule_id for f in result.findings}
        assert rule_ids == {"AG-001", "AG-002"}

    def test_audit_with_invalid_rule_id(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="test",
            agent_id="test",
            name="Test",
            version="1.0",
        )
        auditor = create_auditor()
        result = auditor.audit(profile, rule_ids=["AG-001", "AG-999"])

        # AG-999 doesn't exist, should only run AG-001
        assert result.rules_run == 1

    def test_audit_multiple_profiles(self):
        profiles = [
            AgentProfile(source_type=SourceType.FIXTURE, source_uri=f"test{i}", agent_id=f"agent{i}", name=f"Agent {i}", version="1.0")
            for i in range(3)
        ]
        auditor = create_auditor()
        results = auditor.audit_multiple(profiles)

        assert len(results) == 3
        for r in results:
            assert isinstance(r, AuditResult)


class TestAuditResult:
    def test_summary_counts(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="test",
            agent_id="test",
            name="Test",
            version="1.0",
        )
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="TLS issue"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="Identity issue"),
            Finding(rule_id="AG-003", rule_name="Contact", severity=Severity.HIGH, message="Contact issue"),
            Finding(rule_id="AG-004", rule_name="Write", severity=Severity.MEDIUM, message="Write issue"),
        ]
        result = AuditResult(profile=profile, findings=findings, rules_run=4, rules_passed=0, rules_failed=4)

        summary = result.summary
        assert summary["critical"] == 1
        assert summary["high"] == 2
        assert summary["medium"] == 1
        assert summary["low"] == 0
        assert summary["info"] == 0

    def test_has_critical(self):
        profile = AgentProfile(source_type=SourceType.FIXTURE, source_uri="test", agent_id="test", name="Test", version="1.0")
        result = AuditResult(profile=profile, findings=[
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.HIGH, message="High issue"),
        ])
        assert result.has_critical is False

        result = AuditResult(profile=profile, findings=[
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="Critical issue"),
        ])
        assert result.has_critical is True

    def test_highest_severity(self):
        profile = AgentProfile(source_type=SourceType.FIXTURE, source_uri="test", agent_id="test", name="Test", version="1.0")
        result = AuditResult(profile=profile, findings=[
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.MEDIUM, message="Medium"),
            Finding(rule_id="AG-002", rule_name="Identity", severity=Severity.HIGH, message="High"),
            Finding(rule_id="AG-003", rule_name="Contact", severity=Severity.LOW, message="Low"),
        ])
        assert result.highest_severity == Severity.HIGH

    def test_to_dict(self):
        profile = AgentProfile(
            source_type=SourceType.FIXTURE,
            source_uri="file://test.json",
            agent_id="test-agent",
            name="Test Agent",
            version="1.0.0",
        )
        findings = [
            Finding(rule_id="AG-001", rule_name="TLS", severity=Severity.CRITICAL, message="TLS issue"),
        ]
        result = AuditResult(profile=profile, findings=findings, rules_run=1, rules_passed=0, rules_failed=1)
        d = result.to_dict()

        assert d["profile"]["agent_id"] == "test-agent"
        assert d["profile"]["name"] == "Test Agent"
        assert d["summary"]["critical"] == 1
        assert d["highest_severity"] == "critical"
        assert d["has_critical"] is True
        assert len(d["findings"]) == 1


class TestCreateAuditor:
    def test_default_ruleset(self):
        auditor = create_auditor()
        assert auditor.ruleset is not None
        assert len(auditor.ruleset.all()) == 21

    def test_custom_ruleset(self):
        custom_rules = get_initial_ruleset()[:2]  # Only first 2 rules
        ruleset = RuleSet(custom_rules)
        auditor = create_auditor(ruleset)
        assert len(auditor.ruleset.all()) == 2

    def test_add_remove_rule(self):
        auditor = create_auditor()
        initial_count = len(auditor.ruleset.all())

        def dummy_check(profile):
            return []

        new_rule = Rule(
            id="AG-999",
            name="Custom Rule",
            severity=Severity.INFO,
            description="Test",
            check=dummy_check,
        )
        auditor.add_rule(new_rule)
        assert len(auditor.ruleset.all()) == initial_count + 1

        auditor.remove_rule("AG-999")
        assert len(auditor.ruleset.all()) == initial_count

    def test_remove_nonexistent_rule(self):
        auditor = create_auditor()
        result = auditor.remove_rule("AG-999")
        assert result is False