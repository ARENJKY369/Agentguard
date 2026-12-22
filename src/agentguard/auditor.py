"""Audit Engine for AgentGuard.

Orchestrates security rules against AgentProfiles and collects findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .models import (
    AgentProfile,
    Finding,
    Rule,
    RuleSet,
    Severity,
    SourceType,
)
from .rules import get_initial_ruleset
from .exceptions import AuditError


@dataclass
class AuditResult:
    """Result of an audit run."""

    profile: AgentProfile
    findings: List[Finding] = field(default_factory=list)
    rules_run: int = 0
    rules_passed: int = 0
    rules_failed: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def summary(self) -> Dict[str, int]:
        """Get finding count by severity."""
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def has_critical(self) -> bool:
        return any(f.severity == Severity.CRITICAL for f in self.findings)

    @property
    def highest_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(self.findings, key=lambda f: f.severity.score).severity

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "profile": {
                "agent_id": self.profile.agent_id,
                "name": self.profile.name,
                "version": self.profile.version,
                "source_type": self.profile.source_type.value,
                "source_uri": self.profile.source_uri,
                "content_hash": self.profile.content_hash,
            },
            "summary": self.summary,
            "highest_severity": self.highest_severity.value,
            "has_critical": self.has_critical,
            "rules_run": self.rules_run,
            "rules_passed": self.rules_passed,
            "rules_failed": self.rules_failed,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }


class Auditor:
    """Security audit engine."""

    def __init__(self, ruleset: Optional[RuleSet] = None):
        self.ruleset = ruleset or RuleSet(get_initial_ruleset())

    def add_rule(self, rule: Rule) -> None:
        """Add a custom rule."""
        self.ruleset.add(rule)

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a rule by ID."""
        return self.ruleset.remove(rule_id)

    def audit(self, profile: AgentProfile, rule_ids: Optional[List[str]] = None) -> AuditResult:
        """Run audit against profile."""
        result = AuditResult(profile=profile)

        # Determine which rules to run
        if rule_ids:
            rules = [self.ruleset.get(rid) for rid in rule_ids]
            rules = [r for r in rules if r is not None]
        else:
            rules = self.ruleset.all()

        result.rules_run = len(rules)

        for rule in rules:
            try:
                findings = rule.run(profile)
                if findings:
                    # Rule triggered findings
                    result.findings.extend(findings)
                    result.rules_failed += 1
                else:
                    # Rule passed (no findings)
                    result.rules_passed += 1
            except Exception as e:
                result.errors.append(f"Rule {rule.id} error: {e}")
                result.rules_failed += 1

        return result

    def audit_multiple(self, profiles: List[AgentProfile]) -> List[AuditResult]:
        """Audit multiple profiles."""
        return [self.audit(p) for p in profiles]


def create_auditor(ruleset: Optional[RuleSet] = None) -> Auditor:
    """Factory function to create auditor with default rules."""
    return Auditor(ruleset)