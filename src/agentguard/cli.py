"""Command-line interface for AgentGuard."""

from __future__ import annotations

import argparse
import json
import sys
import pathlib
from typing import Any, Dict, List, Optional

from . import __version__
from .models import AgentProfile, Finding, Severity, SourceType
from .discover import (
    discover_from_domain,
    discover_from_file,
    discover_from_url,
    DiscoveryError,
    ParseError,
)
from .auditor import Auditor, AuditResult, create_auditor
from .scanner import (
    discover_and_scan,
    create_profile_from_scan,
    ScanResult,
)
from .exceptions import AgentGuardError, ScanError
from .storage import get_storage, close_storage


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="AgentGuard: AI Agent Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  agentguard audit-manifest ./agent.json
  agentguard audit-manifest ./agent.json --json
  agentguard scan example.com
  agentguard scan https://example.com/.well-known/agent.json --html report.html
  agentguard benchmark
        """,
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--verbose", "-V",
        action="store_true",
        help="Verbose output",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # audit-manifest command
    audit_parser = subparsers.add_parser(
        "audit-manifest",
        help="Audit a local manifest file (agent.json, MCP, OpenAPI)",
    )
    audit_parser.add_argument("file", help="Path to manifest file")
    audit_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )
    audit_parser.add_argument(
        "--sarif",
        metavar="FILE",
        help="Output results as SARIF 2.1.0",
    )
    audit_parser.add_argument(
        "--html",
        metavar="FILE",
        help="Generate editorial HTML report",
    )
    audit_parser.add_argument(
        "--severity",
        choices=[s.value for s in Severity],
        help="Minimum severity to report",
    )
    audit_parser.add_argument(
        "--rules",
        metavar="RULE_IDS",
        help="Comma-separated rule IDs to run (default: all)",
    )

    # scan command
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a live agent endpoint (domain or URL)",
    )
    scan_parser.add_argument("target", help="Domain (example.com) or manifest URL")
    scan_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )
    scan_parser.add_argument(
        "--sarif",
        metavar="FILE",
        help="Output results as SARIF 2.1.0",
    )
    scan_parser.add_argument(
        "--html",
        metavar="FILE",
        help="Generate editorial HTML report",
    )
    scan_parser.add_argument(
        "--severity",
        choices=[s.value for s in Severity],
        help="Minimum severity to report",
    )
    scan_parser.add_argument(
        "--rules",
        metavar="RULE_IDS",
        help="Comma-separated rule IDs to run (default: all)",
    )
    scan_parser.add_argument(
        "--save",
        action="store_true",
        help="Save scan to history database",
    )

    # benchmark command
    bench_parser = subparsers.add_parser(
        "benchmark",
        help="Run self-proving benchmark suite",
    )
    bench_parser.add_argument(
        "--json",
        metavar="FILE",
        help="Output benchmark results as JSON",
    )
    bench_parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose benchmark output",
    )

    # history command
    history_parser = subparsers.add_parser(
        "history",
        help="View scan history",
    )
    history_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of entries to show",
    )
    history_parser.add_argument(
        "--json",
        action="store_true",
        help="Output as JSON",
    )

    return parser


def filter_findings(findings: List[Finding], min_severity: Optional[Severity] = None) -> List[Finding]:
    """Filter findings by minimum severity."""
    if not min_severity:
        return findings
    return [f for f in findings if f.severity.score >= min_severity.score]


def format_findings_text(findings: List[Finding], verbose: bool = False) -> str:
    """Format findings as human-readable text."""
    if not findings:
        return "No findings."

    lines = []
    for f in findings:
        severity_marker = {
            Severity.CRITICAL: "🔴 CRITICAL",
            Severity.HIGH: "🟠 HIGH",
            Severity.MEDIUM: "🟡 MEDIUM",
            Severity.LOW: "🟢 LOW",
            Severity.INFO: "🔵 INFO",
        }[f.severity]

        lines.append(f"{severity_marker} [{f.rule_id}] {f.message}")
        if f.location:
            lines.append(f"    Location: {f.location}")
        if f.remediation:
            lines.append(f"    Remediation: {f.remediation}")
        if verbose and f.evidence:
            lines.append(f"    Evidence: {json.dumps(f.evidence, indent=6)}")
        lines.append("")

    return "\n".join(lines)


def write_json_output(data: Dict[str, Any], output: Optional[str] = None) -> None:
    """Write JSON output to file or stdout."""
    json_str = json.dumps(data, indent=2)
    if output:
        pathlib.Path(output).write_text(json_str, encoding="utf-8")
        print(f"Results written to {output}", file=sys.stderr)
    else:
        print(json_str)


def write_sarif_output(result: AuditResult, output: str) -> None:
    """Write SARIF 2.1.0 output."""
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AgentGuard",
                    "version": __version__,
                    "informationUri": "https://github.com/agentguard/agentguard",
                    "rules": [
                        {
                            "id": f.rule_id,
                            "name": f.rule_name,
                            "shortDescription": {"text": f.message},
                            "fullDescription": {"text": f.remediation or f.message},
                            "defaultConfiguration": {"level": f._sarif_level()},
                            "properties": {"tags": ["security"]},
                        }
                        for f in result.findings
                    ],
                }
            },
            "results": [f.to_sarif() for f in result.findings],
        }]
    }
    pathlib.Path(output).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    print(f"SARIF results written to {output}", file=sys.stderr)


def write_html_report(result: AuditResult, output: str) -> None:
    """Generate editorial HTML report."""
    # Import here to avoid circular dependency
    from .report import generate_html_report
    html = generate_html_report(result)
    pathlib.Path(output).write_text(html, encoding="utf-8")
    print(f"HTML report written to {output}", file=sys.stderr)


def run_audit_manifest(args: argparse.Namespace) -> int:
    """Run audit-manifest command."""
    try:
        profile = discover_from_file(args.file)
    except (DiscoveryError, ParseError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    # Parse rule filter
    rule_ids = None
    if args.rules:
        rule_ids = [r.strip() for r in args.rules.split(",")]

    # Parse severity filter
    min_severity = None
    if args.severity:
        min_severity = Severity(args.severity)

    auditor = create_auditor()
    result = auditor.audit(profile, rule_ids=rule_ids)

    # Filter findings
    filtered_findings = filter_findings(result.findings, min_severity)

    # Output
    if args.json:
        data = result.to_dict()
        data["findings"] = [f.to_dict() for f in filtered_findings]
        write_json_output(data)
    elif args.sarif:
        # Create filtered result for SARIF
        filtered_result = AuditResult(
            profile=result.profile,
            findings=filtered_findings,
            rules_run=result.rules_run,
            rules_passed=result.rules_passed,
            rules_failed=result.rules_failed,
            errors=result.errors,
        )
        write_sarif_output(filtered_result, args.sarif)
    elif args.html:
        filtered_result = AuditResult(
            profile=result.profile,
            findings=filtered_findings,
            rules_run=result.rules_run,
            rules_passed=result.rules_passed,
            rules_failed=result.rules_failed,
            errors=result.errors,
        )
        write_html_report(filtered_result, args.html)
    else:
        # Text output
        print(f"Agent: {profile.name} ({profile.agent_id}) v{profile.version}")
        print(f"Source: {profile.source_type.value} - {profile.source_uri}")
        print(f"Rules run: {result.rules_run} | Passed: {result.rules_passed} | Failed: {result.rules_failed}")
        print()
        print(format_findings_text(filtered_findings, args.verbose))

    # Exit code based on findings
    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in filtered_findings):
        return 1
    return 0


def run_scan(args: argparse.Namespace) -> int:
    """Run scan command."""
    target = args.target

    try:
        # Discover manifest and scan endpoints live
        profile, scan_results = discover_and_scan(target)
    except (DiscoveryError, ParseError, ScanError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    rule_ids = None
    if args.rules:
        rule_ids = [r.strip() for r in args.rules.split(",")]

    min_severity = None
    if args.severity:
        min_severity = Severity(args.severity)

    # Enhance profile with live scan data
    enhanced_profile = create_profile_from_scan(profile, scan_results)
    
    auditor = create_auditor()
    result = auditor.audit(enhanced_profile, rule_ids=rule_ids)

    filtered_findings = filter_findings(result.findings, min_severity)

    # Prepare scan info for output
    scan_summary = []
    for scan in scan_results:
        status = "✓" if scan.success else "✗"
        scan_summary.append(f"  {status} {scan.url} -> {scan.status_code or scan.error}")

    if args.json:
        data = result.to_dict()
        data["findings"] = [f.to_dict() for f in filtered_findings]
        data["scan_results"] = [s.to_dict() for s in scan_results]
        write_json_output(data)
    elif args.sarif:
        filtered_result = AuditResult(
            profile=result.profile,
            findings=filtered_findings,
            rules_run=result.rules_run,
            rules_passed=result.rules_passed,
            rules_failed=result.rules_failed,
            errors=result.errors,
        )
        write_sarif_output(filtered_result, args.sarif)
    elif args.html:
        filtered_result = AuditResult(
            profile=result.profile,
            findings=filtered_findings,
            rules_run=result.rules_run,
            rules_passed=result.rules_passed,
            rules_failed=result.rules_failed,
            errors=result.errors,
        )
        write_html_report(filtered_result, args.html)
    else:
        print(f"Agent: {enhanced_profile.name} ({enhanced_profile.agent_id}) v{enhanced_profile.version}")
        print(f"Source: {enhanced_profile.source_type.value} - {enhanced_profile.source_uri}")
        print(f"Rules run: {result.rules_run} | Passed: {result.rules_passed} | Failed: {result.rules_failed}")
        print()
        print("Live Scan Results:")
        for line in scan_summary:
            print(line)
        print()
        print(format_findings_text(filtered_findings, args.verbose))

    if args.save:
        try:
            storage = get_storage()
            import time
            start_time = time.time()
            # We need to measure scan duration - use a rough estimate
            storage.save_scan(
                target_uri=target,
                target_type="url" if target.startswith(("http://", "https://")) else "domain",
                profile=enhanced_profile,
                scan_results=scan_results,
                rules_run=result.rules_run,
                rules_passed=result.rules_passed,
                rules_failed=result.rules_failed,
                findings=result.findings,
                scan_duration_ms=None,  # Could track actual duration
            )
            print("Scan saved to history database", file=sys.stderr)
        except Exception as e:
            print(f"Warning: Failed to save scan to history: {e}", file=sys.stderr)
        finally:
            close_storage()

    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in filtered_findings):
        return 1
    return 0


def run_benchmark(args: argparse.Namespace) -> int:
    """Run benchmark command."""
    print("Benchmark not yet implemented (Wave 2)", file=sys.stderr)
    return 0


def run_history(args: argparse.Namespace) -> int:
    """Run history command."""
    try:
        storage = get_storage()
        
        if args.json:
            stats = storage.get_scan_stats()
            stats["scans"] = storage.list_scans(limit=args.limit)
            write_json_output(stats)
        else:
            stats = storage.get_scan_stats()
            print(f"Total Scans: {stats['total_scans']}")
            print(f"Total Targets: {stats['total_targets']}")
            print()
            print("Scans by Severity:")
            for severity, count in stats["scans_by_severity"].items():
                print(f"  {severity.upper()}: {count}")
            print()
            print("Findings by Severity:")
            for severity, count in stats["findings_by_severity"].items():
                print(f"  {severity.upper()}: {count}")
            print()
            print("Top Rules Triggered:")
            for rule in stats["top_rules"]:
                print(f"  {rule['rule_id']} ({rule['rule_name']}): {rule['count']}")
            print()
            print(f"Recent Scans (last {min(args.limit, len(stats['recent_scans']))}):")
            for scan in stats["recent_scans"][:args.limit]:
                print(f"  {scan['scan_timestamp']} | {scan['target_uri']} | {scan['agent_name']} | {scan['highest_severity'].upper()} | Failed: {scan['rules_failed']}")
        
        return 0
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    finally:
        close_storage()


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entry point."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.command == "audit-manifest":
        return run_audit_manifest(args)
    elif args.command == "scan":
        return run_scan(args)
    elif args.command == "benchmark":
        return run_benchmark(args)
    elif args.command == "history":
        return run_history(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())