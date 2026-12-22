"""AgentGuard: AI Agent Security Auditor."""

__version__ = "0.1.0"
__author__ = "AgentGuard Contributors"
__license__ = "MIT"

from .models import (
    AgentProfile,
    OperatorInfo,
    Endpoint,
    Tool,
    ToolParameter,
    SecurityMetadata,
    Finding,
    Rule,
    Severity,
    SourceType,
)

from .exceptions import (
    AgentGuardError,
    DiscoveryError,
    ParseError,
    AuditError,
    ScanError,
    ReportError,
)

from .scanner import (
    ScanResult,
    scan_endpoint,
    scan_agent_endpoints,
    discover_and_scan,
    create_profile_from_scan,
)

from .storage import (
    ScanHistoryStorage,
    get_storage,
    close_storage,
)

from .benchmark import (
    BenchmarkAgent,
    BenchmarkResult,
    BenchmarkSummary,
    run_benchmark,
    print_benchmark_results,
    run_benchmark_cli,
)

from .report import (
    generate_html_report,
    write_html_report,
)

__all__ = [
    "AgentProfile",
    "OperatorInfo",
    "Endpoint",
    "Tool",
    "ToolParameter",
    "SecurityMetadata",
    "Finding",
    "Rule",
    "Severity",
    "SourceType",
    "AgentGuardError",
    "DiscoveryError",
    "ParseError",
    "AuditError",
    "ScanError",
    "ReportError",
    "ScanResult",
    "scan_endpoint",
    "scan_agent_endpoints",
    "discover_and_scan",
    "create_profile_from_scan",
    "ScanHistoryStorage",
    "get_storage",
    "close_storage",
    "BenchmarkAgent",
    "BenchmarkResult",
    "BenchmarkSummary",
    "run_benchmark",
    "print_benchmark_results",
    "run_benchmark_cli",
    "generate_html_report",
    "write_html_report",
]