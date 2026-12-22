# AgentGuard Architecture

## Overview

AgentGuard is a security auditing tool for AI agent endpoints. It discovers agent manifests via DNS `_agent` TXT records and `/.well-known/agent.json`, validates them against a security rule engine, and produces editorial HTML reports.

## System Components

```
┌─────────────────────────────────────────────────────────────────┐
│                         AgentGuard CLI                            │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │   scan      │  │audit-manifest│  │ benchmark   │              │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘              │
└─────────┼────────────────┼────────────────┼─────────────────────┘
          │                │                │
          ▼                ▼                ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Core Pipeline                                │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │  discover   │──│  auditor    │──│   report    │              │
│  │  (parse)    │  │  (rules)    │  │  (output)   │              │
│  └─────────────┘  └─────────────┘  └─────────────┘              │
└─────────────────────────────────────────────────────────────────┘
          │                │                │
          ▼                ▼                ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Data Layer                                   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │ AgentProfile│  │  RuleSet    │  │ ScanHistory │              │
│  │  (schema)   │  │  (engine)   │  │  (SQLite)   │              │
│  └─────────────┘  └─────────────┘  └─────────────┘              │
└─────────────────────────────────────────────────────────────────┘
```

## Module Responsibilities

### `discover.py` — Discovery & Manifest Parser
- Resolves DNS `_agent` TXT records (RFC 1035 compliant)
- Fetches `/.well-known/agent.json` via HTTP with strict timeouts
- Parses MCP tool manifests and OpenAPI schemas
- Normalizes all inputs into canonical `AgentProfile` dataclass
- Handles offline zone files and JSON fixtures for testing

### `auditor.py` — Security Rule Engine
- Pure Python rule engine with 20+ deterministic checks
- Rules categorized: TLS, Identity, Tool Safety, Network, Injection
- Each rule: `Rule(id, severity, check_fn, remediation)`
- Stateless, side-effect-free evaluation for reproducibility
- Returns `Finding` objects with evidence and remediation snippets

### `benchmark.py` — Mock Ecosystem & Harness
- In-process HTTP server (`http.server`) on localhost: random port
- Mock DNS resolver serving fixture zone data
- 20 predefined agent endpoints (15 flawed, 5 hardened)
- Runs full pipeline against each, measures recall/specificity
- Zero external dependencies

### `report.py` — Editorial HTML Report Generator
- Single-file HTML with embedded CSS/vanilla JS
- High-contrast dark/light mode (CSS custom properties)
- XSS-safe: all dynamic content HTML-escaped
- Severity filters, collapsible findings, copyable remediation
- JSON and SARIF export for CI integration

### `cli.py` — Command Line Interface
- `agentguard scan <target>` — live discovery + audit
- `agentguard audit-manifest <file>` — offline manifest audit
- `agentguard benchmark` — run self-proving test suite
- `--html report.html` — generate editorial report
- `--json` / `--sarif` — machine-readable output

### `storage.py` — Scan History (SQLite)
- Persistent scan history in `~/.agentguard/history.db`
- Tables: scans, findings, targets
- Enables trend analysis and deduplication

## Data Flow

```
Target (domain/file/URL)
       │
       ▼
┌──────────────────┐
│  discover.parse  │ ──► AgentProfile (canonical schema)
└──────────────────┘
       │
       ▼
┌──────────────────┐
│  auditor.audit   │ ──► List[Finding] (rule_id, severity, evidence)
└──────────────────┘
       │
       ▼
┌──────────────────┐
│  report.render   │ ──► HTML / JSON / SARIF
└──────────────────┘
```

## AgentProfile Schema

```python
@dataclass
class AgentProfile:
    # Source identification
    source_type: Literal["dns", "well-known", "mcp", "openapi", "fixture"]
    source_uri: str
    
    # Core identity
    agent_id: str
    name: str
    version: str
    description: str
    
    # Operator accountability
    operator: OperatorInfo  # name, email, url, contact
    
    # Endpoints
    endpoints: List[Endpoint]  # url, transport, auth
    
    # Tools / capabilities
    tools: List[Tool]  # name, description, parameters, permissions
    
    # Security metadata
    security: SecurityMetadata  # tls_required, cors, auth_schemes
    
    # Raw source for debugging
    raw: Dict[str, Any]
```

## Security Rule Categories

| Category | Rules | Focus |
|----------|-------|-------|
| TLS | 3 | Transport enforcement, cert validation, HSTS |
| Identity | 4 | Operator fields, contact, responsible disclosure |
| Tool Safety | 6 | Write/shell/fs tools, auth requirements, param validation |
| Network | 4 | SSRF, redirects, CORS, internal IP exposure |
| Injection | 3 | Prompt injection in descriptions, tool poisoning |

## Design Principles

1. **Zero External Runtime Deps** — Stdlib only + pytest for tests
2. **Deterministic** — Same input always produces same findings
3. **Safe by Default** — SSRF guards, timeouts, no eval/exec
4. **Auditability** — Every finding includes evidence + remediation
5. **Composability** — Rules are independent, loadable plugins
6. **Portability** — Single binary-style deployment via `pipx`

## Security Considerations

- All HTTP requests: 5s timeout, max 10MB response, no redirects by default
- DNS resolution: 3s timeout, UDP only, no zone transfers
- HTML report: Context-aware escaping, CSP-compatible, no inline scripts
- SQLite: Parameterized queries only, WAL mode
- File I/O: Path traversal validation, size limits