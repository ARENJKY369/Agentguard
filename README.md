# AgentGuard

> An open-source discovery, manifest validator, and security posture auditor for public AI agent endpoints, DNS discovery records, and MCP/tool schemas.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-pytest-green.svg)](https://pytest.org/)

## Quickstart

```bash
# Install from source
git clone https://github.com/agentguard/agentguard.git
cd agentguard
pip install -e .

# Audit a local manifest file
agentguard audit-manifest ./agent.json

# Scan a live agent endpoint
agentguard scan example.com

# Run self-proving benchmark (20 test agents)
agentguard benchmark

# Generate editorial HTML report
agentguard scan example.com --html report.html
```

## Features

- **Discovery**: Resolves DNS `_agent` TXT records and `/.well-known/agent.json` manifests
- **Validation**: Parses MCP tool manifests and OpenAPI schemas into canonical `AgentProfile`
- **Security Auditing**: 21 deterministic rules covering TLS, identity, tool safety, network risks, prompt injection
- **Benchmark**: Self-proving test suite with 20 realistic agent deployments (15 flawed + 5 hardened)
- **Reporting**: Self-contained editorial HTML report with dark/light mode, severity filters, remediation snippets
- **Zero Runtime Dependencies**: Pure Python 3.12+ standard library (only pytest for testing)

## Architecture

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  discover   │────►│  auditor    │────►│   report    │
│  (parse)    │     │  (rules)    │     │  (output)   │
└─────────────┘     └─────────────┘     └─────────────┘
       │                   │                   │
       ▼                   ▼                   ▼
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│AgentProfile │     │ RuleSet     │     │ HTML/JSON/  │
│  (schema)   │     │  (engine)   │     │   SARIF     │
└─────────────┘     └─────────────┘     └─────────────┘
```

## Rule Catalog

| ID | Severity | Category | Description |
|----|----------|----------|-------------|
| AG-001 | Critical | TLS | Missing TLS enforcement on endpoints |
| AG-002 | High | Identity | Missing operator identity (name) |
| AG-003 | High | Identity | Missing operator contact (email/url) |
| AG-004 | Critical | Tool Safety | Unauthenticated write tool |
| AG-005 | Critical | Tool Safety | Shell command execution tool |
| AG-006 | High | Tool Safety | Filesystem access tool |
| AG-007 | Medium | Network | Permissive CORS (wildcard origin) |
| AG-008 | High | Injection | Prompt injection in tool description |
| AG-009 | High | Network | Missing endpoints declaration |
| AG-010 | High | Network | SSRF risk (internal IP in params) |
| AG-011 | Medium | Network | Open redirect risk |
| AG-012 | Medium | Network | Internal IP exposure in endpoints |
| AG-013 | Medium | TLS | Missing HSTS header |
| AG-014 | High | TLS | Certificate validation disabled |
| AG-015 | Medium | Identity | Weak auth scheme (API key in query) |
| AG-016 | High | Injection | Tool parameter injection (path traversal) |
| AG-017 | Low | General | Oversized manifest (>1MB) |
| AG-018 | Medium | Identity | Missing responsible disclosure policy |
| AG-019 | High | Injection | Encoded payloads in tool description |
| AG-020 | Critical | Tool Safety | Unauthenticated admin/privileged tool |
| AG-021 | High | Injection | Tool output not sanitized (XSS vector) |

## Benchmark Results

| Metric | Target | Current |
|--------|--------|---------|
| Recall (flawed detected) | ≥95% (14+/15) | **100% (15/15)** ✅ |
| Specificity (hardened clean) | 100% (0/5 FP) | **100% (5/5)** ✅ |
| Test Suite Pass Rate | 100% | **100% (177/177)** ✅ |

## Installation

### Requirements
- Python 3.12+

### From Source
```bash
git clone https://github.com/agentguard/agentguard.git
cd agentguard
pip install -e .[dev]  # Includes pytest for testing
```

### Development
```bash
# Run tests
pytest

# Run with coverage
pytest --cov=agentguard

# Run benchmark
agentguard benchmark
```

## Usage

### Audit a Manifest File
```bash
# Local file
agentguard audit-manifest ./agent.json

# With JSON output
agentguard audit-manifest ./agent.json --json

# With SARIF output for CI
agentguard audit-manifest ./agent.json --sarif results.sarif

# Generate editorial HTML report
agentguard audit-manifest ./agent.json --html report.html
```

### Scan a Live Endpoint
```bash
# Scan domain (discovers DNS + well-known)
agentguard scan example.com

# Scan specific URL
agentguard scan https://example.com/.well-known/agent.json

# Generate HTML report
agentguard scan example.com --html report.html

# Save to history
agentguard scan example.com --save
```

### Run Benchmark
```bash
agentguard benchmark

# Verbose output
agentguard benchmark -v

# JSON results
agentguard benchmark --json benchmark-results.json
```

### View History
```bash
agentguard history
agentguard history --limit 20
```

## Configuration

AgentGuard uses environment variables for configuration:

| Variable | Default | Description |
|----------|---------|-------------|
| `AGENTGUARD_TIMEOUT` | 5 | HTTP timeout in seconds |
| `AGENTGUARD_MAX_RESPONSE` | 10485760 | Max response size (bytes) |
| `AGENTGUARD_DNS_TIMEOUT` | 3 | DNS resolution timeout |
| `AGENTGUARD_HISTORY_DB` | `~/.agentguard/history.db` | Scan history database path |

## Project Structure

```
agentguard/
├── src/agentguard/
│   ├── __init__.py
│   ├── models.py          # Core dataclasses (AgentProfile, Finding, Rule, etc.)
│   ├── exceptions.py      # Custom exception hierarchy
│   ├── discover.py        # DNS/HTTP discovery & manifest parsing
│   ├── rules.py           # Rule definitions & RuleSet
│   ├── auditor.py         # Audit engine
│   ├── scanner.py         # Live HTTP scanner (Wave 2)
│   ├── storage.py         # SQLite scan history (Wave 2)
│   ├── benchmark.py       # Mock ecosystem & benchmark (Wave 2)
│   ├── report.py          # Editorial HTML/JSON/SARIF report (Wave 3)
│   └── cli.py             # Command-line interface
├── tests/
│   ├── test_models.py
│   ├── test_discover.py
│   ├── test_rules.py
│   ├── test_auditor.py
│   ├── test_cli.py
│   ├── test_scanner.py
│   ├── test_storage.py
│   ├── test_benchmark.py
│   ├── test_report.py
│   └── fixtures/          # Test manifests, zone files
├── docs/
│   └── PLAYBOOK.md        # Troubleshooting guides
├── LICENSE
├── pyproject.toml
├── README.md
├── ARCHITECTURE.md
├── PLAN.md
├── STATE.md
├── REVIEW_LOG.md
└── CHANGELOG.md
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/amazing-feature`)
3. Make your changes with tests
3. Run the full test suite (`pytest`)
4. Submit a Pull Request

## Security

If you discover a security vulnerability, please report it via [GitHub Security Advisories](https://github.com/agentguard/agentguard/security/advisories/new) or email security@agentguard.dev.

## License

MIT License — see [LICENSE](LICENSE) for details.

## Acknowledgments

- Inspired by the need for automated AI agent security auditing
- Built for the Goal Cup 168-hour hackathon
- Uses only Python standard library for maximum portability
## Windows HTTPS Setup

If `agentguard scan` reports an SSL certificate error on Windows, run:

```powershell
pip install certifi
$env:SSL_CERT_FILE = python -c "import certifi; print(certifi.where())"
```
