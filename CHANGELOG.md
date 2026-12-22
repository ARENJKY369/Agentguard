# AgentGuard Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial repository scaffolding (LICENSE, .gitignore, pyproject.toml)
- Architecture documentation (ARCHITECTURE.md)
- Project plan (PLAN.md)
- State tracking (STATE.md)
- Review log (REVIEW_LOG.md)
- This changelog (CHANGELOG.md)
- Core package: `src/agentguard/` with models, exceptions, discover, rules, auditor, cli, scanner, storage, benchmark, report
- 21 security rules (AG-001 through AG-021) covering TLS, identity, tool safety, CORS, prompt injection, SSRF, redirects, HSTS, cert validation, auth schemes, path traversal, oversized manifests, disclosure policy, encoded payloads, admin tools, XSS
- Comprehensive test suite (177 tests, 100% passing)
- CLI with `audit-manifest` command (JSON, SARIF, HTML output support)
- CLI with `scan` command for live HTTP endpoint scanning
- CLI with `history` command for scan history viewing
- CLI with `benchmark` command for self-proving benchmark suite
- AG-009: Missing Endpoints Declaration rule
- AG-010 through AG-021: 12 additional security rules
- UTF-8 BOM handling in local file parsing
- File size limit (10MB) for local manifests
- Depth-limited OpenAPI schema traversal (MAX_OPENAPI_DEPTH=50) for DoS prevention
- IPv6 host parsing with proper URL parsing (urlparse().hostname)
- Case-insensitive ToolPermission and transport normalization
- URL validation in Endpoint (rejects javascript:, data:, file:, vbscript schemes)
- IPv6 private IP detection (ULA fc00::/7, IPv4-mapped, documentation prefix)
- Live HTTP scanner with strict timeouts, SSRF protection, TLS validation, CORS/header analysis
- SQLite scan history storage with WAL mode, parameterized queries, triggers
- Self-proving benchmark harness with 20 agents (15 flawed + 5 hardened)
- Benchmark recall/specificity measurement (100%/100% achieved)
- Editorial HTML report generator with dark/light mode, severity filters, collapsible findings
- XSS-safe report generation with zero external dependencies
- CLI `--html` flag for `audit-manifest` and `scan` commands

### Fixed
- OperatorInfo.missing_fields() no longer requires disclosure_url
- AgentProfile.validate() only checks required fields (agent_id, name, version)
- OpenAPI parser returns profile instead of function
- Fixture detection in discover_from_file()
- SSRF protection correctly handles TEST-NET addresses (RFC 5737)

---

## Release Template

## [X.Y.Z] - YYYY-MM-DD

### Added
- New features

### Changed
- Changes in existing functionality

### Deprecated
- Soon-to-be removed features

### Removed
- Removed features

### Fixed
- Bug fixes

### Security
- Vulnerability fixes

---

## Commit Convention

This project uses [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` — New feature
- `fix:` — Bug fix
- `docs:` — Documentation only
- `refactor:` — Code restructuring without behavior change
- `test:` — Adding or modifying tests
- `chore:` — Maintenance tasks
- `perf:` — Performance improvement
- `security:` — Security hardening