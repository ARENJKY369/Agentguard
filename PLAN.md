# AgentGuard Project Plan

## Wave 1 — Foundation & End-to-End Working MVP ✅ COMPLETE

### Commit #1: Repository Scaffolding ✓
- [x] MIT LICENSE
- [x] .gitignore (ignoring .env*)
- [x] pyproject.toml
- [x] ARCHITECTURE.md
- [x] PLAN.md (this file)
- [x] STATE.md
- [x] REVIEW_LOG.md
- [x] CHANGELOG.md
- [x] README.md

### Commit #2: Package Layout & Core Schemas ✓
- [x] Create `src/agentguard/__init__.py`
- [x] Create `src/agentguard/models.py` — AgentProfile, OperatorInfo, Endpoint, Tool, Finding, Rule dataclasses
- [x] Create `src/agentguard/exceptions.py` — Custom exception hierarchy
- [x] Create `src/agentguard/discover.py` — DNS TXT resolver, well-known fetcher, manifest parser
- [x] Create `tests/test_models.py`
- [x] Create `tests/test_discover.py`

### Commit #3: Rule Engine Foundation ✓
- [x] Create `src/agentguard/rules.py` — Rule base class, RuleSet, severity enum
- [x] Implement initial 8 security rules:
  - [x] AG-001: Missing TLS enforcement (endpoints must use HTTPS)
  - [x] AG-002: Missing operator identity (operator.name required)
  - [x] AG-003: Missing operator contact (operator.email or operator.url required)
  - [x] AG-004: Unauthenticated write tool (tools with write permission require auth)
  - [x] AG-005: Shell command execution tool (dangerous tool type)
  - [x] AG-006: Filesystem access tool (dangerous tool type)
  - [x] AG-007: Permissive CORS (wildcard origin without credentials)
  - [x] AG-008: Prompt injection in tool description (heuristic detection)
- [x] Create `tests/test_rules.py`

### Commit #4: Auditor & CLI Integration ✓
- [x] Create `src/agentguard/auditor.py` — Audit engine orchestrating rules
- [x] Create `src/agentguard/cli.py` — Argument parsing, command dispatch
- [x] Implement `audit-manifest` command (offline file audit)
- [x] Create `tests/test_auditor.py`
- [x] Create `tests/test_cli.py`

### Commit #5: Test Suite & CI Ready ✓
- [x] Full pytest suite passing (unit + integration)
- [x] `python -m agentguard audit-manifest` works end-to-end
- [x] README.md quickstart verified

### Commit #6: Adversarial Hardening (P0/P1 fixes) ✓
- [x] Fix OpenAPI schema traversal DoS with depth limiting (MAX_OPENAPI_DEPTH=50)
- [x] Handle UTF-8 BOM with encoding='utf-8-sig'
- [x] Catch UnicodeDecodeError and wrap in ParseError
- [x] Fix IPv6 host parsing using urlparse().hostname
- [x] Fix URL auth parsing using urlparse().hostname
- [x] Add URL validation in Endpoint.__post_init__ (rejects dangerous schemes)
- [x] Add ToolPermission.from_string() for case-insensitive permissions
- [x] Normalize transport to lowercase in Endpoint.__post_init__
- [x] Add file size limit (MAX_FILE_SIZE=10MB) to discover_from_file
- [x] Require version field in agent.json manifests
- [x] Add AG-009 rule for missing endpoints declaration
- [x] Expand IPv6 private IP detection (ULA fc00::/7, IPv4-mapped, RFC 3849 doc prefix)
- [x] Wrap ValueError from Endpoint creation in ParseError
- [x] Update tests for 9 rules (was 8)
- [x] All 138 tests passing

---

## Wave 2 — Full Rule Engine, Mock Benchmark & Adversarial Hardening

### Commit #7: Expanded Rule Set (20+ rules)
- [ ] AG-010: SSRF risk (internal IP / localhost in tool params)
- [ ] AG-011: Open redirect risk (redirect parameters in tools)
- [ ] AG-012: Internal IP exposure in endpoints
- [ ] AG-013: Missing HSTS header
- [ ] AG-014: Certificate validation disabled
- [ ] AG-015: Weak auth scheme (API key in query param)
- [ ] AG-016: Tool parameter injection (path traversal in params)
- [ ] AG-017: Oversized manifest (>1MB)
- [ ] AG-018: Missing responsible disclosure policy
- [ ] AG-019: Tool description contains encoded payloads
- [ ] AG-020: Unauthenticated admin/privileged tool
- [ ] AG-021: Tool output not sanitized (XSS vector)

### Commit #8: Live HTTP Scanner
- [ ] Create `src/agentguard/scanner.py` — Live HTTP endpoint scanner
- [ ] Strict timeouts (5s connect, 10s read)
- [ ] SSRF-safe: block private IP ranges, localhost
- [ ] Max response size (10MB)
- [ ] TLS certificate validation
- [ ] CORS header analysis
- [ ] Security header analysis (HSTS, CSP, X-Frame-Options)

### Commit #9: Scan History Storage
- [ ] Create `src/agentguard/storage.py` — SQLite scan history
- [ ] Tables: scans, findings, targets
- [ ] WAL mode, parameterized queries
- [ ] CLI: `agentguard history`, `agentguard scan --save`

### Commit #10: Benchmark Harness
- [ ] Create `src/agentguard/benchmark.py`
- [ ] In-process HTTP server with 20 fixtures
- [ ] Mock DNS resolver with fixture zones
- [ ] 15 flawed agents, 5 hardened agents
- [ ] `agentguard benchmark` command
- [ ] Recall/specificity measurement

### Commit #11: Adversarial Hardening
- [ ] Fuzzing: malformed JSON, oversized payloads, redirect loops
- [ ] Edge cases: empty manifests, missing fields, unicode
- [ ] XSS payloads in tool descriptions → report escaping
- [ ] Resource leak tests (socket, file handles)
- [ ] Target: ≥95% recall, 100% specificity

---

## Wave 3 — Editorial HTML Report, Craftsmanship & Fresh-Environment Audit

### Commit #12: Editorial HTML Report
- [ ] Create `src/agentguard/report.py`
- [ ] Self-contained HTML (embedded CSS/JS)
- [ ] High-contrast dark/light mode (CSS custom properties)
- [ ] Severity filters (Critical/High/Medium/Low/Info)
- [ ] Collapsible findings with evidence
- [ ] Copyable remediation snippets
- [ ] XSS-safe: all dynamic content escaped
- [ ] No external CDN/fonts
- [ ] Responsive, printable

### Commit #13: Machine-Readable Output
- [ ] JSON output schema
- [ ] SARIF 2.1.0 output for CI/CD integration
- [ ] `--json` and `--sarif` CLI flags

### Commit #14: Documentation & Polish
- [ ] ASCII architecture diagram in README.md
- [ ] Rule catalog with examples
- [ ] Live benchmark results in README
- [ ] Quickstart commands verified

### Commit #15: Fresh-Environment Verification
- [ ] Clean clone → `pip install -e .` → all tests pass
- [ ] `agentguard benchmark` → ≥95% recall, 0% false positives
- [ ] `git status` clean
- [ ] All commits pushed to origin/main

---

## Ongoing (Post-Wave 3)
- Performance optimization
- Additional rule contributions
- Plugin architecture for custom rules
- GitHub Action for automated scanning