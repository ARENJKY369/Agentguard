# AgentGuard Project Plan

## Wave 1 — Foundation & End-to-End Working MVP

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

### Commit #2: Package Layout & Core Schemas
- [ ] Create `src/agentguard/__init__.py`
- [ ] Create `src/agentguard/models.py` — AgentProfile, OperatorInfo, Endpoint, Tool, Finding, Rule dataclasses
- [ ] Create `src/agentguard/exceptions.py` — Custom exception hierarchy
- [ ] Create `src/agentguard/discover.py` — DNS TXT resolver, well-known fetcher, manifest parser
- [ ] Create `tests/test_models.py`
- [ ] Create `tests/test_discover.py`

### Commit #3: Rule Engine Foundation
- [ ] Create `src/agentguard/rules.py` — Rule base class, RuleSet, severity enum
- [ ] Implement initial 8 security rules:
  - [ ] AG-001: Missing TLS enforcement (endpoints must use HTTPS)
  - [ ] AG-002: Missing operator identity (operator.name required)
  - [ ] AG-003: Missing operator contact (operator.email or operator.url required)
  - [ ] AG-004: Unauthenticated write tool (tools with write permission require auth)
  - [ ] AG-005: Shell command execution tool (dangerous tool type)
  - [ ] AG-006: Filesystem access tool (dangerous tool type)
  - [ ] AG-007: Permissive CORS (wildcard origin without credentials)
  - [ ] AG-008: Prompt injection in tool description (heuristic detection)
- [ ] Create `tests/test_rules.py`

### Commit #4: Auditor & CLI Integration
- [ ] Create `src/agentguard/auditor.py` — Audit engine orchestrating rules
- [ ] Create `src/agentguard/cli.py` — Argument parsing, command dispatch
- [ ] Implement `audit-manifest` command (offline file audit)
- [ ] Create `tests/test_auditor.py`
- [ ] Create `tests/test_cli.py`

### Commit #5: Test Suite & CI Ready
- [ ] Full pytest suite passing (unit + integration)
- [ ] `python -m agentguard audit-manifest` works end-to-end
- [ ] README.md quickstart verified

---

## Wave 2 — Full Rule Engine, Mock Benchmark & Adversarial Hardening

### Commit #6: Expanded Rule Set (20+ rules)
- [ ] AG-009: SSRF risk (internal IP / localhost in tool params)
- [ ] AG-010: Open redirect risk (redirect parameters in tools)
- [ ] AG-011: Internal IP exposure in endpoints
- [ ] AG-012: Missing HSTS header
- [ ] AG-013: Certificate validation disabled
- [ ] AG-014: Weak auth scheme (API key in query param)
- [ ] AG-015: Tool parameter injection (path traversal in params)
- [ ] AG-016: Oversized manifest (>1MB)
- [ ] AG-017: Missing responsible disclosure policy
- [ ] AG-018: Tool description contains encoded payloads
- [ ] AG-019: Unauthenticated admin/privileged tool
- [ ] AG-020: Tool output not sanitized (XSS vector)

### Commit #7: Live HTTP Scanner
- [ ] Create `src/agentguard/scanner.py` — Live HTTP endpoint scanner
- [ ] Strict timeouts (5s connect, 10s read)
- [ ] SSRF-safe: block private IP ranges, localhost
- [ ] Max response size (10MB)
- [ ] TLS certificate validation
- [ ] CORS header analysis
- [ ] Security header analysis (HSTS, CSP, X-Frame-Options)

### Commit #8: Scan History Storage
- [ ] Create `src/agentguard/storage.py` — SQLite scan history
- [ ] Tables: scans, findings, targets
- [ ] WAL mode, parameterized queries
- [ ] CLI: `agentguard history`, `agentguard scan --save`

### Commit #9: Benchmark Harness
- [ ] Create `src/agentguard/benchmark.py`
- [ ] In-process HTTP server with 20 fixtures
- [ ] Mock DNS resolver with fixture zones
- [ ] 15 flawed agents, 5 hardened agents
- [ ] `agentguard benchmark` command
- [ ] Recall/specificity measurement

### Commit #10: Adversarial Hardening
- [ ] Fuzzing: malformed JSON, oversized payloads, redirect loops
- [ ] Edge cases: empty manifests, missing fields, unicode
- [ ] XSS payloads in tool descriptions → report escaping
- [ ] Resource leak tests (socket, file handles)
- [ ] Target: ≥95% recall, 100% specificity

---

## Wave 3 — Editorial HTML Report, Craftsmanship & Fresh-Environment Audit

### Commit #11: Editorial HTML Report
- [ ] Create `src/agentguard/report.py`
- [ ] Self-contained HTML (embedded CSS/JS)
- [ ] High-contrast dark/light mode (CSS custom properties)
- [ ] Severity filters (Critical/High/Medium/Low/Info)
- [ ] Collapsible findings with evidence
- [ ] Copyable remediation snippets
- [ ] XSS-safe: all dynamic content escaped
- [ ] No external CDN/fonts
- [ ] Responsive, printable

### Commit #12: Machine-Readable Output
- [ ] JSON output schema
- [ ] SARIF 2.1.0 output for CI/CD integration
- [ ] `--json` and `--sarif` CLI flags

### Commit #13: Documentation & Polish
- [ ] ASCII architecture diagram in README.md
- [ ] Rule catalog with examples
- [ ] Live benchmark results in README
- [ ] Quickstart commands verified

### Commit #14: Fresh-Environment Verification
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