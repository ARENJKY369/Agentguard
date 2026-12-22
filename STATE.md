# AgentGuard Project State

## Current Wave
**Wave 2 — Full Rule Engine, Mock Benchmark & Adversarial Hardening**

## Current Stage
**Stage 2: CHECK (AUTOMATED VERIFICATION GATE)** — All 21 rules implemented, tests passing

## Completed (Wave 1)
- ✅ Repository scaffolding, package layout, core models
- ✅ Discovery & manifest parsing (agent.json, MCP, OpenAPI, fixtures)
- ✅ 9 security rules (AG-001 through AG-009)
- ✅ Auditor engine & CLI with audit-manifest
- ✅ 138 tests passing (100%)
- ✅ All P0/P1 adversarial findings resolved

## Completed (Wave 2 - Commit #7)
- ✅ 12 additional rules (AG-010 through AG-021) — **Total: 21 rules**
- ✅ All tests updated and passing (138 tests)

## New Rules Added
| Rule ID | Name | Severity | Category |
|---------|------|----------|----------|
| AG-010 | SSRF Risk in Tool Parameter | HIGH | Network/Tool Safety |
| AG-011 | Open Redirect Risk | MEDIUM | Network/Tool Safety |
| AG-012 | Internal IP Exposure in Endpoint | MEDIUM | Network/SSRF |
| AG-013 | Missing HSTS Header | MEDIUM | TLS/Network |
| AG-014 | Certificate Validation Disabled | HIGH | TLS/Network |
| AG-015 | Weak Auth Scheme (API Key in Query) | MEDIUM | Auth/Misconfiguration |
| AG-016 | Tool Parameter Injection (Path Traversal) | HIGH | Injection/Tool Safety |
| AG-017 | Oversized Manifest | LOW | DoS/Misconfiguration |
| AG-018 | Missing Responsible Disclosure Policy | MEDIUM | Governance/Accountability |
| AG-019 | Encoded Payloads in Tool Description | HIGH | Injection/LLM Security |
| AG-020 | Unauthenticated Admin/Privileged Tool | CRITICAL | Auth/Admin |
| AG-021 | Tool Output Not Sanitized (XSS Vector) | HIGH | Injection/Tool Safety |

## Test Status
- **All 138 tests passing** (100% pass rate)
- CLI `audit-manifest` working with all 21 rules

## Next Target
Wave 2 Commit #8: Live HTTP Scanner (`scanner.py`)

## Metrics
- **Commits**: 3
- **Test Pass Rate**: 100% (138/138)
- **Benchmark Recall**: N/A
- **Benchmark Specificity**: N/A
- **Rules Implemented**: 21/21+ (AG-001 through AG-021)
- **CLI Commands Working**: 1/3 (audit-manifest)

## Git Status
- Repository clean, 3 commits

## Time Remaining
Run `goalcup time-left` to check.