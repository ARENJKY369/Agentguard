# AgentGuard Review Log

## Cycle 1 — Wave 1, Stage 1: Repository Scaffolding
*Date: 2024-12-22*

### Findings
None yet — initial scaffolding only.

### Action Items
- [x] Initialize git repository
- [x] Create package structure
- [x] Implement core models

---

## Cycle 2 — Wave 1, Stage 2: Automated Verification Gate
*Date: 2024-12-22*

### Test Results
- **All 138 tests passing** (100% pass rate)
- CLI `audit-manifest` command working end-to-end
- JSON output functional
- 8 security rules implemented and tested (AG-001 through AG-008)

### Issues Fixed During Stage 2
1. **Click testing compatibility** — CLI tests used `click.testing.CliRunner` but main() is argparse-based. Fixed by using direct function calls with stdout/stderr capture.
2. **OperatorInfo.missing_fields()** — Was including `disclosure_url` as required; changed to only require name + contact.
3. **AgentProfile.validate()** — Was requiring endpoints and complete operator; changed to only validate required fields (agent_id, name, version).
4. **OpenAPI parser** — Had a bug returning the function instead of the profile. Fixed.
5. **Fixture detection** — `discover_from_file` wasn't detecting fixture format correctly. Added heuristic check for fixture keys.
6. **SSRF protection** — `is_private_ip` incorrectly flagged TEST-NET addresses (RFC 5737) as private. Fixed to treat them as public.

### No P0/P1 Issues Remaining

---

## Review Log Format

Each cycle records findings from Stage 3 (Adversarial Review) with severity tags:

- **[P0 - BLOCKER]**: Crashes, XSS/security vulnerabilities in report generation, resource leaks, incorrect core audit logic
- **[P1 - HIGH]**: Edge-case failures, missing validation, poor CLI UX, flaky tests
- **[P2 - POLISH]**: Refactoring opportunities, performance tuning, richer diagnostics, docs clarity

### Template for Future Cycles

## Cycle N — Wave X, Stage 3: Adversarial Review
*Date: YYYY-MM-DD*

### [P0 - BLOCKER] Findings
1. **Issue**: Description
   - **Location**: file.py:function
   - **Impact**: What breaks
   - **Fix**: Required remediation

### [P1 - HIGH] Findings
1. **Issue**: Description
   - **Location**: file.py:function
   - **Impact**: What degrades
   - **Fix**: Required remediation

### [P2 - POLISH] Findings
1. **Issue**: Description
   - **Location**: file.py:function
   - **Suggestion**: Improvement

### Resolved in Stage 5
- [ ] P0-1: Fixed by...
- [ ] P1-1: Fixed by...
- [ ] P2-1: Addressed by...

### Regression Tests Added
- test_<issue>.py: Covers...