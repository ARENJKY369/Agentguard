# AgentGuard Project State

## Current Wave
**Wave 2 — Full Rule Engine, Mock Benchmark & Adversarial Hardening**

## Current Stage
**Stage 2: CHECK (AUTOMATED VERIFICATION GATE)** — Scan History Storage implemented and tested

## Completed
- ✅ Wave 1: Foundation & MVP (4 commits)
- ✅ Wave 2 Commit #7: Expanded Rule Set (21 rules total, AG-001 through AG-021)
- ✅ Wave 2 Commit #8: Live HTTP Scanner (`scanner.py`) with CLI `scan` command
- ✅ Wave 2 Commit #9: Scan History Storage (`storage.py`) with CLI `history` and `scan --save`
- ✅ All 169 tests passing (155 original + 14 storage tests)

## Completed (Wave 2 - Commit #9)
- ✅ `src/agentguard/storage.py` — SQLite scan history storage
- ✅ WAL mode, parameterized queries, foreign keys
- ✅ Tables: targets, scans, findings with proper indexes
- ✅ Triggers for automatic target updates
- ✅ Thread-safe connection management
- ✅ CLI `history` command with text/JSON output
- ✅ CLI `scan --save` flag for persisting scans
- ✅ Statistics: scans by severity, findings by severity, top rules, recent scans

## New Tests Added
- 14 storage tests (database, CRUD, filters, stats, serialization)

## Next Target
Wave 2 Commit #10: Benchmark Harness (`benchmark.py`)

## Metrics
- **Commits**: 6
- **Test Pass Rate**: 100% (169/169)
- **Benchmark Recall**: N/A
- **Benchmark Specificity**: N/A
- **Rules Implemented**: 21/21+ (AG-001 through AG-021)
- **CLI Commands Working**: 3/3 (audit-manifest, scan, history)

## Git Status
- Repository clean, 6 commits

## Time Remaining
Run `goalcup time-left` to check.