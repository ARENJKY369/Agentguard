# AgentGuard Project State

## Current Wave
**Wave 2 — Full Rule Engine, Mock Benchmark & Adversarial Hardening**

## Current Stage
**Stage 2: CHECK (AUTOMATED VERIFICATION GATE)** — Benchmark Harness implemented and tested

## Completed
- ✅ Wave 1: Foundation & MVP (4 commits)
- ✅ Wave 2 Commit #7: Expanded Rule Set (21 rules total, AG-001 through AG-021)
- ✅ Wave 2 Commit #8: Live HTTP Scanner (`scanner.py`) with CLI `scan` command
- ✅ Wave 2 Commit #9: Scan History Storage (`storage.py`) with CLI `history` and `scan --save`
- ✅ Wave 2 Commit #10: Benchmark Harness (`benchmark.py`) with CLI `benchmark` command
- ✅ All 169 tests passing

## Completed (Wave 2 - Commit #10)
- ✅ `src/agentguard/benchmark.py` — Self-proving benchmark harness
- ✅ 20 test agents (15 flawed + 5 hardened) with defined expected findings
- ✅ Direct manifest parsing and audit (bypassing live scan for SSRF safety)
- ✅ Recall/specificity measurement
- ✅ CLI `benchmark` command with JSON output support
- ✅ **Benchmark Results: 100% Recall, 100% Specificity** (meets ≥95% / 100% targets)

## New Tests Added
- All existing 169 tests still pass

## Metrics
- **Commits**: 7
- **Test Pass Rate**: 100% (169/169)
- **Benchmark Recall**: 100% (15/15 flawed agents detected)
- **Benchmark Specificity**: 100% (5/5 hardened agents clean)
- **Rules Implemented**: 21/21+ (AG-001 through AG-021)
- **CLI Commands Working**: 3/3 (audit-manifest, scan, history) + benchmark

## Git Status
- Repository clean, 7 commits

## Time Remaining
Run `goalcup time-left` to check.