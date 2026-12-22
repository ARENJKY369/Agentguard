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
- Core package: `src/agentguard/` with models, exceptions, discover, rules, auditor, cli
- 8 security rules (AG-001 through AG-008) covering TLS, identity, tool safety, CORS, prompt injection
- Comprehensive test suite (138 tests, 100% passing)
- CLI with `audit-manifest` command (JSON, SARIF, HTML output support)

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