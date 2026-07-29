# Changelog

All notable changes to this project are documented here.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [1.0.0] - 2026-07-29

### Added
- Initial public release.
- Shannon-entropy engine (`entropy.py`) for detecting high-entropy
  string literals in base64/hex/base62 charsets.
- 19 known-vendor secret-format rules (AWS, GitHub, GitLab, Slack,
  Stripe, Google, Twilio, SendGrid, npm, JWT, PEM keys, DB connection
  strings, generic assignments, basic-auth URLs).
- 16 weak-randomness-source rules covering Python, JavaScript/TypeScript,
  Java, Go, PHP, Ruby, C/C++, and C#.
- Context-aware severity escalation: findings near security-sensitive
  keywords (token, password, session, csrf, otp, nonce, salt, iv, key,
  reset, auth, ...) are escalated one severity level.
- CLI (`entropy-auditor scan|baseline|init|rules`) with console, JSON,
  SARIF, and HTML report formats.
- Baseline support for suppressing accepted/triaged findings across
  future scans.
- Inline suppression via `entropy-auditor: ignore` comments.
- `.entropyauditor.yml` configuration file support.
- GitHub Actions CI workflow with SARIF upload to Code Scanning.
- `.pre-commit-hooks.yaml` for use as a pre-commit hook in downstream
  repositories.
- Full test suite (56 tests, ~89% coverage) and a runnable vulnerable
  demo app under `examples/vulnerable_demo/`.
