# entropy-auditor

**A secrets scanner that also tells you *why* your "random" tokens are guessable.**

[![CI](https://github.com/AshwinNHacker/entropy-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/AshwinNHacker/entropy-auditor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

Most secret scanners (gitleaks, trufflehog, detect-secrets) answer one
question: *"is this string in the diff a plausible secret?"* That
catches hardcoded API keys and passwords, but it misses an entire
class of bug: **secrets and tokens that are generated using
non-cryptographic randomness**, which are predictable or brute-forceable
even though the resulting string "looks random."

```python
# A traditional secret scanner sees nothing wrong here — there's no
# hardcoded string to flag. entropy-auditor flags the *source*:
def create_password_reset_token(user_email: str) -> str:
    random.seed(time.time())                      # <- HIGH: predictable seed
    return "".join(random.choice("0123456789abcdef") for _ in range(24))
    #                ^ MEDIUM: random.choice() is not a CSPRNG
```

entropy-auditor does both jobs in one pass:

1. **Secret detection** — known vendor formats (AWS, GitHub, Stripe,
   Slack, Google, JWTs, PEM keys, DB connection strings, ...) *plus*
   Shannon-entropy analysis of string literals to catch secrets with
   no recognizable format.
2. **Weak-randomness-source detection** — flags `Math.random()`,
   `random.seed(time.time())`, `java.util.Random`, `math/rand` seeded
   from the clock, `mt_rand()`, `uniqid()`, `srand(time(NULL))`, and
   more, across 8 languages — escalated to higher severity when used
   near a token/password/session/csrf/otp/reset-style variable.

---

## Install

```bash
pip install -e .
# or, once published:
pip install entropy-auditor
```

Requires Python 3.10+. The only runtime dependency is PyYAML.

## Quick start

```bash
entropy-auditor scan .
```

```
entropy-auditor v1.0.0 — scan of /home/you/your-project

── CRITICAL (2) ──
  [SECRET] stripe-live-key  app/config.py:13:22
    Stripe Live Secret Key
    | STRIPE_SECRET_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
    value: sk_l************************p7dc

  [WEAK-RNG] py-random-seed-predictable  app/auth.py:20:5
    `random.seed()` called with a predictable value (time/pid) -- used in a
    security-sensitive context (token/password/session/etc. nearby)
    | random.seed(time.time())
    → Do not manually seed PRNGs used for security purposes. Use `secrets` /
      `os.urandom` instead, which are seeded from the OS CSPRNG automatically.

── HIGH (3) ──
  ...

Summary: 5 finding(s) — 2 CRITICAL, 3 HIGH
```

The process exits non-zero when a finding at or above `--fail-on-severity`
(default `HIGH`) is present — drop it straight into CI.

Try it against the bundled demo app (three languages, five planted bugs):

```bash
entropy-auditor scan examples/vulnerable_demo
```

## Usage

```
entropy-auditor scan [path] [options]
entropy-auditor baseline [path] [--output FILE]
entropy-auditor init [path] [--force]
entropy-auditor rules [--category secret|weak-rng|all]
```

### `scan`

| Flag | Description |
|---|---|
| `--format {console,json,sarif,html}` | Output format (default `console`) |
| `--output, -o FILE` | Write report to a file instead of stdout |
| `--min-severity {LOW,MEDIUM,HIGH,CRITICAL}` | Only show findings at/above this level |
| `--fail-on-severity {LOW,MEDIUM,HIGH,CRITICAL,NONE}` | Exit code threshold (default `HIGH`, or from config) |
| `--no-baseline` | Ignore the configured baseline file for this run |
| `--disable-rule RULE_ID` | Disable a rule (repeatable) |
| `--config FILE` | Use a specific config file instead of auto-discovery |
| `--no-color` | Disable ANSI color in console output |

### `baseline`

Accepts current findings so future scans only report *new* issues —
useful for adopting entropy-auditor in a large, pre-existing codebase
without a wall of red on day one:

```bash
entropy-auditor baseline .                # writes .entropyauditor-baseline.json
git add .entropyauditor-baseline.json
entropy-auditor scan .                    # now only shows NEW findings
```

### `init`

Writes a starter `.entropyauditor.yml` you can customize (excludes,
entropy thresholds, disabled rules, fail-on severity, baseline path).

### `rules`

Lists every built-in rule ID, its language/category, and description
— see also [`docs/RULES.md`](docs/RULES.md) for the full reference
table including recommended CSPRNG replacements per language.

## Output formats

- **console** — colorized, grouped by severity, for local dev use.
- **json** — full structured findings for downstream tooling.
- **sarif** — SARIF 2.1.0, uploadable to **GitHub Code Scanning**
  (see the bundled CI workflow) or any SARIF viewer.
- **html** — a standalone, shareable report for non-CLI stakeholders.

## Configuration

Drop a `.entropyauditor.yml` at the root of the repo you scan
(`entropy-auditor init` writes a fully-commented starter):

```yaml
exclude_dirs: []
exclude_globs: []
exclude_paths:
  - "tests/fixtures/*"
max_file_size_bytes: 2097152
entropy_min_length: 12
entropy_thresholds:
  base64: 4.5
  hex: 3.0
  base62: 4.0
disabled_rules: []
fail_on_severity: HIGH
baseline_file: .entropyauditor-baseline.json
context_window: 4
```

## Suppressing a specific line

```python
DEMO_KEY = "AKIAIOSFODNN7EXAMPLE"  # entropy-auditor: ignore
```

## Use as a pre-commit hook

```yaml
# .pre-commit-config.yaml, in the repo you want scanned
repos:
  - repo: https://github.com/AshwinNHacker/entropy-auditor
    rev: v1.0.0
    hooks:
      - id: entropy-auditor
```

## CI integration

A ready-to-use GitHub Actions workflow is included at
[`.github/workflows/ci.yml`](.github/workflows/ci.yml): it runs the
test suite across Python 3.10–3.12, lints with ruff, then self-scans
the repository and uploads results as SARIF to GitHub Code Scanning.
Copy the `self-scan` job into your own project's workflow to get the
same on every push/PR.

## How the detection works

**Secrets** — two complementary passes:

- *Known-format regex* (`secret_patterns.py`): fixed vendor prefixes
  and lengths (`AKIA...`, `ghp_...`, `sk_live_...`, PEM headers, DB
  connection strings, etc.) — low false-positive rate by construction.
- *Shannon entropy* (`entropy.py`): every quoted string literal is
  classified by charset (hex / base64 / base62) and its entropy in
  bits/char computed; strings above the charset's threshold are
  flagged, escalated to `HIGH` if a security-sensitive variable name
  is nearby. This is the same core technique trufflehog popularized,
  reimplemented here so it can share infrastructure with the
  weak-randomness scanner below.

**Weak randomness** (`weak_rng_patterns.py`) — a hand-curated,
per-language ruleset of calls into non-cryptographic PRNGs
(`Math.random`, `random` module, `java.util.Random`, `math/rand`,
`mt_rand`/`rand`, `uniqid`, `srand(time(...))`, `System.Random`, ...),
each paired with a concrete CSPRNG replacement. A finding is escalated
one severity level when it appears within a small line window of a
security-sensitive keyword (`token`, `password`, `session`, `csrf`,
`otp`, `nonce`, `salt`, `iv`, `key`, `reset`, `auth`, ...), since
`Math.random()` used for a UI animation is a non-issue but the exact
same call used for a CSRF token is not.

Findings are deduplicated per line, deterministically fingerprinted
(rule + file + line content, not absolute line number, so they survive
unrelated edits elsewhere in the file) for stable baselining, and every
matched secret value is redacted in all output formats.

## Project layout

```
entropy_auditor/
├── entropy.py            # Shannon entropy engine
├── secret_patterns.py    # known vendor secret-format regexes
├── weak_rng_patterns.py  # weak randomness source ruleset (8 languages)
├── scanner.py            # walks files, applies rules, builds Findings
├── config.py             # .entropyauditor.yml loading + excludes
├── baseline.py           # accepted-findings baseline support
├── report.py             # console / json / sarif / html renderers
└── cli.py                # scan / baseline / init / rules subcommands
tests/                     # 56 tests, ~89% coverage
examples/vulnerable_demo/  # runnable demo with planted bugs (Python/JS/Go)
docs/RULES.md              # full rule reference + CSPRNG cheat sheet
```

## Development

```bash
pip install -e ".[dev]"
pytest --cov=entropy_auditor --cov-report=term-missing
ruff check entropy_auditor tests
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for how to add new secret or
weak-randomness rules.

## Limitations

- Static, regex/heuristic-based — no AST parsing, so it can miss
  obfuscated/dynamically-constructed calls and can false-positive on
  genuinely non-secret high-entropy constants (hashes, fixtures).
  Baseline and inline-ignore are there to manage that.
- Weak-randomness rules flag the *call*, not a proof that its output
  reaches a security-sensitive sink — the context-window heuristic is
  a good but imperfect proxy; always review CRITICAL/HIGH findings.
- Entropy thresholds are tuned for typical secret lengths (16+ chars);
  very short secrets can evade entropy-based detection by design (see
  `entropy_min_length` / `MIN_CANDIDATE_LENGTH`).

## License

MIT — see [LICENSE](LICENSE).
