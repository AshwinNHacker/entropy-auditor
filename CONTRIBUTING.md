# Contributing to entropy-auditor

Thanks for considering a contribution. This project stays useful only
if its ruleset keeps pace with real-world secret formats and new weak
randomness patterns, so contributions to `secret_patterns.py` and
`weak_rng_patterns.py` are especially welcome.

## Getting set up

```bash
git clone https://github.com/AshwinNHacker/entropy-auditor.git
cd entropy-auditor
pip install -e ".[dev]"
pytest
```

## Adding a new secret-format rule

Edit `entropy_auditor/secret_patterns.py` and add a `SecretPattern`
entry with:

- `id`: a stable, unique, kebab-case identifier — treat this as a
  public API; don't rename existing IDs (it breaks baselines).
- `regex`: as specific as possible. Prefer a vendor-documented prefix
  or fixed length over a broad generic pattern.
- `severity`: `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`.
- A test in `tests/test_secret_patterns.py` with at least one
  matching example and, where relevant, one non-matching example.

## Adding a new weak-randomness rule

Edit `entropy_auditor/weak_rng_patterns.py` and add a `WeakRngPattern`
entry with `language`, `regex`, `description`, and `recommendation`
(a concrete replacement, not just "use something safer"). Add tests in
`tests/test_weak_rng.py` that assert both the vulnerable call and a
plausible secure alternative for the same language, so we catch
regressions where the secure alternative starts getting falsely
flagged.

## Reducing false positives

If you hit a false positive, it usually means:

1. The regex is too broad — narrow it with more context (assignment
   syntax, surrounding function name).
2. It needs an entry in `SECURITY_CONTEXT_KEYWORDS` /
   `DEFAULT_EXCLUDE_GLOBS` rather than a rule change.
3. It's genuinely ambiguous — consider whether it should be `LOW`
   severity instead of removed entirely; users can always
   `--disable-rule` or baseline it.

## Running the full check locally before opening a PR

```bash
ruff check entropy_auditor tests
pytest --cov=entropy_auditor --cov-report=term-missing
entropy-auditor scan . --fail-on-severity NONE   # sanity self-scan
```

## Code style

- Python 3.10+, type hints on public functions.
- Keep `entropy_auditor/` dependency-light (currently only PyYAML).
- Favor small, composable functions over branching monoliths — the
  scanner is deliberately structured as independent rule passes so new
  categories can be added without touching existing ones.

## Reporting a security issue

Please do not open a public issue for a vulnerability in the tool
itself (e.g. a ReDoS in a rule regex). Open a private security
advisory on GitHub instead.
