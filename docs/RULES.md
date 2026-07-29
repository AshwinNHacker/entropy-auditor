# Detection Rules Reference

Run `entropy-auditor rules` at any time to print this list from the
version you have installed (it's generated from the same source).

Every finding carries a `rule_id`, a `category`
(`secret` | `entropy` | `weak-rng`), and a `severity`
(`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`). Any rule can be disabled with
`--disable-rule <id>` or the `disabled_rules` config key.

## 1. Category: `secret` — known vendor/format signatures

These match a specific, recognizable secret format (fixed prefix
and/or length), so they have a very low false-positive rate.

| Rule ID | Description | Default severity |
|---|---|---|
| `aws-access-key-id` | AWS Access Key ID | CRITICAL |
| `aws-secret-access-key` | AWS Secret Access Key assigned to a suspiciously-named variable | CRITICAL |
| `github-pat` | GitHub Personal Access Token (`ghp_...`) | CRITICAL |
| `github-oauth` | GitHub OAuth Access Token (`gho_...`) | CRITICAL |
| `github-fine-grained-pat` | GitHub fine-grained PAT (`github_pat_...`) | CRITICAL |
| `gitlab-pat` | GitLab Personal Access Token (`glpat-...`) | CRITICAL |
| `slack-token` | Slack token (`xox[baprs]-...`) | HIGH |
| `slack-webhook` | Slack incoming webhook URL | HIGH |
| `stripe-live-key` | Stripe live secret key (`sk_live_...`) | CRITICAL |
| `stripe-restricted-key` | Stripe restricted key (`rk_live_...`) | CRITICAL |
| `google-api-key` | Google API key (`AIza...`) | HIGH |
| `google-oauth-client-secret` | Google OAuth client secret (`GOCSPX-...`) | HIGH |
| `twilio-api-key` | Twilio API key (`SK...`) | HIGH |
| `sendgrid-api-key` | SendGrid API key (`SG....`) | HIGH |
| `npm-token` | NPM access token (`npm_...`) | HIGH |
| `jwt` | JSON Web Token | MEDIUM |
| `private-key-block` | Embedded PEM private key block | CRITICAL |
| `generic-connection-string` | DB connection string with embedded credentials | CRITICAL |
| `generic-api-key-assignment` | Generic `api_key = "..."` style assignment | MEDIUM |
| `basic-auth-in-url` | `scheme://user:pass@host` credentials in a URL | HIGH |

## 2. Category: `entropy` — generic high-entropy strings

| Rule ID | Description | Default severity |
|---|---|---|
| `entropy-high-string` | A quoted string literal whose Shannon entropy exceeds the charset-specific threshold (base64 ≥ 4.5, hex ≥ 3.0, base62 ≥ 4.0 bits/char by default). Escalated to HIGH when a security-sensitive keyword appears within `context_window` lines. | MEDIUM / HIGH |

This is what catches secrets that don't match any known vendor format
— internal signing keys, custom tokens, random-looking constants that
were pasted in during debugging and never removed.

## 3. Category: `weak-rng` — non-cryptographic randomness sources

This is entropy-auditor's core contribution: even a "random-looking"
generated token is unsafe if it came from a predictable source. Every
rule below is escalated one severity level when used within
`context_window` lines of a security-sensitive keyword (token,
password, session, csrf, otp, nonce, salt, iv, key, reset, auth, ...).

| Rule ID | Language | Description | Base severity |
|---|---|---|---|
| `py-random-module-call` | Python | `random.random/randint/choice/...` — Mersenne Twister, not a CSPRNG | MEDIUM |
| `py-random-seed-predictable` | Python | `random.seed()` with time/pid | HIGH |
| `py-weak-hash-for-token` | Python | `hashlib.md5`/`sha1` used to build a token/id | MEDIUM |
| `js-math-random` | JS/TS | `Math.random()` | MEDIUM |
| `js-insecure-uuid-lib` | JS/TS | `uuidv4()`/`uuid.v4()` used for a token (manual review) | LOW |
| `java-util-random` | Java | `new Random()` — LCG, fully predictable from a few outputs | MEDIUM |
| `java-random-seeded` | Java | `Random` seeded with time/constant | HIGH |
| `java-math-random` | Java | `Math.random()` | MEDIUM |
| `go-math-rand` | Go | `math/rand` package functions | MEDIUM |
| `go-rand-seed-time` | Go | `rand.Seed(time.Now()...)` | HIGH |
| `php-rand-mt_rand` | PHP | `rand()`/`mt_rand()` | MEDIUM |
| `php-uniqid-low-entropy` | PHP | `uniqid()` — based on system time, not random | HIGH |
| `ruby-random` | Ruby | `Random.new`/`rand` | MEDIUM |
| `c-rand` | C/C++ | `rand()` — small period, predictable | MEDIUM |
| `c-srand-time` | C/C++ | `srand(time(NULL))` | HIGH |
| `csharp-system-random` | C# | `System.Random` — deterministic, clock-seeded by default | MEDIUM |

### Recommended CSPRNG replacements

| Language | Insecure | Use instead |
|---|---|---|
| Python | `random` | `secrets` (`secrets.token_hex`, `secrets.token_urlsafe`) or `os.urandom` |
| JavaScript (browser) | `Math.random()` | `crypto.getRandomValues()` |
| JavaScript (Node) | `Math.random()` | `crypto.randomBytes()` / `crypto.randomUUID()` |
| Java | `Random`, `Math.random()` | `java.security.SecureRandom` |
| Go | `math/rand` | `crypto/rand` |
| PHP | `rand()`, `mt_rand()`, `uniqid()` | `random_bytes()` / `random_int()` |
| Ruby | `Random`, `rand` | `SecureRandom` |
| C/C++ | `rand()`, `srand()` | `arc4random()`, `getrandom()`/`/dev/urandom`, `BCryptGenRandom` |
| C# | `System.Random` | `System.Security.Cryptography.RandomNumberGenerator` |

## Suppressing a finding inline

Add `entropy-auditor: ignore` anywhere on the offending line (in a
comment) to suppress that specific line, e.g.:

```python
DEMO_KEY = "AKIAIOSFODNN7EXAMPLE"  # entropy-auditor: ignore
```

Use sparingly and only for genuine non-secrets (fixtures, examples,
test vectors) — prefer removing real secrets from source entirely.
